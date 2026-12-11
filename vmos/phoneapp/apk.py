"""Putting pairing information into the phone app and signing it, with nothing but Python.

The app ships as a template (an APK with no signature). For each QR code VMOS adds one small file to a copy (assets/vmos-enroll.json: the one-time pairing code, where
the server is and the fingerprint of its certificate) and signs the result with a key that belongs to this VMOS server. Android only installs signed apps and checks
the signature, so this follows the format Android documents as "APK Signature Scheme v2": digests of the file in 1 MB pieces, signed with ECDSA (P-256, SHA-256).
The result is checked against the official `apksigner` in the tests.

Nothing is run and nothing is unpacked: the template is read as plain bytes, the new entry is appended after the existing ones (which keeps the 4-byte alignment the
template was built with), and the zip's directory is written again.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import struct
import zlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

LOCAL_SIG, CENTRAL_SIG, EOCD_SIG = b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06"
BLOCK_MAGIC = b"APK Sig Block 42"
V2_ID = 0x7109871A
ECDSA_SHA256 = 0x0201                         # signature algorithm id: ECDSA with SHA2-256
CHUNK = 1 << 20
MAX_APK = 32 << 20


class ApkError(ValueError):
    pass


# ---- a key and certificate for this server ---------------------------------------------------------------------------------

def new_identity(common_name: str = "VMOS phone app") -> tuple[bytes, bytes]:
    """(private key as PKCS#8 PEM, certificate as DER). One pair per VMOS server: phones update the app only from the same signer, so it must not change."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "VMOS")])
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=365 * 40)).sign(key, hashes.SHA256()))
    return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), cert.public_bytes(serialization.Encoding.DER))


# ---- the zip container -----------------------------------------------------------------------------------------------------

def _find_eocd(data: bytes) -> tuple[int, int, int, int]:
    """(position of the end record, number of entries, directory size, directory offset)."""
    lo = max(0, len(data) - 22 - 65535)
    pos = data.rfind(EOCD_SIG, lo)
    if pos < 0 or pos + 22 > len(data):
        raise ApkError("This is not a zip file.")
    _, disk, cd_disk, n_here, n_all, size, off, clen = struct.unpack("<4sHHHHIIH", data[pos:pos + 22])
    if disk or cd_disk or n_here != n_all or off + size > pos or pos + 22 + clen != len(data):
        raise ApkError("This zip file is not in the plain form VMOS expects.")
    return pos, n_all, size, off


def add_files(apk: bytes, files: dict[str, bytes]) -> bytes:
    """A copy of an unsigned APK with more entries (stored, not compressed) after the existing ones."""
    if len(apk) > MAX_APK:
        raise ApkError("The app file is too large.")
    pos, n, size, off = _find_eocd(apk)
    if apk[off - 16:off] == BLOCK_MAGIC:
        raise ApkError("The app file is already signed.")
    out = bytearray(apk[:off])
    cd = bytearray(apk[off:off + size])
    for name, data in files.items():
        raw = name.encode()
        if not raw or b"\x00" in raw or name.startswith("/") or ".." in name.split("/"):
            raise ApkError("A file name inside the app is not valid.")
        crc, local_off = zlib.crc32(data) & 0xFFFFFFFF, len(out)
        out += struct.pack("<4sHHHHHIIIHH", LOCAL_SIG, 20, 0x0800, 0, 0, 0x21, crc, len(data), len(data), len(raw), 0) + raw + data
        cd += struct.pack("<4sHHHHHHIIIHHHHHII", CENTRAL_SIG, 0x031E, 20, 0x0800, 0, 0, 0x21, crc, len(data), len(data), len(raw), 0, 0, 0, 0, 0o100644 << 16, local_off) + raw
        n += 1
    cd_off = len(out)
    out += cd
    out += struct.pack("<4sHHHHIIH", EOCD_SIG, 0, 0, n, n, len(cd), cd_off, 0)
    return bytes(out)


# ---- APK Signature Scheme v2 -----------------------------------------------------------------------------------------------

def _lp(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b


def _chunks(section: bytes):
    for i in range(0, len(section), CHUNK):
        yield section[i:i + CHUNK]


def _content_digest(sections: list[bytes]) -> bytes:
    digests, n = [], 0
    for s in sections:
        for c in _chunks(s):
            digests.append(hashlib.sha256(b"\xa5" + struct.pack("<I", len(c)) + c).digest())
            n += 1
    return hashlib.sha256(b"\x5a" + struct.pack("<I", n) + b"".join(digests)).digest()


def sign(apk: bytes, key_pem: bytes, cert_der: bytes) -> bytes:
    """The APK with an APK Signing Block (scheme v2) between its entries and its directory."""
    key = serialization.load_pem_private_key(key_pem, None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ApkError("The signing key is not a P-256 key.")
    pos, _, size, off = _find_eocd(apk)
    if apk[off - 16:off] == BLOCK_MAGIC:
        raise ApkError("The app file is already signed.")
    entries, cd, eocd = apk[:off], apk[off:off + size], apk[pos:]
    digest = _content_digest([entries, cd, eocd])                        # the end record holds the directory's offset as it is in the unsigned file
    signed_data = _lp(_lp(struct.pack("<I", ECDSA_SHA256) + _lp(digest))) + _lp(_lp(cert_der)) + _lp(b"")
    sig = key.sign(signed_data, ec.ECDSA(hashes.SHA256()))
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    signer = _lp(signed_data) + _lp(_lp(struct.pack("<I", ECDSA_SHA256) + _lp(sig))) + _lp(pub)
    value = _lp(_lp(signer))
    pair = struct.pack("<QI", 4 + len(value), V2_ID) + value
    block_size = len(pair) + 8 + 16
    block = struct.pack("<Q", block_size) + pair + struct.pack("<Q", block_size) + BLOCK_MAGIC
    end = bytearray(eocd)
    struct.pack_into("<I", end, 16, off + len(block))                    # the directory now starts after the signing block
    return bytes(entries) + block + bytes(cd) + bytes(end)


def stamp_and_sign(template: bytes, files: dict[str, bytes], key_pem: bytes, cert_der: bytes) -> bytes:
    return sign(add_files(template, files), key_pem, cert_der)


def cert_sha256(cert_der: bytes) -> str:
    """The signer's fingerprint, as `apksigner` and Android's settings show it."""
    return hashlib.sha256(cert_der).hexdigest()
