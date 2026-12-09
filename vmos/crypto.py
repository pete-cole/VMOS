"""Cryptographic primitives. Everything key-related lives here so it can be audited in one place."""
import hmac
from cryptography.exceptions import InvalidTag
import os
import string
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SECTOR = 4096


class PolicyError(ValueError):
    pass


def derive(password: str, salt: bytes, t: int, m: int, p: int, length: int = 32) -> bytes:
    """Argon2id."""
    return hash_secret_raw(password.encode(), salt, t, m, p, length, Type.ID)


def hkdf(key: bytes, info: str, length: int = 32) -> bytes:
    return HKDF(hashes.SHA256(), length, None, info.encode()).derive(key)


def wrap(key: bytes, data: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def unwrap(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


def xts(key64: bytes, sector_no: int, data: bytes, encrypt: bool) -> bytes:
    c = Cipher(algorithms.AES(key64), modes.XTS(sector_no.to_bytes(16, "little")))
    ctx = c.encryptor() if encrypt else c.decryptor()
    return ctx.update(data) + ctx.finalize()


def mac(key: bytes, *parts: bytes) -> bytes:
    h = hmac.new(key, digestmod="sha256")
    for p in parts:
        h.update(p)
    return h.digest()


def check_policy(pw: str, label: str = "password") -> None:
    errs = []
    if len(pw) < 12:
        errs.append("at least 12 characters")
    if not any(c.isupper() for c in pw):
        errs.append("an uppercase letter")
    if not any(c.islower() for c in pw):
        errs.append("a lowercase letter")
    if not any(c.isdigit() for c in pw):
        errs.append("a digit")
    if not any(c in string.punctuation for c in pw):
        errs.append("a special character")
    if errs:
        raise PolicyError(f"{label} needs " + ", ".join(errs))


def check_distinct(a: str, b: str) -> None:
    al, bl = a.lower(), b.lower()
    if al == bl or al in bl or bl in al:
        raise PolicyError("volume and admin passwords must be cryptographically distinct")


# Chunked AES-GCM stream (used for suspended RAM images). Truncation-safe: a final authenticated marker chunk is required.
CHUNK = 1 << 20


class StreamEnc:
    def __init__(self, key: bytes):
        self.g, self.prefix, self.n = AESGCM(key), os.urandom(4), 0

    def seal(self, data: bytes, final: bool = False) -> bytes:
        nonce = self.prefix + self.n.to_bytes(8, "big")
        self.n += 1
        ct = self.g.encrypt(nonce, data, b"final" if final else b"data")
        return len(ct).to_bytes(4, "big") + nonce + ct


def stream_decrypt(key: bytes, read):
    """read(n)->bytes. Yields plaintext chunks; raises if the stream was truncated or tampered with."""
    g, expect = AESGCM(key), 0
    while True:
        hdr = read(4)
        if len(hdr) < 4:
            raise ValueError("truncated stream")
        ln = int.from_bytes(hdr, "big")
        nonce, ct = read(12), read(ln)
        if len(nonce) < 12 or len(ct) < ln:
            raise ValueError("truncated stream")
        if int.from_bytes(nonce[4:], "big") != expect:
            raise ValueError("chunk order violated")
        expect += 1
        try:
            yield g.decrypt(nonce, ct, b"data")
        except InvalidTag:
            try:
                g.decrypt(nonce, ct, b"final")
            except InvalidTag:
                raise ValueError("stream failed authentication")
            return
