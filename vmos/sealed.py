"""The sealed messages VMOS and a paired phone send each other for phone approvals (see approvals.py). The cloud hub carries them and can read none of them.

Both ends hold a fixed X25519 key pair made for THIS pairing and know the other's public key (they swapped them when approvals were switched on, inside the signed-in, pinned-certificate
session of the app). Every message also uses a fresh key pair of the sender, so a message cannot be re-sent to another request, and one that is recorded today cannot be opened later even if a
fixed key leaks:

    request, VMOS to phone:  key = HKDF-SHA256( X25519(re, PP) || X25519(vp, PP) )          re = VMOS's key for this one request, vp = VMOS's fixed key for this phone
    reply,   phone to VMOS:  key = HKDF-SHA256( X25519(pe, RE) || X25519(pp, RE) )          pe = the phone's key for this one reply, pp = the phone's fixed key
    both:    the salt holds the public keys that took part (request: RE, PP, VP; reply: PE, RE, PP, VP); the message is ChaCha20-Poly1305 with the header as additional data.

The second half of each shared secret is what proves who sent it: only the holder of vp can make the second half of a request, only the holder of pp the second half of a reply.
The same algorithms (X25519, HKDF-SHA256, ChaCha20-Poly1305) are the ones the phone app already uses for its tunnel, so the Android side needs nothing from outside.

Layout:  b"A1" | kind (1 request, 2 reply) | request id (16) | sender's one-time public key (32) | nonce (12) | ciphertext + tag (16)
The plaintext is JSON. Nothing here touches the disk or the vault: it must work while VMOS is locked."""
from __future__ import annotations

import base64
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"A1"
REQUEST, REPLY = 1, 2
HEAD = 2 + 1 + 16 + 32 + 12
INFO = {REQUEST: b"vmos-approve-v1 request", REPLY: b"vmos-approve-v1 reply"}


class SealError(ValueError):
    """The message is not one of ours, or not for this pairing, or was changed."""


def new_pair() -> tuple[bytes, bytes]:
    """(private, public) raw 32-byte X25519 keys."""
    k = X25519PrivateKey.generate()
    return (k.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()), k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw))


def public_of(priv: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def _dh(priv: bytes, pub: bytes) -> bytes:
    try:
        out = X25519PrivateKey.from_private_bytes(priv).exchange(X25519PublicKey.from_public_bytes(pub))
    except ValueError as e:
        raise SealError("not a usable key") from e
    if out == b"\0" * 32:
        raise SealError("not a usable key")
    return out


def _key(kind: int, one: bytes, two: bytes, pubs: tuple[bytes, ...]) -> bytes:
    return HKDF(hashes.SHA256(), 32, b"".join(pubs), INFO[kind]).derive(one + two)


def seal_request(rid: bytes, plain: dict, vp: bytes, VP: bytes, PP: bytes) -> tuple[bytes, bytes]:
    """VMOS to phone. Returns (the message, the private key re that opens the reply: keep it for this one request only)."""
    re, RE = new_pair()
    key = _key(REQUEST, _dh(re, PP), _dh(vp, PP), (RE, PP, VP))
    return _box(REQUEST, rid, RE, key, plain), re


def open_request(msg: bytes, pp: bytes, PP: bytes, VP: bytes) -> tuple[bytes, bytes, dict]:
    """Phone side. Returns (request id, RE, the plain request). SealError for anything that is not a request from the paired VMOS to this phone."""
    rid, RE, nonce, ct = _split(msg, REQUEST)
    key = _key(REQUEST, _dh(pp, RE), _dh(pp, VP), (RE, PP, VP))
    return rid, RE, _open(msg, key, nonce, ct)


def seal_reply(rid: bytes, plain: dict, pp: bytes, PP: bytes, VP: bytes, RE: bytes) -> bytes:
    """Phone to VMOS, for the request whose one-time public key was RE."""
    pe, PE = new_pair()
    key = _key(REPLY, _dh(pe, RE), _dh(pp, RE), (PE, RE, PP, VP))
    return _box(REPLY, rid, PE, key, plain)


def open_reply(msg: bytes, re: bytes, PP: bytes, VP: bytes) -> dict:
    """VMOS side, with the one-time private key of the request the reply claims to answer."""
    _, PE, nonce, ct = _split(msg, REPLY)
    RE = public_of(re)
    key = _key(REPLY, _dh(re, PE), _dh(re, PP), (PE, RE, PP, VP))
    return _open(msg, key, nonce, ct)


def request_id(msg: bytes) -> bytes:
    """The request id in the header of a reply (not yet checked: it only says which request's key to try)."""
    if len(msg) < HEAD + 16 or msg[:2] != MAGIC or msg[2] != REPLY:
        raise SealError("not a reply")
    return msg[3:19]


def _box(kind: int, rid: bytes, eph: bytes, key: bytes, plain: dict) -> bytes:
    if len(rid) != 16:
        raise SealError("the request id must be 16 bytes")
    nonce = os.urandom(12)
    head = MAGIC + bytes([kind]) + rid + eph
    return head + nonce + ChaCha20Poly1305(key).encrypt(nonce, json.dumps(plain, separators=(",", ":")).encode(), head)


def _split(msg: bytes, kind: int):
    if len(msg) < HEAD + 16 or msg[:2] != MAGIC or msg[2] != kind:
        raise SealError("not one of our messages")
    return msg[3:19], msg[19:51], msg[51:63], msg[63:]


def _open(msg: bytes, key: bytes, nonce: bytes, ct: bytes) -> dict:
    try:
        out = json.loads(ChaCha20Poly1305(key).decrypt(nonce, ct, msg[:HEAD - 12]))
    except (InvalidTag, ValueError):
        raise SealError("the message does not belong to this pairing, or was changed") from None
    if not isinstance(out, dict):
        raise SealError("the message is not what was expected")
    return out


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def unb64(s, n: int | None = None) -> bytes:
    try:
        raw = base64.b64decode(s, validate=True)
    except (ValueError, TypeError):
        raise SealError("not valid base64") from None
    if n is not None and len(raw) != n:
        raise SealError(f"must be {n} bytes")
    return raw
