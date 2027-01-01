"""TOTP (RFC 6238) two-factor codes. The administrator scans a QR code into Microsoft Authenticator or Google
Authenticator (an ordinary, offline authenticator app -- nothing of ours to install), and then proves it by
typing the current six-digit code. Pure standard library, so there is nothing to build or keep up to date."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse

DIGITS = 6
STEP = 30          # seconds each code is valid
WINDOW = 1         # also accept the code one step either side of now, for a little clock drift
ISSUER = "Yado One"


def new_secret() -> str:
    """A fresh 160-bit base32 secret, without padding, exactly as the authenticator apps expect."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _code(secret_b32: str, counter: int) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    val = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(val % (10 ** DIGITS)).zfill(DIGITS)


def code_now(secret_b32: str, now: float | None = None) -> str:
    """The code for right now -- used by tests and by the enrollment 'try it' helper, never sent to the client."""
    return _code(secret_b32, int((now if now is not None else time.time()) // STEP))


def verify(secret_b32: str, code: str, now: float | None = None, window: int = WINDOW) -> bool:
    """True if `code` is valid for `secret_b32` at `now` (± window steps). Constant-time compare; never raises."""
    code = (code or "").strip().replace(" ", "").replace("-", "")
    if not (secret_b32 and code.isdigit() and len(code) == DIGITS):
        return False
    t = int((now if now is not None else time.time()) // STEP)
    ok = False
    for i in range(-window, window + 1):                                   # check every step; no early return, so timing doesn't leak which one matched
        if hmac.compare_digest(_code(secret_b32, t + i), code):
            ok = True
    return ok


def uri(secret_b32: str, account: str = "administrator", issuer: str = ISSUER) -> str:
    """The otpauth:// URI the QR code carries; Microsoft/Google Authenticator read it to add the account."""
    label = urllib.parse.quote(f"{issuer}:{account}")
    q = urllib.parse.urlencode({"secret": secret_b32, "issuer": issuer, "algorithm": "SHA1", "digits": DIGITS, "period": STEP})
    return f"otpauth://totp/{label}?{q}"


def recovery_codes(n: int = 10) -> list[str]:
    """One-time backup codes, shown once at enrollment, for when the authenticator phone is lost. Format xxxx-xxxx."""
    out = []
    for _ in range(n):
        d = secrets.token_hex(4)                                           # 8 hex chars
        out.append(f"{d[:4]}-{d[4:]}")
    return out


def recovery_hash(code: str) -> str:
    """SHA-256 of a normalised recovery code, so only the hashes are stored (never the codes themselves)."""
    norm = (code or "").strip().lower().replace(" ", "").replace("-", "")
    return hashlib.sha256(norm.encode("ascii", "ignore")).hexdigest()
