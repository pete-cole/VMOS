"""Vault header + dual-credential model.

 volume password --Argon2id--> KEK_v --unwraps--> master key MK   (storage encryption, index, audit, snapshots)
 admin  password --Argon2id--> KEK_a --unwraps--> Ed25519 admin signing key (policy, Non-Deletion flags, overrides)

The two never derive from each other, and MK cannot produce an admin signature.

A phone that has been switched on for fingerprint approval (approvals.py) holds two more secrets of its own, S_vol and S_adm (32 random bytes each, never kept by VMOS), and the header keeps
two more wrapped copies for it: MK under a key made from S_vol, the admin signing key under a key made from S_adm. They are separate on purpose: approving a volume unlock on the phone
releases S_vol only, approving an admin window releases S_adm only, so the two-credential model holds. Removing the phone removes its two copies.
"""
import json
import os
import threading
import time
from contextvars import ContextVar
from pathlib import Path
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .config import Config
from .crypto import check_distinct, check_policy, derive, hkdf, unwrap, wrap


class AuthError(Exception):
    pass


# The admin signing key of an open admin window (see adminwin.py). The API sets it for the length of ONE request, from the signed-in console's
# cookie, so an operation that is given no admin password can use it. It is never set for another request or another console.
WINDOW_KEY: ContextVar = ContextVar("vmos_admin_window_key", default=None)


class LockedOut(Exception):
    pass


def verify_sig(pub_hex: str, msg: bytes, sig_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(bytes.fromhex(sig_hex), msg)
        return True
    except (InvalidSignature, ValueError):
        return False


class Vault:
    MAX_FAILS, WINDOW = 5, 300

    def __init__(self, cfg: Config):
        self.cfg, self.hp = cfg, cfg.vault_dir / "header.json"
        self.mk = None
        self.admin_pub = None
        self._fails = {"vol": [], "admin": [], "phone": []}
        self._lock = threading.Lock()

    def exists(self):
        return self.hp.exists()

    @property
    def unlocked(self):
        return self.mk is not None

    def _kdf(self, pw, salt_hex, h=None):
        h = h or self._hdr()
        k = h["kdf"]
        return derive(pw, bytes.fromhex(salt_hex), k["t"], k["m"], k["p"])

    def _hdr(self):
        return json.loads(self.hp.read_text())

    def _save(self, h):
        tmp = self.hp.with_suffix(".tmp")
        tmp.write_text(json.dumps(h, indent=1))
        os.replace(tmp, self.hp)

    def _throttle(self, who):
        now = time.time()
        f = self._fails[who] = [t for t in self._fails[who] if now - t < self.WINDOW]
        if len(f) >= self.MAX_FAILS:
            raise LockedOut(f"too many failed attempts; retry in {int(self.WINDOW - (now - f[0]))}s")

    def init(self, vol_pw: str, admin_pw: str):
        if self.exists():
            raise AuthError("vault already initialised")
        check_policy(vol_pw, "volume password")
        check_policy(admin_pw, "admin password")
        check_distinct(vol_pw, admin_pw)
        c = self.cfg
        for d in (c.vault_dir, c.vault_dir / "vms"):
            d.mkdir(parents=True, exist_ok=True)
        h = {"version": 1, "kdf": {"t": c.kdf_t, "m": c.kdf_m, "p": c.kdf_p},
             "vol_salt": os.urandom(16).hex(), "admin_salt": os.urandom(16).hex()}
        mk = os.urandom(32)
        priv = Ed25519PrivateKey.generate()
        raw = priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
        h["wrapped_mk"] = wrap(self._kdf(vol_pw, h["vol_salt"], h), mk, b"mk").hex()
        h["wrapped_admin"] = wrap(self._kdf(admin_pw, h["admin_salt"], h), raw, b"admin").hex()
        h["admin_pub"] = priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
        self._save(h)
        self.mk, self.admin_pub = mk, h["admin_pub"]

    def unlock(self, vol_pw: str, code: str | None = None):
        with self._lock:
            self._throttle("vol")
            h = self._hdr()
            try:
                mk = unwrap(self._kdf(vol_pw, h["vol_salt"], h), bytes.fromhex(h["wrapped_mk"]), b"mk")
            except InvalidTag:
                self._fails["vol"].append(time.time())
                raise AuthError("wrong volume password")
            if (h.get("totp") or {}).get("enrolled") and not self._totp_ok(h, mk, code):      # two-factor: the authenticator code (or a recovery code) is required once enrolled
                self._fails["vol"].append(time.time())
                raise AuthError("wrong or missing authenticator code")
            self.mk, self.admin_pub = mk, h["admin_pub"]

    def lock(self):
        self.mk = None

    def subkey(self, label: str, n: int = 32) -> bytes:
        if not self.mk:
            raise AuthError("vault locked")
        return hkdf(self.mk, label, n)

    # ---- TOTP two-factor (authenticator app) -------------------------------------------------------------------------------------------------
    # The shared secret is wrapped under the master key and kept in the header, so it is available exactly when the volume password is right
    # (at unlock) or the vault is already open (for an approval), and never readable while locked. Recovery codes are kept only as hashes.
    def _totp_ok(self, h: dict, mk: bytes, code: str | None) -> bool:
        from . import totp as T
        t = h.get("totp") or {}
        if not t.get("enrolled"):
            return True
        try:
            secret = unwrap(hkdf(mk, "totp"), bytes.fromhex(t["wrapped"]), b"totp").decode()
        except Exception:                                                                      # noqa: BLE001 (a corrupt secret must not crash the unlock path)
            return False
        if code and T.verify(secret, code):
            return True
        rec = t.get("recovery") or []
        if code and T.recovery_hash(code) in rec:                                              # a one-time recovery code, for a lost authenticator; consumed on use
            rec.remove(T.recovery_hash(code))
            t["recovery"] = rec
            h["totp"] = t
            self._save(h)
            return True
        return False

    def totp_enrolled(self) -> bool:
        try:
            return bool((self._hdr().get("totp") or {}).get("enrolled"))
        except Exception:                                                                      # noqa: BLE001
            return False

    def totp_verify(self, code: str) -> bool:
        """For an approval while the vault is open: verify an authenticator code (or consume a recovery code). Vault must be unlocked."""
        if not self.mk:
            raise AuthError("vault locked")
        return self._totp_ok(self._hdr(), self.mk, code)

    def totp_enroll(self, secret: str, recovery_hashes) -> None:
        if not self.mk:
            raise AuthError("vault locked")
        h = self._hdr()
        h["totp"] = {"enrolled": True, "wrapped": wrap(hkdf(self.mk, "totp"), secret.encode(), b"totp").hex(), "recovery": list(recovery_hashes)}
        self._save(h)

    def totp_disable(self) -> None:
        if not self.mk:
            raise AuthError("vault locked")
        h = self._hdr()
        if h.pop("totp", None) is not None:
            self._save(h)

    def totp_recovery_left(self) -> int:
        try:
            return len((self._hdr().get("totp") or {}).get("recovery") or [])
        except Exception:                                                                      # noqa: BLE001
            return 0

    def admin_key(self, admin_pw: str, strict: bool = False) -> Ed25519PrivateKey:
        """Re-authenticate as admin. Success == AES-GCM tag verifies; the key is returned for ONE operation.
        With no password, the key of this console's open admin window is used instead, unless strict (changing a password always asks)."""
        if not admin_pw:
            k = None if strict else WINDOW_KEY.get()
            if k is None:
                raise AuthError("Type the admin password." if strict else "The admin window has ended. Type the admin password.")
            return k
        with self._lock:
            self._throttle("admin")
            h = self._hdr()
            try:
                raw = unwrap(self._kdf(admin_pw, h["admin_salt"], h), bytes.fromhex(h["wrapped_admin"]), b"admin")
            except InvalidTag:
                self._fails["admin"].append(time.time())
                raise AuthError("wrong admin password")
            return Ed25519PrivateKey.from_private_bytes(raw)

    # ---- phone keys: an alternative way to open the two wrapped keys, released by a fingerprint on a paired phone (approvals.py)
    @staticmethod
    def _slot_key(secret: bytes, what: str, did: str) -> bytes:
        if not isinstance(secret, (bytes, bytearray)) or len(secret) != 32:
            raise AuthError("the phone's secret is not valid")
        return hkdf(bytes(secret), f"vmos-phone-slot {what} {did}")

    def phone_slots(self) -> list[str]:
        """The phones that can open the vault (their device ids). Readable while the vault is locked."""
        try:
            return sorted(self._hdr().get("phone_slots", {}))
        except (OSError, ValueError):
            return []

    def add_phone_slot(self, did: str, s_vol: bytes, s_adm: bytes, admin_key: Ed25519PrivateKey):
        """Give a phone its two wrapped copies. Needs the vault open (MK in hand) and the admin key (the caller has just checked the admin password)."""
        if not self.mk:
            raise AuthError("vault locked")
        raw = admin_key.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
        h = self._hdr()
        if admin_key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex() != h["admin_pub"]:
            raise AuthError("that is not this vault's admin key")
        h.setdefault("phone_slots", {})[did] = {
            "vol": wrap(self._slot_key(s_vol, "vol", did), self.mk, b"mk-phone:" + did.encode()).hex(),
            "adm": wrap(self._slot_key(s_adm, "adm", did), raw, b"admin-phone:" + did.encode()).hex(), "at": int(time.time())}
        self._save(h)

    def remove_phone_slot(self, did: str) -> bool:
        h = self._hdr()
        if did not in h.get("phone_slots", {}):
            return False
        del h["phone_slots"][did]
        self._save(h)
        return True

    def _phone_slot(self, did: str, which: str) -> bytes:
        slot = self._hdr().get("phone_slots", {}).get(did)
        if not slot or which not in slot:
            raise AuthError("that phone cannot open the vault")
        return bytes.fromhex(slot[which])

    def unlock_phone(self, did: str, s_vol: bytes):
        """Open the vault with a phone's volume secret (the same result as the volume password)."""
        with self._lock:
            self._throttle("phone")
            h = self._hdr()
            try:
                self.mk = unwrap(self._slot_key(s_vol, "vol", did), self._phone_slot(did, "vol"), b"mk-phone:" + did.encode())
            except InvalidTag:
                self._fails["phone"].append(time.time())
                raise AuthError("the phone's secret does not open the vault")
            self.admin_pub = h["admin_pub"]

    def check_phone_volume(self, did: str, s_vol: bytes):
        """Another console signs in to a vault that is already open: the phone's secret must open its copy of the master key, and it must be the key that is in use."""
        with self._lock:
            self._throttle("phone")
            try:
                mk = unwrap(self._slot_key(s_vol, "vol", did), self._phone_slot(did, "vol"), b"mk-phone:" + did.encode())
            except InvalidTag:
                self._fails["phone"].append(time.time())
                raise AuthError("the phone's secret does not open the vault")
            if not self.mk or mk != self.mk:
                raise AuthError("the phone's secret does not open the vault")

    def admin_key_phone(self, did: str, s_adm: bytes) -> Ed25519PrivateKey:
        """The admin signing key for ONE operation, opened with a phone's admin secret (the same result as the admin password)."""
        with self._lock:
            self._throttle("phone")
            try:
                raw = unwrap(self._slot_key(s_adm, "adm", did), self._phone_slot(did, "adm"), b"admin-phone:" + did.encode())
            except InvalidTag:
                self._fails["phone"].append(time.time())
                raise AuthError("the phone's secret does not open the admin key")
            return Ed25519PrivateKey.from_private_bytes(raw)

    def sign(self, admin_pw: str, msg: bytes) -> str:
        return self.admin_key(admin_pw).sign(msg).hex()

    def change_volume_password(self, new_vol: str, admin_pw: str):
        self.admin_key(admin_pw, strict=True)
        check_policy(new_vol, "volume password")
        check_distinct(new_vol, admin_pw)
        h = self._hdr()
        h["vol_salt"] = os.urandom(16).hex()
        h["wrapped_mk"] = wrap(self._kdf(new_vol, h["vol_salt"], h), self.mk, b"mk").hex()
        self._save(h)

    def change_admin_password(self, old_admin: str, new_admin: str):
        key = self.admin_key(old_admin, strict=True)
        check_policy(new_admin, "admin password")
        h = self._hdr()
        try:  # distinctness vs. the volume password without ever storing it
            unwrap(self._kdf(new_admin, h["vol_salt"], h), bytes.fromhex(h["wrapped_mk"]), b"mk")
            raise ValueError("volume and admin passwords must be cryptographically distinct")
        except InvalidTag:
            pass
        raw = key.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
        h["admin_salt"] = os.urandom(16).hex()
        h["wrapped_admin"] = wrap(self._kdf(new_admin, h["admin_salt"], h), raw, b"admin").hex()
        self._save(h)
