"""People, roles, and the keys that keep each person's machines private from everyone else.

Every machine has its own random data key (DEK). Nothing on the server can open a machine by itself: the DEK is stored only as
  - a "sealed box" for each person it is assigned to (X25519 + AES-GCM, so someone can be given a machine without being present), and
  - optionally a recovery wrap, opened with a one-time recovery code that is shown once and kept offline.

A person's private key is stored encrypted under a key derived (Argon2id) from their password, so only their password opens it.
Logging in unwraps it into memory for the length of the session; locking or logging out forgets it.
"""
from __future__ import annotations

import base64
import os
import re
import threading
import time
import uuid
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from .crypto import PolicyError, check_policy, derive, hkdf, unwrap, wrap

ROLES = ("admin", "auditor", "user")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{2,39}$")
_RAW = dict(encoding=ser.Encoding.Raw, format=ser.PublicFormat.Raw)


class LoginError(Exception):
    pass


class Throttled(Exception):
    pass


def seal(pub: bytes, secret: bytes, aad: bytes) -> bytes:
    """Encrypt `secret` so only the holder of the matching private key can read it."""
    eph = X25519PrivateKey.generate()
    ep = eph.public_key().public_bytes(**_RAW)
    key = hkdf(eph.exchange(X25519PublicKey.from_public_bytes(pub)), "vmos-seal:" + aad.hex())
    return ep + wrap(key, secret, aad)


def open_seal(priv: bytes, blob: bytes, aad: bytes) -> bytes:
    ep = blob[:32]
    key = hkdf(X25519PrivateKey.from_private_bytes(priv).exchange(X25519PublicKey.from_public_bytes(ep)), "vmos-seal:" + aad.hex())
    return unwrap(key, blob[32:], aad)


class Accounts:
    MAX_FAILS, WINDOW = 5, 300

    def __init__(self, index, cfg):
        self.ix, self.cfg = index, cfg
        self._fails: dict[str, list[float]] = {}
        self._mu = threading.Lock()

    # ---- people ---------------------------------------------------------------------------------------------------------
    def count(self) -> int:
        return self.ix.q("SELECT COUNT(*) n FROM users")[0]["n"]

    def create(self, name: str, password: str, role: str = "user") -> dict:
        name = (name or "").strip()
        if not NAME_RE.match(name):
            raise PolicyError("A user name is 3 to 40 letters, digits, dots, dashes, underscores or @, and starts with a letter or digit.")
        if role not in ROLES:
            raise PolicyError("Role must be one of: " + ", ".join(ROLES))
        check_policy(password, "password")
        if self.ix.q("SELECT 1 FROM users WHERE name=? COLLATE NOCASE", name):
            raise PolicyError("That user name is taken.")
        c = self.cfg
        uid, salt = uuid.uuid4().hex[:10], os.urandom(16)
        priv = X25519PrivateKey.generate()
        raw = priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
        kek = derive(password, salt, c.kdf_t, c.kdf_m, c.kdf_p)
        self.ix.x("INSERT INTO users(id,name,role,salt,kt,km,kp,pub,wrapped_priv,disabled,created) VALUES(?,?,?,?,?,?,?,?,?,0,?)",
                  uid, name, role, salt.hex(), c.kdf_t, c.kdf_m, c.kdf_p, priv.public_key().public_bytes(**_RAW).hex(),
                  wrap(kek, raw, b"user:" + uid.encode()).hex(), time.time())
        return self.get(uid)

    def get(self, uid: str) -> dict:
        r = self.ix.q("SELECT id,name,role,disabled,created FROM users WHERE id=?", uid)
        if not r:
            raise KeyError(uid)
        return r[0]

    def by_name(self, name: str):
        r = self.ix.q("SELECT id,name,role,disabled,created FROM users WHERE name=? COLLATE NOCASE", (name or "").strip())
        return r[0] if r else None

    def list(self) -> list[dict]:
        users = self.ix.q("SELECT id,name,role,disabled,created FROM users ORDER BY name COLLATE NOCASE")
        for u in users:
            u["machines"] = [r["vm_id"] for r in self.ix.q("SELECT vm_id FROM keywraps WHERE subject=?", "u:" + u["id"])]
        return users

    def set_disabled(self, uid: str, flag: bool):
        self.get(uid)
        self.ix.x("UPDATE users SET disabled=? WHERE id=?", int(flag), uid)

    def set_role(self, uid: str, role: str):
        if role not in ROLES:
            raise PolicyError("Role must be one of: " + ", ".join(ROLES))
        self.get(uid)
        self.ix.x("UPDATE users SET role=? WHERE id=?", role, uid)

    def sole_machines(self, uid: str) -> list[str]:
        """Machines that only this person can open (nobody else holds them and there is no recovery code)."""
        out = []
        for r in self.ix.q("SELECT vm_id FROM keywraps WHERE subject=?", "u:" + uid):
            vid = r["vm_id"]
            if self.holders(vid) == [uid] and not self.has_recovery(vid):
                out.append(vid)
        return out

    def delete(self, uid: str):
        self.get(uid)
        self.ix.x("DELETE FROM keywraps WHERE subject=?", "u:" + uid)
        self.ix.x("DELETE FROM users WHERE id=?", uid)

    # ---- logging in -----------------------------------------------------------------------------------------------------
    def _throttle(self, name: str):
        now = time.time()
        k = name.lower()
        f = self._fails[k] = [t for t in self._fails.get(k, []) if now - t < self.WINDOW]
        if len(f) >= self.MAX_FAILS:
            raise Throttled(f"Too many failed attempts. Try again in {int(self.WINDOW - (now - f[0]))} seconds.")

    def authenticate(self, name: str, password: str):
        """Returns (user, private_key). Unknown user and wrong password look identical, and both cost the same time."""
        name = (name or "").strip()
        with self._mu:
            self._throttle(name)
        r = self.ix.q("SELECT * FROM users WHERE name=? COLLATE NOCASE", name)
        u = r[0] if r else None
        salt = bytes.fromhex(u["salt"]) if u else b"\0" * 16
        c = self.cfg
        kek = derive(password or "", salt, u["kt"] if u else c.kdf_t, u["km"] if u else c.kdf_m, u["kp"] if u else c.kdf_p)
        try:
            if not u or u["disabled"]:
                raise InvalidTag()
            priv = unwrap(kek, bytes.fromhex(u["wrapped_priv"]), b"user:" + u["id"].encode())
        except InvalidTag:
            with self._mu:
                self._fails.setdefault(name.lower(), []).append(time.time())
            raise LoginError("Wrong user name or password.")
        with self._mu:
            self._fails.pop(name.lower(), None)
        return self.get(u["id"]), priv

    def change_password(self, uid: str, old: str, new: str):
        r = self.ix.q("SELECT * FROM users WHERE id=?", uid)
        if not r:
            raise KeyError(uid)
        u = r[0]
        try:
            priv = unwrap(derive(old, bytes.fromhex(u["salt"]), u["kt"], u["km"], u["kp"]), bytes.fromhex(u["wrapped_priv"]), b"user:" + uid.encode())
        except InvalidTag:
            raise LoginError("Wrong password.")
        check_policy(new, "password")
        salt, c = os.urandom(16), self.cfg
        self.ix.x("UPDATE users SET salt=?,kt=?,km=?,kp=?,wrapped_priv=? WHERE id=?", salt.hex(), c.kdf_t, c.kdf_m, c.kdf_p,
                  wrap(derive(new, salt, c.kdf_t, c.kdf_m, c.kdf_p), priv, b"user:" + uid.encode()).hex(), uid)

    # ---- machine keys ---------------------------------------------------------------------------------------------------
    def _pub(self, uid: str) -> bytes:
        r = self.ix.q("SELECT pub FROM users WHERE id=?", uid)
        if not r:
            raise KeyError(uid)
        return bytes.fromhex(r[0]["pub"])

    def keyed(self, vid: str) -> bool:
        """True if this machine has its own per-person key. Older machines (created before accounts existed) do not."""
        return bool(self.ix.q("SELECT 1 FROM keywraps WHERE vm_id=?", vid))

    def give(self, vid: str, uid: str, dek: bytes):
        self.ix.x("INSERT OR REPLACE INTO keywraps(vm_id,subject,blob,created) VALUES(?,?,?,?)", vid, "u:" + uid,
                  seal(self._pub(uid), dek, vid.encode()).hex(), time.time())

    def take_back(self, vid: str, uid: str):
        self.ix.x("DELETE FROM keywraps WHERE vm_id=? AND subject=?", vid, "u:" + uid)

    def holders(self, vid: str) -> list[str]:
        return [r["subject"][2:] for r in self.ix.q("SELECT subject FROM keywraps WHERE vm_id=? AND subject LIKE 'u:%'", vid)]

    def open(self, vid: str, uid: str, priv: bytes):
        r = self.ix.q("SELECT blob FROM keywraps WHERE vm_id=? AND subject=?", vid, "u:" + uid)
        if not r:
            return None
        try:
            return open_seal(priv, bytes.fromhex(r[0]["blob"]), vid.encode())
        except InvalidTag:
            return None

    def add_recovery(self, vid: str, dek: bytes) -> str:
        """Returns a one-time recovery code. Only a wrap of the key is stored, never the code."""
        secret = os.urandom(20)
        self.ix.x("INSERT OR REPLACE INTO keywraps(vm_id,subject,blob,created) VALUES(?,?,?,?)", vid, "recovery",
                  wrap(hkdf(secret, "vmos-recovery:" + vid), dek, vid.encode()).hex(), time.time())
        s = base64.b32encode(secret).decode().rstrip("=")
        return "-".join(s[i:i + 8] for i in range(0, len(s), 8))

    def has_recovery(self, vid: str) -> bool:
        return bool(self.ix.q("SELECT 1 FROM keywraps WHERE vm_id=? AND subject='recovery'", vid))

    def open_recovery(self, vid: str, code: str):
        r = self.ix.q("SELECT blob FROM keywraps WHERE vm_id=? AND subject='recovery'", vid)
        if not r:
            return None
        try:
            s = re.sub(r"[^A-Z2-7]", "", (code or "").upper())
            secret = base64.b32decode(s + "=" * (-len(s) % 8))
            return unwrap(hkdf(secret, "vmos-recovery:" + vid), bytes.fromhex(r[0]["blob"]), vid.encode())
        except (InvalidTag, ValueError):
            return None
