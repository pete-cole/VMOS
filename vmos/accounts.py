"""People, roles, and the keys that keep each person's machines private from everyone else.

Every machine has its own random data key (DEK). Nothing on the server can open a machine by itself: the DEK is stored only as
  - a "sealed box" for each person it is assigned to (X25519 + AES-GCM, so someone can be given a machine without being present), and
  - optionally a recovery wrap, opened with a one-time recovery code that is shown once and kept offline.

A person's private key is stored encrypted under a key derived (Argon2id) from their password, so only their password opens it.
Logging in unwraps it into memory for the length of the session; locking or logging out forgets it.
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import string
import threading
import time
import uuid
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from .crypto import PolicyError, check_policy, derive, hkdf, unwrap, wrap
from .kiosk import clean_hosts, clean_sites

KINDS = ("user", "admin", "auditor")                       # what a role lets a person do: use their machines / run the system / read the audit log
BUILTIN = {"admin": ("admin", "Administrator"), "auditor": ("auditor", "Auditor"), "user": ("user", "Person"), "kiosk": ("user", "Web apps only")}
MACHINES = ("none", "template", "kiosk")                    # what a role gets built for a new person: nothing / a copy of a template / the browser-only kiosk
KIOSK_MEM = 1024
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{2,39}$")
ROLE_RE = re.compile(r"^[a-z][a-z0-9-]{1,29}$")
INVITE = b"vmos-invite-v1"                                 # what an invitation's initial password unlocks: a proof, never a key
PERSON = "id,name,display,role,state,disabled,created,expires,sites,hidden"
_RAW = dict(encoding=ser.Encoding.Raw, format=ser.PublicFormat.Raw)


class LoginError(Exception):
    pass


class Throttled(Exception):
    pass


def make_password(n: int = 16) -> str:
    """A first password that passes the policy, without look-alike characters."""
    sets = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnpqrstuvwxyz", "23456789", "!@#$%^&*?"]
    chars = [secrets.choice(x) for x in sets] + [secrets.choice("".join(sets)) for _ in range(max(0, n - len(sets)))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def new_recovery_key() -> tuple[str, str]:
    """(code, public half). The code is the private half, shown once and kept offline; only the public half is stored, so the code can be made
    before the machine it will open even exists."""
    priv = X25519PrivateKey.generate()
    raw = priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    s = base64.b32encode(raw).decode().rstrip("=")
    return "-".join(s[i:i + 8] for i in range(0, len(s), 8)), priv.public_key().public_bytes(**_RAW).hex()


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
        for name, (kind, label) in BUILTIN.items():
            kiosk = name == "kiosk"                              # the browser-only role ships ready to use: 1 GB, only the sites you list, locks after 10 idle minutes
            self.ix.x("INSERT OR IGNORE INTO roles(name,kind,label,builtin,created,machine,mem,cpus,restrict,idle_s) VALUES(?,?,?,1,?,?,?,?,?,?)", name, kind, label,
                      time.time(), "kiosk" if kiosk else "", KIOSK_MEM if kiosk else 0, 2 if kiosk else 0, 1 if kiosk else 0, 600 if kiosk else 0)

    # ---- roles ----------------------------------------------------------------------------------------------------------
    @staticmethod
    def _role_out(r: dict) -> dict:
        r = dict(r)
        r["software"], r["folders"], r["builtin"] = json.loads(r["software"] or "[]"), json.loads(r["folders"] or "[]"), bool(r["builtin"])
        r["sites"], r["restrict"], r["allow"] = json.loads(r.get("sites") or "[]"), bool(r.get("restrict")), json.loads(r.get("allow") or "[]")
        r["net"] = json.loads(r.get("net") or "{}")
        r["machine"] = r.get("machine") or ("template" if r["template"] else "none")
        return r

    def role(self, name: str) -> dict:
        r = self.ix.q("SELECT * FROM roles WHERE name=?", (name or "").strip())
        if not r:
            raise PolicyError(f"There is no role called “{name}”.")
        return self._role_out(r[0])

    def kind_of(self, name: str) -> str:
        r = self.ix.q("SELECT kind FROM roles WHERE name=?", name or "")
        return r[0]["kind"] if r else "user"

    def roles(self) -> list[dict]:
        out = [self._role_out(r) for r in self.ix.q("SELECT * FROM roles ORDER BY builtin DESC, name COLLATE NOCASE")]
        n = {r["role"]: r["n"] for r in self.ix.q("SELECT role, COUNT(*) n FROM users WHERE hidden=0 GROUP BY role")}
        for r in out:
            r["people"] = n.get(r["name"], 0)
        return out

    def save_role(self, name: str, f: dict, create: bool) -> dict:
        name = (name or "").strip().lower()
        old = None
        if create:
            if not ROLE_RE.match(name):
                raise PolicyError("A role name is 2 to 30 lowercase letters, digits or dashes, and starts with a letter.")
            if self.ix.q("SELECT 1 FROM roles WHERE name=?", name):
                raise PolicyError("There is already a role with that name.")
        else:
            old = self.role(name)
        kind = f.get("kind", old["kind"] if old else "user")
        if kind not in KINDS or (old and old["builtin"] and kind != old["kind"]):
            raise PolicyError("A built-in role keeps its kind." if old and old["builtin"] else "Kind must be one of: " + ", ".join(KINDS))
        label = str(f.get("label", old["label"] if old else name)).strip()
        if not 1 <= len(label) <= 40:
            raise PolicyError("Give the role a short display name (up to 40 characters).")
        tpl = f.get("template", old["template"] if old else "") or ""
        if "machine" in f:
            machine = f["machine"]
        elif tpl:
            machine = "template"
        else:
            machine = old["machine"] if old and "template" not in f else "none"
        if machine not in MACHINES:
            raise PolicyError("The machine to build must be one of: " + ", ".join(MACHINES) + ".")
        if machine == "template" and not tpl:
            raise PolicyError("Pick the template this role's people get a copy of.")
        if machine != "template":
            tpl = ""
        if tpl and not self.ix.q("SELECT 1 FROM templates WHERE vm_id=?", tpl):
            raise PolicyError("That template does not exist.")
        if machine == "kiosk" and kind != "user":
            raise PolicyError("Only a role for ordinary people can get the browser-only machine.")
        mem, cpus = int(f.get("mem", old["mem"] if old else 0) or 0), int(f.get("cpus", old["cpus"] if old else 0) or 0)
        if mem and not 256 <= mem <= 262144 or cpus and not 1 <= cpus <= 64:
            raise PolicyError("Memory must be 256 MB or more and CPUs between 1 and 64 (or leave them at 0 to use the template's own).")
        if machine == "kiosk" and mem and mem < 768:
            raise PolicyError("A browser machine needs at least 768 MB of memory (1024 is comfortable).")
        sites = clean_sites(f.get("sites", old["sites"] if old else []))
        restrict = int(bool(f.get("restrict", old["restrict"] if old else False)))
        allow = clean_hosts(f.get("allow", old["allow"] if old else []))
        idle, mx = int(f.get("idle_s", old["idle_s"] if old else 0) or 0), int(f.get("max_s", old["max_s"] if old else 0) or 0)
        if idle and not 60 <= idle <= 86400 or mx and not 600 <= mx <= 604800 or (idle and mx and mx < idle):
            raise PolicyError("Idle lock is 1 minute to 24 hours, longest session 10 minutes to 7 days (0 = use the system's setting).")
        sw = []
        for x in f.get("software", old["software"] if old else []) or []:
            x = re.sub(r"[\x00-\x1f]", "", str(x)).strip()
            if x and len(x) <= 80 and x not in sw:
                sw.append(x)
        folders = []
        for x in f.get("folders", old["folders"] if old else []) or []:
            fn, ac = re.sub(r"[\x00-\x1f]", "", str((x or {}).get("name", ""))).strip(), (x or {}).get("access", "read")
            if fn and len(fn) <= 60 and ac in ("read", "write") and fn not in [y["name"] for y in folders]:
                folders.append({"name": fn, "access": ac})
        if len(sw) > 50 or len(folders) > 50:
            raise PolicyError("A role can list up to 50 programs and 50 folders.")
        net = f.get("net", old["net"] if old else {}) or {}                      # already checked against the firewall's zones by the caller (core), which knows them
        row = (kind, label, tpl, mem, cpus, json.dumps(sw), json.dumps(folders), idle, mx, machine, json.dumps(sites), restrict, json.dumps(allow), json.dumps(net))
        if create:
            self.ix.x("INSERT INTO roles(kind,label,template,mem,cpus,software,folders,idle_s,max_s,machine,sites,restrict,allow,net,name,builtin,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?)",
                      *row, name, time.time())
        else:
            self.ix.x("UPDATE roles SET kind=?,label=?,template=?,mem=?,cpus=?,software=?,folders=?,idle_s=?,max_s=?,machine=?,sites=?,restrict=?,allow=?,net=? WHERE name=?", *row, name)
        return self.role(name)

    def delete_role(self, name: str):
        r = self.role(name)
        if r["builtin"]:
            raise PolicyError("Built-in roles cannot be removed.")
        n = self.ix.q("SELECT COUNT(*) n FROM users WHERE role=?", r["name"])[0]["n"]
        if n:
            raise PolicyError(f"{n} {'person has' if n == 1 else 'people have'} this role. Move them to another role first.")
        self.ix.x("DELETE FROM roles WHERE name=?", r["name"])

    # ---- people ---------------------------------------------------------------------------------------------------------
    def count(self) -> int:
        return self.ix.q("SELECT COUNT(*) n FROM users WHERE hidden=0")[0]["n"]

    def create(self, name: str, password: str, role: str = "user", hidden: bool = False) -> dict:
        name = (name or "").strip()
        if not NAME_RE.match(name):
            raise PolicyError("A user name is 3 to 40 letters, digits, dots, dashes, underscores or @, and starts with a letter or digit.")
        role = self.role(role)["name"]
        check_policy(password, "password")
        if self.ix.q("SELECT 1 FROM users WHERE name=? COLLATE NOCASE", name):
            raise PolicyError("That user name is taken.")
        c = self.cfg
        uid, salt = uuid.uuid4().hex[:10], os.urandom(16)
        priv = X25519PrivateKey.generate()
        raw = priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
        kek = derive(password, salt, c.kdf_t, c.kdf_m, c.kdf_p)
        self.ix.x("INSERT INTO users(id,name,role,salt,kt,km,kp,pub,wrapped_priv,disabled,created,hidden) VALUES(?,?,?,?,?,?,?,?,?,0,?,?)",
                  uid, name, role, salt.hex(), c.kdf_t, c.kdf_m, c.kdf_p, priv.public_key().public_bytes(**_RAW).hex(),
                  wrap(kek, raw, b"user:" + uid.encode()).hex(), time.time(), int(hidden))
        return self.get(uid)

    def _dress(self, u: dict, kinds: dict | None = None) -> dict:
        u["kind"] = (kinds or {}).get(u["role"]) or self.kind_of(u["role"])
        u["invited"] = u["state"] == "invited"
        u["hidden"] = bool(u.get("hidden"))                      # the Public Preview person (vmos/previewer.py): kept out of every list the operator manages people from
        try:
            u["sites"] = json.loads(u.get("sites") or "[]")
        except ValueError:
            u["sites"] = []
        return u

    def get(self, uid: str, visible: bool = False) -> dict:
        """visible=True is for the operator's side (Users and groups): the Public Preview person is then "not found", as if it were not there."""
        r = self.ix.q(f"SELECT {PERSON} FROM users WHERE id=?", uid)
        if not r or (visible and r[0]["hidden"]):
            raise KeyError(uid)
        return self._dress(r[0])

    def by_name(self, name: str):
        r = self.ix.q(f"SELECT {PERSON} FROM users WHERE name=? COLLATE NOCASE", (name or "").strip())
        return self._dress(r[0]) if r else None

    def list(self, hidden: bool = False) -> list[dict]:
        """The people the operator manages. hidden=True adds the Public Preview person, for a list of names that only turns ids into words (the audit log, storage)."""
        kinds = {r["name"]: r["kind"] for r in self.ix.q("SELECT name,kind FROM roles")}
        users = self.ix.q(f"SELECT {PERSON} FROM users" + ("" if hidden else " WHERE hidden=0") + " ORDER BY name COLLATE NOCASE")
        for u in users:
            self._dress(u, kinds)
            u["machines"] = [r["vm_id"] for r in self.ix.q("SELECT vm_id FROM keywraps WHERE subject=?", "u:" + u["id"])]
        return users

    def set_disabled(self, uid: str, flag: bool):
        self.get(uid)
        self.ix.x("UPDATE users SET disabled=? WHERE id=?", int(flag), uid)

    def set_role(self, uid: str, role: str):
        r = self.role(role)
        u = self.get(uid)
        self.ix.x("UPDATE users SET role=? WHERE id=?", r["name"], uid)
        if r["machine"] == "kiosk" and not u["sites"]:                 # moved into a browser-only role: start from that role's list
            self.ix.x("UPDATE users SET sites=? WHERE id=?", json.dumps(r["sites"]), uid)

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

    # ---- invitations: the administrator never holds anything that could open a person's machines ---------------------------------
    def invite(self, name: str, role: str, password: str, display: str = "", recovery: bool = False, days: int = 7, sites=None):
        """Adds a person who has not signed in yet. Their key pair does not exist until they choose their own password, so what the administrator
        typed here (the first password) can only prove who they are; it can never unlock a machine. Returns (person, recovery_code or None)."""
        name = (name or "").strip()
        if not NAME_RE.match(name):
            raise PolicyError("A user name is 3 to 40 letters, digits, dots, dashes, underscores or @, and starts with a letter or digit.")
        role_row = self.role(role)
        role = role_row["name"]
        check_policy(password, "password")
        if self.ix.q("SELECT 1 FROM users WHERE name=? COLLATE NOCASE", name):
            raise PolicyError("That user name is taken.")
        if role_row["machine"] == "kiosk":                       # their own copy of the role's list, so later changes to the role don't move what they already have
            mine = clean_sites(sites) if sites is not None else role_row["sites"]
        elif sites:
            raise PolicyError("Web sites only apply to a role that gets the browser-only machine.")
        else:
            mine = []
        display = re.sub(r"[\x00-\x1f]", "", display or "").strip()[:60]
        code, recpub = new_recovery_key() if recovery else (None, "")
        c, now = self.cfg, time.time()
        uid, salt = uuid.uuid4().hex[:10], os.urandom(16)
        kek = derive(password, salt, c.kdf_t, c.kdf_m, c.kdf_p)
        self.ix.x("INSERT INTO users(id,name,display,role,state,salt,kt,km,kp,pub,wrapped_priv,disabled,created,expires,recpub,sites) VALUES(?,?,?,?,'invited',?,?,?,?,'',?,0,?,?,?,?)",
                  uid, name, display, role, salt.hex(), c.kdf_t, c.kdf_m, c.kdf_p, wrap(kek, INVITE, b"invite:" + uid.encode()).hex(), now, now + days * 86400, recpub,
                  json.dumps(mine))
        return self.get(uid), code

    def set_sites(self, uid: str, sites) -> list[dict]:
        """A person's own bookmark list (browser-only machines)."""
        u = self.get(uid)
        if self.role(u["role"])["machine"] != "kiosk":
            raise PolicyError(f"{u['name']}'s role does not get the browser-only machine.")
        mine = clean_sites(sites)
        self.ix.x("UPDATE users SET sites=? WHERE id=?", json.dumps(mine), uid)
        return mine

    def reinvite(self, uid: str, password: str, days: int = 7) -> dict:
        u = self.get(uid)
        if u["state"] != "invited":
            raise PolicyError(f"{u['name']} has already set up their account. A forgotten password cannot be reset: it protects their machines' keys.")
        check_policy(password, "password")
        c, salt = self.cfg, os.urandom(16)
        self.ix.x("UPDATE users SET salt=?,kt=?,km=?,kp=?,wrapped_priv=?,expires=? WHERE id=?", salt.hex(), c.kdf_t, c.kdf_m, c.kdf_p,
                  wrap(derive(password, salt, c.kdf_t, c.kdf_m, c.kdf_p), INVITE, b"invite:" + uid.encode()).hex(), time.time() + days * 86400, uid)
        return self.get(uid)

    def activate(self, uid: str, old: str, new: str) -> bytes:
        """The person's first act: choose their own password. Only now is their key pair made. Returns the private key for their session."""
        r = self.ix.q("SELECT * FROM users WHERE id=?", uid)
        if not r:
            raise KeyError(uid)
        u = r[0]
        if u["state"] != "invited":
            raise LoginError("This account is already set up.")
        try:
            ok = unwrap(derive(old or "", bytes.fromhex(u["salt"]), u["kt"], u["km"], u["kp"]), bytes.fromhex(u["wrapped_priv"]), b"invite:" + uid.encode()) == INVITE
        except InvalidTag:
            ok = False
        if not ok:
            raise LoginError("Wrong password.")
        check_policy(new, "password")
        if new == old:
            raise PolicyError("Choose a password of your own, different from the one you were given.")
        c, salt = self.cfg, os.urandom(16)
        priv = X25519PrivateKey.generate()
        raw = priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
        self.ix.x("UPDATE users SET salt=?,kt=?,km=?,kp=?,pub=?,wrapped_priv=?,state='active',expires=0 WHERE id=?", salt.hex(), c.kdf_t, c.kdf_m, c.kdf_p,
                  priv.public_key().public_bytes(**_RAW).hex(), wrap(derive(new, salt, c.kdf_t, c.kdf_m, c.kdf_p), raw, b"user:" + uid.encode()).hex(), uid)
        return raw

    def recpub(self, uid: str) -> str:
        r = self.ix.q("SELECT recpub FROM users WHERE id=?", uid)
        return r[0]["recpub"] if r else ""

    # ---- logging in -----------------------------------------------------------------------------------------------------
    def _throttle(self, name: str):
        now = time.time()
        k = name.lower()
        if len(self._fails) > 5000:                                 # names come from strangers: forget the ones whose window has passed, so the table cannot grow without end
            for n in [n for n, v in self._fails.items() if not v or now - v[-1] > self.WINDOW]:
                self._fails.pop(n, None)
        f = self._fails[k] = [t for t in self._fails.get(k, []) if now - t < self.WINDOW]
        if len(f) >= self.MAX_FAILS:
            raise Throttled(f"Too many failed attempts. Try again in {int(self.WINDOW - (now - f[0]))} seconds.")

    def authenticate(self, name: str, password: str):
        """Returns (user, private_key). Unknown user and wrong password look identical, and both cost the same time."""
        name = (name or "").strip()[:120]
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
            invited = u["state"] == "invited"
            blob = unwrap(kek, bytes.fromhex(u["wrapped_priv"]), (b"invite:" if invited else b"user:") + u["id"].encode())
            if invited and blob != INVITE:
                raise InvalidTag()
            priv = None if invited else blob              # an invited person has no key yet: they get one when they choose their own password
        except InvalidTag:
            with self._mu:
                self._fails.setdefault(name.lower(), []).append(time.time())
            raise LoginError("Wrong user name or password.")
        with self._mu:
            self._fails.pop(name.lower(), None)
        if invited and u["expires"] and time.time() > u["expires"]:
            raise LoginError("This invitation has expired. Ask your administrator for a new one.")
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

    @staticmethod
    def make_recovery(vid: str, dek: bytes) -> tuple[str, str]:
        """(a one-time recovery code, the wrap of the key that the code opens). Nothing is stored yet, and the code itself never is."""
        secret = os.urandom(20)
        s = base64.b32encode(secret).decode().rstrip("=")
        return "-".join(s[i:i + 8] for i in range(0, len(s), 8)), wrap(hkdf(secret, "vmos-recovery:" + vid), dek, vid.encode()).hex()

    def add_recovery(self, vid: str, dek: bytes) -> str:
        """Returns a one-time recovery code. Only a wrap of the key is stored, never the code."""
        code, blob = self.make_recovery(vid, dek)
        self.ix.x("INSERT OR REPLACE INTO keywraps(vm_id,subject,blob,created) VALUES(?,?,?,?)", vid, "recovery", blob, time.time())
        return code

    def give_recovery(self, vid: str, pubhex: str, dek: bytes):
        """Seal a machine's key to a recovery key that was made earlier (see new_recovery_key). Only the public half is needed."""
        self.ix.x("INSERT OR REPLACE INTO keywraps(vm_id,subject,blob,created) VALUES(?,?,?,?)", vid, "recovery",
                  seal(bytes.fromhex(pubhex), dek, vid.encode()).hex(), time.time())

    def has_recovery(self, vid: str) -> bool:
        return bool(self.ix.q("SELECT 1 FROM keywraps WHERE vm_id=? AND subject='recovery'", vid))

    def open_recovery(self, vid: str, code: str):
        r = self.ix.q("SELECT blob FROM keywraps WHERE vm_id=? AND subject='recovery'", vid)
        if not r:
            return None
        try:
            s = re.sub(r"[^A-Z2-7]", "", (code or "").upper())
            secret, blob = base64.b32decode(s + "=" * (-len(s) % 8)), bytes.fromhex(r[0]["blob"])
            if len(blob) > 80:                                    # sealed to a recovery key made in advance
                return open_seal(secret, blob, vid.encode())
            return unwrap(hkdf(secret, "vmos-recovery:" + vid), blob, vid.encode())
        except (InvalidTag, ValueError):
            return None
