"""Inviting a real Yado One account (an administrator, or any local account) by e-mail.

Unlike the Public Preview sign-up (vmos/signup.py), this creates a normal local account that an administrator adds from the console. The administrator enters the
person's name, role and e-mail; Yado One creates the account in the "invited" state (no key pair yet, exactly as `accounts.invite` does) and e-mails a one-time
link. The link opens a page where the new person chooses their own strong password, which is the first act that makes their key pair (`accounts.activate`). The
administrator never sees or sets the password, so a stolen console session cannot learn it, and nothing secret is ever e-mailed.

Security, same shape as the Preview sign-up:
  * the link holds a random 256-bit token; only its SHA-256 is kept; it is single use, expires after one hour, and is burned after a few weak-password tries;
  * the pending record (the token hash, the account id and its throw-away first password) lives in the vault's encrypted index and is deleted on use or expiry;
  * the "first password" kept there is only an invite proof: by the account model it can prove who the person is but can never unlock a machine;
  * when the person sets their password their account is marked for first-login phone enrollment (kv firstphone:<id>), so the console walks them through pairing a phone.

Creating the account itself needs the admin password (core.admin), is audited, and goes through the normal `accounts.invite`, so roles, keys and recovery codes behave
exactly as a console-created account does.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time

from .accounts import make_password
from .crypto import PolicyError, check_policy
from .limits import Limiter
from .mailer import ADDR_RE, MailError, Mailer

TTL = 60 * 60                       # the link works for one hour
INVITE_DAYS = 2                     # the invited account itself lingers this long before it expires; a fresh link can be sent meanwhile
TRIES = 5                          # weak-password tries on one link before it is burned
MAX_PENDING = 2000
ENROLL_KV = "firstphone:"          # kv flag: this account should be offered phone enrollment at its first sign-in


class StaffInviteError(PolicyError):
    pass


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def norm_email(s: str) -> str:
    e = (s or "").strip()
    if not ADDR_RE.match(e) or len(e) > 254:
        raise StaffInviteError("That does not look like an e-mail address.")
    return e


class StaffInvite:
    def __init__(self, core, clock=time.time, background=None):
        self.c, self.now = core, clock
        self.mail = Mailer(core)
        self.lim = Limiter(clock)
        self.mu = threading.RLock()
        self.background = background or (lambda fn: threading.Thread(target=fn, daemon=True).start())

    # ---- plumbing ----------------------------------------------------------------------------------------------------------------
    def _kv(self, k, d=""):
        try:
            return self.c.index.kv_get(k) or d
        except Exception:
            return d

    def base(self) -> str:
        """The public address links are built from (shared with the Preview sign-up): e.g. https://staging.yado.one."""
        return self._kv("signup:base", "")

    def ready(self) -> bool:
        return bool(self.c.index and self.c.vault.unlocked and self.base() and self.mail.ready())

    def _pending(self) -> dict:
        try:
            d = json.loads(self._kv("staffinvite:pending", "{}") or "{}")
        except ValueError:
            d = {}
        now = self.now()
        return {k: v for k, v in d.items() if v.get("exp", 0) > now}

    def _save_pending(self, d: dict):
        if len(d) > MAX_PENDING:
            for k in sorted(d, key=lambda k: d[k]["exp"])[:len(d) - MAX_PENDING]:
                d.pop(k)
        self.c.index.kv_set("staffinvite:pending", json.dumps(d))

    def _issue(self, uid: str, firstpw: str, email: str) -> str:
        """Record a one-time link for this invited account and return the token to e-mail."""
        token = secrets.token_urlsafe(32)
        with self.mu:
            d = {k: v for k, v in self._pending().items() if v.get("uid") != uid}        # any older link for this account stops working
            d[_h(token)] = {"uid": uid, "pw": firstpw, "email": email, "exp": self.now() + TTL, "tries": 0}
            self._save_pending(d)
        return token

    def _send(self, email: str, token: str, name: str, resend: bool):
        base = self.base()
        again = " (a new link; any earlier one has stopped working)" if resend else ""
        text = (f"Hello,\n\nYou have been given a Yado One account ({name}).{again} Open this link within one hour and choose your own password to finish setting it up:\n\n"
                f"{base}/join#t={token}\n\nThe link works once and expires in one hour. No password is in this message; you choose your own. "
                "If you were not expecting this, you can ignore it \u2014 nothing happens without the link.\n\nYado One\n")
        try:
            self.mail.send(email, "Set up your Yado One account", text)
        except MailError as er:
            try:
                self.c.audit.log("staffinvite.mail_failed", why=str(er)[:120])
            except Exception:
                pass

    # ---- the administrator adds someone -------------------------------------------------------------------------------------------
    def invite(self, name: str, role: str, email: str, admin_pw, display: str = "", recovery: bool = False) -> dict:
        """Create an invited local account and e-mail a one-time link. Needs the admin password; audited. Returns the account and any recovery code."""
        self.c.admin(admin_pw, "person.invite_email", user=name, role=role)
        e = norm_email(email)
        if not self.ready():
            raise StaffInviteError("E-mail invitations need the public address and the mail server set up first (Developers page).")
        if not self.lim.allow("staffinvite:all:h", 60, 3600):
            raise StaffInviteError("Too many invitations in a short time. Please try again shortly.")
        firstpw = make_password()
        with self.c.mu:
            person, code = self.c.accounts.invite(name, role, firstpw, display=display, recovery=recovery, days=INVITE_DAYS)
            self.c.index.save()
        token = self._issue(person["id"], firstpw, e)
        self.c.index.save()
        self.background(lambda: self._send(e, token, person["name"], resend=False))
        self.c.audit.log("staffinvite.sent", user=person["name"], role=person["role"])
        return {"ok": True, "id": person["id"], "name": person["name"], "email": e, "recovery_code": code}

    def resend(self, uid: str, admin_pw) -> dict:
        """Send a fresh link to an account that is still waiting to be set up (new throw-away first password, new one-hour token)."""
        u = self.c.accounts.get(uid)
        self.c.admin(admin_pw, "person.invite_resend", user=u["name"])
        if u["state"] != "invited":
            raise StaffInviteError(f"{u['name']} has already set up their account.")
        p = next((v for v in self._pending().values() if v.get("uid") == uid), None)
        email = (p or {}).get("email")
        if not email:
            raise StaffInviteError("There is no e-mail address on file for this invitation. Add the person again with their e-mail.")
        if not self.ready():
            raise StaffInviteError("E-mail invitations need the public address and the mail server set up first (Developers page).")
        firstpw = make_password()
        with self.c.mu:
            self.c.accounts.reinvite(uid, firstpw, days=INVITE_DAYS)
            self.c.index.save()
        token = self._issue(uid, firstpw, email)
        self.c.index.save()
        self.background(lambda: self._send(email, token, u["name"], resend=True))
        self.c.audit.log("staffinvite.resent", user=u["name"])
        return {"ok": True, "id": uid, "name": u["name"]}

    # ---- the new person sets their password ---------------------------------------------------------------------------------------
    def page(self) -> dict:
        """What the public /join page may know (nothing about any address or account)."""
        return {"ready": bool(self.c.vault.unlocked and self.c.index)}

    def claim(self, token: str, password: str, ip: str) -> dict:
        """Open the link, choose a password, and the account's key pair is made. The link dies on use."""
        if not self.lim.allow(f"staffclaim:{ip}", 20, 3600):
            raise StaffInviteError("Too many tries from your network. Please try again later.")
        if not self.c.vault.unlocked or self.c.accounts is None:
            raise StaffInviteError("Yado One is locked right now. Try again in a moment.")
        bad = StaffInviteError("This link has expired or was already used. Ask your administrator for a new one.")
        with self.mu, self.c.mu:
            d = self._pending()
            k = _h(token or "")
            p = d.get(k)
            if not p:
                raise bad
            try:
                check_policy(password or "", "password")
            except PolicyError as e:
                p["tries"] += 1
                if p["tries"] >= TRIES:
                    d.pop(k)
                self._save_pending(d)
                raise StaffInviteError(str(e)) from None
            uid = p["uid"]
            u = self.c.accounts.get(uid)
            if u["state"] != "invited":                       # already set up (or claimed on another tab): burn the link
                d.pop(k)
                self._save_pending(d)
                raise bad
            try:
                self.c.accounts.activate(uid, p["pw"], password)   # the key pair is made now; the return (the private key) is not kept here
            except Exception:
                raise bad
            d.pop(k)                                          # used: the link is dead from here
            self._save_pending(d)
            self.c.index.kv_set(ENROLL_KV + uid, "1")          # offer phone enrollment at first sign-in
            self.c.index.save()
        self.c.audit.log("staffinvite.claimed", user=u["name"])
        return {"ok": True, "name": u["name"]}

    # ---- first-login phone enrollment flag ---------------------------------------------------------------------------------------
    def wants_enroll(self, uid: str) -> bool:
        return bool(self._kv(ENROLL_KV + uid))

    def clear_enroll(self, uid: str):
        try:
            self.c.index.kv_set(ENROLL_KV + uid, "")
            self.c.index.save()
        except Exception:
            pass
