"""Joining the Public Preview by e-mail, and the switch for the old portal sign-in page.

How a visitor joins. They type their e-mail address on /preview. If sign-up is on and mail is set up, a one-time link is e-mailed: it works once, for 15 minutes, and opens a page where the visitor
chooses their own password (nothing secret is ever e-mailed). The password is never stored; the account is made from it, like any other person's, and is hidden from Directory Services. The same
page answers the same words whether or not the address is already known, so it cannot be used to find out who has signed up. A known address gets a link that sets a new password instead.

A visitor's own password keeps working for the access window set on the Developers page (24 hours by default; 0 turns this off). Past it, the scheduler drops them the same way the administrator's
own Remove button does -- their session ends and the account is gone -- so getting back in needs a fresh link, the same "known address" path as changing a forgotten password. The e-mailed link
says so too (unless the window is off), so a visitor is not caught out days later by a password that has quietly stopped working.

Protection for a page that anyone on the internet can use:
  * the answer never depends on the e-mail address (same words, and the mail is sent in the background so the time does not tell either);
  * limits on each network address (links asked for, and attempts to use a link), on each e-mail address (a gap, and a few a day, so nobody can fill a stranger's inbox), and on the whole page (so a
    flood from many addresses cannot make the mail account send thousands of messages);
  * the link holds a random 256-bit token; only its SHA-256 is kept; it is single use, expires, and is burned after a few wrong passwords;
  * the link's web address comes from a setting the administrator typed, never from the request, so a forged Host header cannot send a poisoned link;
  * a hidden field that real people leave empty; at most MAX_MEMBERS accounts and MAX_PENDING open links.

The portal sign-in page (/portal) can be switched off from the Developers page. While it is off, only the Public Preview's people can sign in there; everyone else gets the same "wrong name or
password" answer, and /portal and the main address go to /preview. The administrator's own sign-in is /admin and is never affected.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from urllib.parse import urlparse

from .crypto import PolicyError, check_policy
from .limits import Limiter
from .mailer import ADDR_RE, MailError, Mailer

TTL = 15 * 60                                       # a link works for fifteen minutes
MAX_PENDING, MAX_MEMBERS = 3000, 2000
TRIES = 5                                           # wrong passwords (too weak) on one link before it is burned
SAME = "If that address can be used, a link to set your password is on its way. It works once and for 15 minutes. Check your spam folder too."
ACCESS_TTL_DEFAULT_HOURS = 24                       # a visitor who joined by e-mail keeps their password for this long, then needs a new link; 0 means it never expires on its own
ACCESS_TTL_MAX_HOURS = 24 * 90                      # a generous outer bound (90 days) against a typo, not a feature in itself


class SignupError(PolicyError):
    pass


def norm_email(s: str) -> str:
    e = (s or "").strip().lower()
    if len(e) > 120 or not ADDR_RE.match(e) or ".." in e:
        raise SignupError("That does not look like an e-mail address.")
    return e


def member_name(email: str) -> str:
    """The account name for an e-mail address: a fixed-length hash, so any address fits the name rules and the address is not shown in lists and logs."""
    return "pv-" + hashlib.sha256(email.encode()).hexdigest()[:30]


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _hours_text(hours: float) -> str:
    """"24 hours", "1 hour", "1.5 hours" -- plain words for the e-mail, never "24.0"."""
    n = int(hours) if hours == int(hours) else hours
    return f"{n} hour" + ("" if n == 1 else "s")


class Signup:
    def __init__(self, core, clock=time.time, background=None):
        self.c, self.now = core, clock
        self.mail = Mailer(core)
        self.lim = Limiter(clock)
        self.mu = threading.RLock()
        self.background = background or (lambda fn: threading.Thread(target=fn, daemon=True).start())

    # ---- settings ------------------------------------------------------------------------------------------------------------------
    def _kv(self, k, d=""):
        return self.c.index.kv_get(k, d)

    def portal_open(self) -> bool:
        return bool(self.c.index) and self._kv("portal:open", "1" if self.c.cfg.portal_default_open else "0") == "1"

    def set_portal_open(self, on: bool):
        self.c.index.kv_set("portal:open", "1" if on else "0")
        self.c.index.save()
        if not on:                                   # people already signed in at the portal are signed out (the Preview's people and administrators are not)
            p, pv = self.c.portal, self.c.previewer
            if p:
                for s in list(p.sessions.values()):
                    if s.kind != "admin" and not pv.is_preview(s.uid):
                        p.end_by_sid(s.sid)
        self.c.audit.log("portal.switch", open=bool(on))

    def on(self) -> bool:
        return self._kv("signup:on", "1") != "0"

    def base(self) -> str:
        return self._kv("signup:base", "")

    def shared_on(self) -> bool:
        """May people still sign in as the shared "Preview" (one password for everybody)? Off leaves only visitors with their own e-mail address."""
        return self._kv("signup:shared", "1") != "0"

    def ttl_hours(self) -> float:
        """How long a visitor's own password keeps working after they join or last set a new one. 0 means it never expires on its own (the old behavior)."""
        try:
            return max(0.0, float(self._kv("signup:ttl_hours", str(ACCESS_TTL_DEFAULT_HOURS)) or 0))
        except ValueError:
            return ACCESS_TTL_DEFAULT_HOURS

    def set_settings(self, on: bool, base: str | None, shared: bool | None = None, ttl_hours: float | None = None):
        if base is not None:
            base = (base or "").strip().rstrip("/")
            if base:
                u = urlparse(base)
                if u.scheme != "https" or not u.hostname or u.username or u.password or u.path or u.query or u.fragment or " " in base:
                    raise SignupError("The public address is the plain https address of this site, for example https://yado.one")
            self.c.index.kv_set("signup:base", base)
        self.c.index.kv_set("signup:on", "1" if on else "0")
        if shared is not None:
            self.c.index.kv_set("signup:shared", "1" if shared else "0")
        if ttl_hours is not None:
            try:
                ttl_hours = float(ttl_hours)
            except (TypeError, ValueError):
                raise SignupError("That is not a number of hours.") from None
            if not (0 <= ttl_hours <= ACCESS_TTL_MAX_HOURS):
                raise SignupError(f"Pick a number of hours from 0 (never expires) to {ACCESS_TTL_MAX_HOURS:,}.")
            self.c.index.kv_set("signup:ttl_hours", str(ttl_hours))
        self.c.index.save()
        if shared is False and self.c.previewer.uid():             # people already in through the shared password are signed out
            self.c.previewer.end_sessions(self.c.previewer.uid())
        self.c.audit.log("preview.signup_switch", on=bool(on), shared=self.shared_on(), ttl_hours=self.ttl_hours())

    def available(self) -> bool:
        """Is the sign-up form working? (The Public Preview is on, the switch is on, and mail and the address are set.)"""
        c = self.c
        return bool(c.index and c.vault.unlocked and c.previewer.enabled() and self.on() and self.base() and self.mail.ready())

    def page(self) -> dict:
        """What the public /preview page may know."""
        ok = bool(self.c.vault.unlocked and self.c.index)
        return {"open": ok and self.c.previewer.enabled(), "signup": ok and self.available(), "portal": ok and self.portal_open(), "shared": ok and self.shared_on(),
                "ttl_hours": self.ttl_hours() if ok else 0}

    def status(self) -> dict:
        pv = self.c.previewer
        return {"on": self.on(), "shared": self.shared_on(), "base": self.base(), "mail": self.mail.public(), "portal_open": self.portal_open(), "available": self.available(),
                "ttl_hours": self.ttl_hours(),
                "members": [{"id": u, "email": m["email"], "at": m["at"]} for u, m in sorted(pv.members().items(), key=lambda kv: -kv[1]["at"])][:500], "count": len(pv.members())}

    # ---- asking for a link ---------------------------------------------------------------------------------------------------------
    def _pending(self) -> dict:
        try:
            d = json.loads(self._kv("signup:pending", "{}") or "{}")
        except ValueError:
            d = {}
        now = self.now()
        return {k: v for k, v in d.items() if v.get("exp", 0) > now}

    def _save_pending(self, d: dict):
        if len(d) > MAX_PENDING:
            for k in sorted(d, key=lambda k: d[k]["exp"])[:len(d) - MAX_PENDING]:
                d.pop(k)
        self.c.index.kv_set("signup:pending", json.dumps(d))

    def request_link(self, email: str, ip: str, trap: str = "") -> dict:
        """The one answer for every case. Raises only for things about the caller's own network (too many from one address), never about the e-mail address."""
        if not self.lim.allow(f"ip:{ip}", 5, 3600) or not self.lim.allow(f"ipd:{ip}", 15, 86400):
            raise SignupError("Too many requests from your network. Please try again later.")
        if trap:                                                   # a bot filled in the hidden field
            return {"ok": True, "message": SAME}
        try:
            e = norm_email(email)
        except SignupError:
            return {"ok": True, "message": SAME}                   # not an address: same words, nothing sent
        if not self.available():
            self.c.audit.log("preview.signup_unavailable")
            return {"ok": True, "message": SAME}
        key = hashlib.sha256(e.encode()).hexdigest()[:24]
        if not self.lim.gap_ok(f"em:{key}", 120) or not self.lim.allow(f"emd:{key}", 3, 86400) or not self.lim.allow("all:h", 40, 3600) or not self.lim.allow("all:d", 200, 86400):
            self.c.audit.log("preview.signup_limited")
            return {"ok": True, "message": SAME}
        self.lim.allow(f"em:{key}", 10**6, 86400)                  # remember this send (for the two-minute gap)
        token = secrets.token_urlsafe(32)
        known = any(m["email"] == e for m in self.c.previewer.members().values())
        with self.mu:
            d = {k: v for k, v in self._pending().items() if v.get("email") != e}      # an older link for the same address stops working
            d[_h(token)] = {"email": e, "exp": self.now() + TTL, "tries": 0, "reset": known}
            self._save_pending(d)
        base = self.base()
        self.background(lambda: self._send(e, base, token, known))
        return {"ok": True, "message": SAME}

    def _send(self, e: str, base: str, token: str, known: bool):
        what = "set a new password for your" if known else "join the"
        ttl = self.ttl_hours()
        expiry = f" Once you sign in, it works for {_hours_text(ttl)}; after that you will need to ask for a new link the same way." if ttl else ""
        text = (f"Hello,\n\nSomeone asked to {what} Yado One Public Preview with this e-mail address. If that was you, open this link within 15 minutes and choose your own password:\n\n"
                f"{base}/preview#t={token}\n\nThe link works once. Nothing was changed yet, and no password is in this message.{expiry} If it was not you, ignore this e-mail: nothing happens without the link.\n\n"
                "Yado One\n")
        try:
            self.mail.send(e, "Your Yado One Public Preview link", text)
        except MailError as er:
            try:
                self.c.audit.log("preview.signup_mail_failed", why=str(er)[:120])
            except Exception:
                pass

    # ---- using a link --------------------------------------------------------------------------------------------------------------
    def claim(self, token: str, password: str, ip: str) -> dict:
        c, pv = self.c, self.c.previewer
        if not self.lim.allow(f"claim:{ip}", 20, 3600):
            raise SignupError("Too many tries from your network. Please try again later.")
        if not c.vault.unlocked or c.accounts is None or not pv.enabled():
            raise SignupError("The Public Preview is not open right now.")
        bad = SignupError("This link has expired or was already used. Ask for a new one.")
        p0 = self._pending().get(_h(token or ""))                     # a person made again is signed out first, before any lock is taken (the portal's lock is never taken while holding the core's)
        if p0:
            for u, m in list(pv.members().items()):
                if m["email"] == p0["email"]:
                    pv.end_sessions(u)
        with self.mu, c.mu:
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
                raise SignupError(str(e)) from None
            e = p["email"]
            name, ms = member_name(e), pv.members()
            old = next((u for u, m in ms.items() if m["email"] == e), "")
            if not old and len(ms) >= MAX_MEMBERS:
                raise SignupError("The Public Preview is full right now. Please try again later.")
            d.pop(k)                                               # used: from here the link is dead, whatever happens next
            self._save_pending(d)
            if old:                                                # a new password: the person is made again (nothing of theirs is kept in the Preview)
                pv.drop_member(old)
                c.accounts.delete(old)
            role = pv.role()
            if not role:
                raise SignupError("The Public Preview is not open right now.")
            u = c.accounts.create(name, password, role, hidden=True)
            pv.add_member(u["id"], e)
            c.index.save()
        c.audit.log("preview.joined", user=name, again=bool(old))
        return {"ok": True, "email": e}

    def login_name(self, typed: str) -> str:
        """What the sign-in boxes accept: an e-mail address of a Preview member, or an ordinary user name (a real account of that name wins)."""
        t = (typed or "").strip()
        if "@" in t and len(t) <= 120 and not self.c.accounts.by_name(t):
            try:
                cand = member_name(norm_email(t))
            except SignupError:
                return t
            if self.c.accounts.by_name(cand):                    # only a visitor who really joined; anything else (a domain name like Pete@CORP.local) goes on as typed
                return cand
        return t

    def _drop_silently(self, uid: str) -> bool:
        """The removal that remove() and expire_stale() share -- ending sessions, dropping the member, deleting the account -- without its own audit line, so a caller that drops several at
        once can log one line for all of them rather than flooding the log one entry at a time."""
        c, pv = self.c, self.c.previewer
        if uid not in pv.members():
            return False
        pv.end_sessions(uid)
        with self.mu, c.mu:
            pv.drop_member(uid)
            try:
                c.accounts.delete(uid)
            except KeyError:
                pass
            c.index.save()
        return True

    def remove(self, uid: str) -> bool:
        ok = self._drop_silently(uid)
        if ok:
            self.c.audit.log("preview.member_removed")
        return ok

    def expire_stale(self) -> int:
        """Drops every visitor whose own e-mail access has outlasted the access window (ttl_hours) -- same cleanup as remove(), just automatic and logged as an expiry rather than
        something the administrator did by hand. Called from the scheduler every so often; 0 hours (never expires) makes this a no-op, as does a locked vault."""
        if not self.c.index or not self.c.accounts:
            return 0
        ttl = self.ttl_hours()
        if not ttl:
            return 0
        cutoff = self.now() - ttl * 3600
        stale = [uid for uid, m in self.c.previewer.members().items() if m.get("at", 0) < cutoff]
        for uid in stale:
            self._drop_silently(uid)
        if stale:
            self.c.audit.log("preview.member_expired", count=len(stale))
        return len(stale)

    def test_mail(self, to: str):
        e = norm_email(to)
        self.mail.send(e, "Yado One test message", "This is a test from the Yado One Developers page. If you can read it, mail is working.\n")
