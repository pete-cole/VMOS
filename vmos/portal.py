"""The user portal: who is signed in, which machine is theirs, and whose machine gets the one awake slot.

A person signs in with their own password. That opens their private key, which is kept in this process's memory for as long as the session lives
and is what opens the key of their machine. Locking or signing out freezes the machine (its memory goes to disk, encrypted) and forgets the key.

There is room for one awake machine at a time (one QEMU process). When two people want it, the second one waits in line and is handed the slot
the moment the first locks, signs out or goes idle.
"""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass

from .accounts import LoginError, Throttled
from .core import NoRoom, VMLocked, VMOSError


class PortalAuth(Exception):
    """Not signed in (or the session ended)."""


class PortalLocked(Exception):
    """Signed in, but the session is locked: the password must be typed again."""


class PortalMustChange(Exception):
    """A new person's first password only lets them choose their own. Nothing else is open to them until they have."""


@dataclass
class Sess:
    token: str
    sid: str                    # a public handle (shown to the operator); the token itself never leaves the person's browser
    uid: str
    name: str
    role: str
    priv: bytearray | None
    created: float
    active: float               # last real input from the person
    locked: bool = False
    wants: str | None = None    # machine they are waiting for
    note: str = ""              # something to tell them on their next look (e.g. why they were not let in)
    kind: str = "user"          # user / admin / auditor, from their role
    pending: bool = False       # invited and has not yet chosen their own password: no key exists yet
    idle: int = 0               # this role's own idle lock and longest session (0 = the system's setting)
    maxs: int = 0
    domain: bool = False        # a domain account (checked by the directory): it has no key of its own, and its machine is a computer of the domain


class Portal:
    def __init__(self, core, clock=time.time):
        self.core, self.now = core, clock
        self.mu = threading.RLock()
        self.sessions: dict[str, Sess] = {}
        self.queue: list[str] = []                   # tokens, first come first served
        self.room_why: dict[str, str] = {}           # token -> why that person's machine is waiting for room on the server (see capacity.py)
        self.runs: dict[str, str] = {}               # token -> the machine the portal woke for that session (one each; several people's machines may be awake at once)
        self._last_fail_log = 0.0
        self._stop = threading.Event()
        self._thread = None

    @property
    def running(self):
        """(token, machine) of the first machine the portal woke, or None. (Kept for code that thinks of the one awake slot; see `runs` for all of them.)"""
        return next(iter(self.runs.items()), None)

    # ---- timing ------------------------------------------------------------------------------------------------------
    @property
    def idle_s(self):
        return self.core.cfg.portal_idle_s

    @property
    def max_s(self):
        return self.core.cfg.portal_max_s

    def _apply(self, s, u):
        s.name, s.role, s.kind, s.pending = u["name"], u["role"], u["kind"], bool(u.get("invited"))
        try:
            r = self.core.accounts.role(u["role"])
            s.idle, s.maxs = r["idle_s"], r["max_s"]
        except Exception:
            s.idle = s.maxs = 0

    def idle_for(self, s):
        return s.idle or self.idle_s

    def max_for(self, s):
        return s.maxs or self.max_s

    def start(self):
        if self._thread:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="vmos-portal")
        self._thread.start()

    def stop(self):
        self._stop.set()
        self.clear("platform locked")
        self._thread = None

    def _loop(self):
        while not self._stop.wait(5):
            try:
                self.sweep()
            except Exception as e:                    # never let the sweeper die
                try:
                    self.core.audit.log("portal.error", err=str(e)[:200])
                except Exception:
                    pass

    # ---- signing in and out --------------------------------------------------------------------------------------------
    def _domain_name(self, name):
        """True when this sign-in is the domain's: written NETBIOS\\name or name@realm, or a plain name that no local account has."""
        d = self.core.domacc
        if d is None or not d.wants(name):
            return False
        return d.explicit(name) or self.core.accounts.by_name(str(name or "").strip()) is None

    def _login_domain(self, name, password):
        c = self.core
        try:
            r = c.domacc.verify(name, password)
        except (LoginError, Throttled) as e:
            now = time.time()
            if isinstance(e, LoginError) and now - self._last_fail_log > 2:
                self._last_fail_log = now
                c.audit.log("portal.login_failed", user=str(name or "")[:40], domain=True)
            raise
        t = self.now()
        s = Sess(secrets.token_urlsafe(32), secrets.token_hex(4), "dom:" + r["name"].lower(), r["name"], "domain", None, t, t, kind="user", domain=True)
        with self.mu:
            self.sessions[s.token] = s
        c.audit.log("portal.login", actor=s.uid, user=r["name"], domain=True)
        return s

    def login(self, name, password):
        c = self.core
        if not c.vault.unlocked or c.accounts is None:
            raise PortalAuth("The system is sealed. Ask the person who runs it to unlock it.")
        if self._domain_name(name):
            return self._login_domain(name, password)
        try:
            user, priv = c.accounts.authenticate(name, password)
        except (LoginError, Throttled) as e:
            now = time.time()
            if isinstance(e, LoginError) and now - self._last_fail_log > 2:      # one line per couple of seconds at most, so guessing cannot flood the log
                self._last_fail_log = now
                c.audit.log("portal.login_failed", user=str(name or "")[:40])
            raise
        t = self.now()
        s = Sess(secrets.token_urlsafe(32), secrets.token_hex(4), user["id"], user["name"], user["role"], bytearray(priv) if priv is not None else None, t, t)
        self._apply(s, user)
        with self.mu:
            self.sessions[s.token] = s
        c.audit.log("portal.login", actor=user["id"], user=user["name"])
        return s

    def session(self, token, live=True):
        """The session behind a cookie. live=True also insists that it is unlocked and not idle."""
        with self.mu:
            s = self.sessions.get(token or "")
            if not s:
                raise PortalAuth("Please sign in.")
            c, now = self.core, self.now()
            if not c.vault.unlocked or now - s.created > self.max_for(s):
                self._end(s, "expired")
                self._drain()
                raise PortalAuth("Your session ended. Please sign in again.")
            if s.domain:
                if not (c.domacc and c.domacc.assigned_vm(s.name)):
                    self._end(s, "no computer")
                    self._drain()
                    raise PortalAuth("This account no longer has a computer. Ask the person who runs this system.")
            else:
                try:
                    u = c.accounts.get(s.uid)
                except KeyError:
                    u = None
                if not u or u["disabled"]:
                    self._end(s, "disabled")
                    self._drain()
                    raise PortalAuth("This account is no longer active.")
                self._apply(s, u)
            if live:
                if s.pending:
                    raise PortalMustChange("Choose your own password first.")
                if not s.locked and now - s.active > self.idle_for(s):
                    self._lock(s, "idle")
                    self._drain()
                if s.locked:
                    raise PortalLocked("Your session is locked. Type your password to continue.")
            return s

    def first_password(self, token, old, new):
        """A new person chooses their own password. That is the moment their key pair is made; then their machine starts being built."""
        with self.mu:
            s = self.sessions.get(token or "")
            if not s or not s.pending:
                raise PortalAuth("Please sign in.")
        c = self.core
        priv = c.accounts.activate(s.uid, old, new)
        c.index.save()
        with self.mu:
            s.priv, s.pending, s.active = bytearray(priv), False, self.now()
            self._apply(s, c.accounts.get(s.uid))
        c.audit.log("portal.activated", actor=s.uid, user=s.name)
        try:
            c.provision(s.uid)
        except VMOSError:
            pass                                                         # a role without a template: nothing to build, and the person is told so
        return s

    def touch(self, s):
        s.active = self.now()

    def logout(self, token):
        with self.mu:
            s = self.sessions.get(token or "")
            if s:
                self._end(s, "logout")
                self._drain()

    def lock(self, s):
        with self.mu:
            self._lock(s, "locked by user")
            self._drain()

    def unlock(self, token, password):
        with self.mu:
            s = self.sessions.get(token or "")
            if not s:
                raise PortalAuth("Please sign in.")
        if s.domain:
            r = self.core.domacc.verify(s.name, password)
            if "dom:" + r["name"].lower() != s.uid:
                raise LoginError("Wrong user name or password.")
            with self.mu:
                s.locked, s.active, s.note = False, self.now(), ""
            self.core.audit.log("portal.unlock", actor=s.uid, domain=True)
            return s
        user, priv = self.core.accounts.authenticate(s.name, password)
        if user["id"] != s.uid:
            raise LoginError("Wrong user name or password.")
        with self.mu:
            s.priv, s.locked, s.active, s.note = bytearray(priv) if priv is not None else None, False, self.now(), ""
        self.core.audit.log("portal.unlock", actor=s.uid)
        return s

    def clear(self, why="cleared"):
        """Everyone out, every private machine frozen and its key forgotten."""
        with self.mu:
            for s in list(self.sessions.values()):
                self._end(s, why)
            self.queue.clear()

    # ---- the one awake slot ----------------------------------------------------------------------------------------------
    def _wipe(self, s):
        if s.priv is not None:
            for i in range(len(s.priv)):
                s.priv[i] = 0
        s.priv = None

    def _freeze_for(self, s):
        """If the portal woke a machine for this person and it is still awake, freeze it and forget its key."""
        vid = self.runs.pop(s.token, None)
        if vid:
            try:
                self.core.lock_vm(vid)
            except Exception as e:
                self.core.audit.log("portal.freeze_failed", vm=vid, err=str(e)[:200])

    def _lock(self, s, why):
        if s.locked:
            return
        self._freeze_for(s)
        s.locked, s.wants = True, None
        self.room_why.pop(s.token, None)
        self._wipe(s)
        if s.token in self.queue:
            self.queue.remove(s.token)
        self.core.audit.log("portal.lock", actor=s.uid, why=why)

    def _end(self, s, why):
        self._freeze_for(s)
        self.room_why.pop(s.token, None)
        self._wipe(s)
        if s.token in self.queue:
            self.queue.remove(s.token)
        self.sessions.pop(s.token, None)
        try:
            self.core.audit.log("portal.logout", actor=s.uid, why=why)
        except Exception:
            pass

    def _mine(self, s):
        if s.domain:
            vid = self.core.domacc.assigned_vm(s.name) if self.core.domacc else None
            return {vid} if vid else set()
        ids = set()
        for v in self.core.index.vms():
            if s.uid in self.core.accounts.holders(v["id"]):
                ids.add(v["id"])
        pv = self.core.previewer
        if pv.is_preview(s.uid):
            ids = pv.own_ids(s.uid)                                      # the machine this visitor made, and the machines the administrator gave to Preview (not sealed: the administrator can open them too)
        sm = getattr(self.core, "smart", None)
        if sm:
            ids -= sm.hidden()                                           # a machine SmartSecurity quarantined and replaced with a clean one is not shown to its person any more
        return ids

    def _prune(self):
        """Forget machines that are not awake any more (they powered themselves off, or died): their key has no business staying in memory."""
        for tok, vid in list(self.runs.items()):
            if not self.sessions.get(tok) or not self.core.is_running(vid):
                self.runs.pop(tok, None)
                try:
                    self.core._forget_key(vid)
                except Exception:
                    pass

    def _running_session(self):
        """The session whose machine is awake right now, or None (and forget stale bookkeeping). With several awake at once: the first."""
        self._prune()
        tok = next(iter(self.runs), None)
        return self.sessions.get(tok) if tok else None

    def _stale(self, s):
        return self.now() - s.active > self.idle_for(s)

    def enter(self, s, vid):
        """Ask for your machine to be woken. Returns at once: it is either awake, or you are in line for it."""
        with self.mu:
            if s.locked or (s.priv is None and not s.domain):
                raise PortalLocked("Your session is locked. Type your password to continue.")
            if vid not in self._mine(s):
                raise VMLocked("That machine isn't assigned to you.")
            self.touch(s)
            s.wants, s.note = vid, ""
            if s.token not in self.queue:
                self.queue.append(s.token)
            self._drain()
            return self.state(s)

    def shutdown(self, s, force=False):
        """Switch the person's awake machine off, like the power button, then let go of its key. force=True pulls the plug (unsaved work inside is lost)."""
        with self.mu:
            if s.locked or (s.priv is None and not s.domain):
                raise PortalLocked("Your session is locked. Type your password to continue.")
            self.touch(s)
            vid = self.runs.get(s.token)
            if not (vid and self.core.is_running(vid)):
                raise VMOSError("Your machine isn't running.")
        c = self.core
        if force:
            c.stop_active(vid)
        else:
            try:
                c.shutdown_active(vid, timeout=40)
            except VMOSError as e:
                if "did not shut down" in str(e):
                    raise VMOSError("The machine didn't switch itself off. Save your work inside it and try again, or choose Force off.") from None
                raise
        with self.mu:
            self.runs.pop(s.token, None)
            c.audit.log("portal.shutdown", actor=s.uid, vm=vid, force=bool(force))
            c._forget_key(vid)
            self._drain()
        return self.state(s)

    def cancel(self, s):
        with self.mu:
            s.wants = None
            self.room_why.pop(s.token, None)
            if s.token in self.queue:
                self.queue.remove(s.token)

    def _start_for(self, s, vid):
        """Wake a person's machine (their key first). Raises, with the key forgotten again, when it cannot be started."""
        c = self.core
        if c.previewer.is_preview(s.uid) and c.previewer.held(vid):
            raise VMOSError("This machine is being put back to a clean copy. Please try again in a few minutes.")
        own = not s.domain and not (c.previewer.is_preview(s.uid) and not c.accounts.keyed(vid))
        if own:
            c.unlock_vm(vid, s.uid, bytes(s.priv))            # a domain computer, or a machine given to Preview, has no key of a person's: the people who run VMOS can open it too
        try:
            if own:
                c.kiosk_sync(vid, s.uid)                       # a browser-only machine picks up changes to its person's list of sites
            c.open_vm(vid, actor=s.uid)
        except Exception:
            c._forget_key(vid)
            raise

    def _evict_stale(self, keep):
        """The people who walked away give up their machines, to make room. True when a machine was freed."""
        freed = False
        for tok in list(self.runs):
            o = self.sessions.get(tok)
            if o is not None and o is not keep and self._stale(o):
                self._lock(o, "idle")
                freed = True
        return freed

    def _drain(self):
        """Serve the line, first come first served. With one machine awake at a time, for as long as the slot is free; with several allowed, for as long as the server has room."""
        c = self.core
        with self.mu, c.mu:
            self._prune()
            multi = c.multi_on()
            while self.queue:
                s = self.sessions.get(self.queue[0])
                if not s or s.locked or not s.wants or (s.priv is None and not s.domain):
                    self.queue.pop(0)
                    continue
                vid, cur = s.wants, c.runtime.active
                if self.runs.get(s.token) == vid and c.is_running(vid):
                    s.wants = None
                    self.queue.pop(0)
                    continue
                holder = next((t for t, v in self.runs.items() if v == vid and t != s.token), None)
                hs = self.sessions.get(holder) if holder else None
                if hs is not None and hs.uid == s.uid and c.is_running(vid):      # the same person on another device: the machine simply follows them
                    self.runs.pop(holder, None)
                    self.runs[s.token] = vid
                    c.audit.log("portal.move", actor=s.uid, vm=vid)
                    s.wants = None
                    self.queue.pop(0)
                    continue
                if not multi and cur:
                    owner = self._running_session()
                    if owner is not None and owner is not s and owner.uid != s.uid:
                        if not self._stale(owner):
                            break                                    # someone else is using it: wait
                        self._lock(owner, "idle")                    # they walked away: their machine freezes and the slot is free
                if multi and self.runs.get(s.token) not in (None, vid):
                    self._freeze_for(s)                              # a person has one machine awake at a time: the other one goes to sleep for this one
                try:
                    try:
                        self._start_for(s, vid)
                    except NoRoom:
                        if not self._evict_stale(s):
                            raise
                        self._start_for(s, vid)                      # somebody had walked away: their machine slept, and there is room now
                    self.runs[s.token] = vid
                    self.room_why.pop(s.token, None)
                    c.audit.log("portal.enter", actor=s.uid, vm=vid)
                except NoRoom as e:
                    self.room_why[s.token] = str(e)                  # not a failure: the person waits for room, and the machine wakes by itself when there is some
                    break
                except Exception as e:
                    s.note = str(e) if isinstance(e, VMOSError) else "That machine could not be started. Try again, or ask the person who runs the system."
                    c.audit.log("portal.enter_failed", actor=s.uid, vm=vid, err=str(e)[:200])
                s.wants = None
                self.queue.pop(0)

    def backup(self, s, vid):
        """A person backs up their own machine. The copy is ciphertext; the key is needed only to read what changed, and is let go again after."""
        with self.mu:
            if s.locked or (s.priv is None and not s.domain):
                raise PortalLocked("Your session is locked. Type your password to continue.")
            if vid not in self._mine(s):
                raise VMLocked("That machine isn't assigned to you.")
            if s.domain:
                raise VMOSError("A computer of the domain is backed up by the people who run Yado One, not from here.")
            if self.core.previewer.is_preview(s.uid):
                raise VMOSError("This machine is backed up by the people who run Yado One, not from here.")
            self.touch(s)
            c = self.core
            with c.mu:
                temp = vid not in c.vmkeys
                if temp:
                    c.unlock_vm(vid, s.uid, bytes(s.priv))
                try:
                    r = c.backup(only={vid}, actor=s.uid)
                finally:
                    if temp:
                        c._forget_key(vid)
            return {"sectors": r["sectors"], "dir": r["dir"]}

    def sweep(self):
        """Lock the idle, end the expired, hand the slot to whoever is next in line."""
        with self.mu:
            if not self.core.vault.unlocked:
                self.clear("platform locked")
                return
            now = self.now()
            for s in list(self.sessions.values()):
                if now - s.created > self.max_for(s):
                    self._end(s, "expired")
                elif not s.locked and now - s.active > self.idle_for(s):
                    self._lock(s, "idle")
            self._running_session()
            self._drain()

    # ---- what the person sees --------------------------------------------------------------------------------------------
    def state(self, s):
        c = self.core
        if s.pending:
            return {"user": {"id": s.uid, "name": s.name, "role": s.role, "kind": s.kind}, "must_change": True, "locked": False}
        with self.mu:
            mine, awake = self._mine(s), None
            if self.runs.get(s.token) and c.is_running(self.runs[s.token]):
                awake = self.runs[s.token]
            machines = []
            for v in c.index.vms():
                if v["id"] in mine:
                    st = "awake" if v["id"] == awake else ("asleep" if v["state"] in ("suspended",) else "off")
                    machines.append({"id": v["id"], "name": v["name"], "state": st, "mem_mb": v["mem"], "cpus": v["cpus"], **({"until": c.previewer.until(v["id"])} if c.previewer.is_preview(s.uid) and c.previewer.until(v["id"]) else {})})
            waiting = None
            if s.wants and s.token in self.queue:
                waiting = {"vm": s.wants, "position": self.queue.index(s.token) + 1, "ahead": self.queue.index(s.token)}
                if self.room_why.get(s.token):
                    waiting["room"] = True                                   # it waits for room on the server, not for a person (the reason names other people's machines, so only the operator sees it: see overview)
            busy = bool(c.running_ids()) and awake is None
            try:
                label = "Domain user" if s.domain else c.accounts.role(s.role)["label"]
            except Exception:
                label = s.role
            pv = c.provisions.get(s.uid)
            dom = None
            if s.domain:
                n = c.domacc.names()
                dom = {"netbios": n["netbios"], "realm": n["realm"], "sign_in": f"{n['netbios']}\\{s.name}" if n["netbios"] else s.name}
            return {"user": {"id": s.uid, "name": s.name, "role": s.role, "kind": s.kind, "role_label": label}, "domain": dom, "locked": s.locked, "machines": machines, "awake": awake,
                    "waiting": waiting, "note": s.note, "pool": {"slots": 1, "busy": busy, "several": c.multi_on()},
                    "preview": {"on": c.previewer.enabled(), "you": c.previewer.is_preview(s.uid)}, "now": c.previewer.now(),
                    "provision": {k: pv[k] for k in ("status", "pct", "error")} if pv and not machines else None,
                    "idle_s": self.idle_for(s), "idle_left": max(0, int(self.idle_for(s) - (self.now() - s.active)))}

    def overview(self):
        """For the operator: who is signed in and what they hold. Never anything that opens a machine."""
        with self.mu:
            out = []
            pv = self.core.previewer                                   # the Public Preview person, and everyone who joined it by e-mail, are managed from the Developers page, not from Users and groups
            for s in self.sessions.values():
                if pv.is_preview(s.uid):
                    continue
                awake = self.runs.get(s.token)
                name = None
                if awake:
                    try:
                        name = self.core.index.vm(awake)["name"]
                    except KeyError:
                        pass
                out.append({"sid": s.sid, "user": s.name, "role": s.role, "kind": s.kind, "pending": s.pending, "domain": s.domain, "locked": s.locked, "idle": int(self.now() - s.active),
                            "awake": name, "waiting": bool(s.wants and s.token in self.queue), "room": self.room_why.get(s.token, "")})
            return out

    def end_domain(self, name):
        """A domain user lost their computer, or their account was removed or switched off: out they go, and their machine freezes."""
        with self.mu:
            for s in list(self.sessions.values()):
                if s.domain and s.name.lower() == str(name).lower():
                    self._end(s, "domain access ended")
            self._drain()

    def end_by_sid(self, sid):
        with self.mu:
            for s in list(self.sessions.values()):
                if s.sid == sid:
                    self._end(s, "ended by operator")
                    self._drain()
                    return True
            return False
