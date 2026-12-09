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
from .core import VMLocked, VMOSError


class PortalAuth(Exception):
    """Not signed in (or the session ended)."""


class PortalLocked(Exception):
    """Signed in, but the session is locked: the password must be typed again."""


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


class Portal:
    def __init__(self, core, clock=time.time):
        self.core, self.now = core, clock
        self.mu = threading.RLock()
        self.sessions: dict[str, Sess] = {}
        self.queue: list[str] = []                   # tokens, first come first served
        self.running: tuple[str, str] | None = None  # (token, machine) the portal woke
        self._last_fail_log = 0.0
        self._stop = threading.Event()
        self._thread = None

    # ---- timing ------------------------------------------------------------------------------------------------------
    @property
    def idle_s(self):
        return self.core.cfg.portal_idle_s

    @property
    def max_s(self):
        return self.core.cfg.portal_max_s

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
    def login(self, name, password):
        c = self.core
        if not c.vault.unlocked or c.accounts is None:
            raise PortalAuth("The system is sealed. Ask the person who runs it to unlock it.")
        try:
            user, priv = c.accounts.authenticate(name, password)
        except (LoginError, Throttled) as e:
            now = time.time()
            if isinstance(e, LoginError) and now - self._last_fail_log > 2:      # one line per couple of seconds at most, so guessing cannot flood the log
                self._last_fail_log = now
                c.audit.log("portal.login_failed", user=str(name or "")[:40])
            raise
        t = self.now()
        s = Sess(secrets.token_urlsafe(32), secrets.token_hex(4), user["id"], user["name"], user["role"], bytearray(priv), t, t)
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
            if not c.vault.unlocked or now - s.created > self.max_s:
                self._end(s, "expired")
                self._drain()
                raise PortalAuth("Your session ended. Please sign in again.")
            try:
                u = c.accounts.get(s.uid)
            except KeyError:
                u = None
            if not u or u["disabled"]:
                self._end(s, "disabled")
                self._drain()
                raise PortalAuth("This account is no longer active.")
            s.name, s.role = u["name"], u["role"]
            if live:
                if not s.locked and now - s.active > self.idle_s:
                    self._lock(s, "idle")
                    self._drain()
                if s.locked:
                    raise PortalLocked("Your session is locked. Type your password to continue.")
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
        user, priv = self.core.accounts.authenticate(s.name, password)
        if user["id"] != s.uid:
            raise LoginError("Wrong user name or password.")
        with self.mu:
            s.priv, s.locked, s.active, s.note = bytearray(priv), False, self.now(), ""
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
        if self.running and self.running[0] == s.token:
            vid = self.running[1]
            self.running = None
            try:
                self.core.lock_vm(vid)
            except Exception as e:
                self.core.audit.log("portal.freeze_failed", vm=vid, err=str(e)[:200])

    def _lock(self, s, why):
        if s.locked:
            return
        self._freeze_for(s)
        s.locked, s.wants = True, None
        self._wipe(s)
        if s.token in self.queue:
            self.queue.remove(s.token)
        self.core.audit.log("portal.lock", actor=s.uid, why=why)

    def _end(self, s, why):
        self._freeze_for(s)
        self._wipe(s)
        if s.token in self.queue:
            self.queue.remove(s.token)
        self.sessions.pop(s.token, None)
        try:
            self.core.audit.log("portal.logout", actor=s.uid, why=why)
        except Exception:
            pass

    def _mine(self, s):
        ids = set()
        for v in self.core.index.vms():
            if s.uid in self.core.accounts.holders(v["id"]):
                ids.add(v["id"])
        return ids

    def _running_session(self):
        """The session whose machine is awake right now, or None (and forget stale bookkeeping)."""
        if not self.running:
            return None
        tok, vid = self.running
        s = self.sessions.get(tok)
        if not s or self.core.runtime.active != vid:
            self.running = None
            return None
        return s

    def _stale(self, s):
        return self.now() - s.active > self.idle_s

    def enter(self, s, vid):
        """Ask for your machine to be woken. Returns at once: it is either awake, or you are in line for it."""
        with self.mu:
            if s.locked or s.priv is None:
                raise PortalLocked("Your session is locked. Type your password to continue.")
            if vid not in self._mine(s):
                raise VMLocked("That machine isn't assigned to you.")
            self.touch(s)
            s.wants, s.note = vid, ""
            if s.token not in self.queue:
                self.queue.append(s.token)
            self._drain()
            return self.state(s)

    def cancel(self, s):
        with self.mu:
            s.wants = None
            if s.token in self.queue:
                self.queue.remove(s.token)

    def _drain(self):
        """Serve the line, first come first served, for as long as the slot is free."""
        c = self.core
        with self.mu, c.mu:
            while self.queue:
                s = self.sessions.get(self.queue[0])
                if not s or s.locked or not s.wants or s.priv is None:
                    self.queue.pop(0)
                    continue
                vid, cur = s.wants, c.runtime.active
                if cur == vid and self.running == (s.token, vid):
                    s.wants = None
                    self.queue.pop(0)
                    continue
                if cur:
                    owner = self._running_session()
                    if owner is not None and owner is not s and owner.uid == s.uid:
                        if cur == vid:                               # the same person on another device: the machine simply follows them
                            self.running = (s.token, vid)
                            c.audit.log("portal.move", actor=s.uid, vm=vid)
                            s.wants = None
                            self.queue.pop(0)
                            continue
                    elif owner is not None and owner is not s:
                        if not self._stale(owner):
                            break                                    # someone else is using it: wait
                        self._lock(owner, "idle")                    # they walked away: their machine freezes and the slot is free
                try:
                    c.unlock_vm(vid, s.uid, bytes(s.priv))
                    try:
                        c.open_vm(vid, actor=s.uid)
                    except Exception:
                        c._forget_key(vid)
                        raise
                    self.running = (s.token, vid)
                    c.audit.log("portal.enter", actor=s.uid, vm=vid)
                except Exception as e:
                    s.note = str(e) if isinstance(e, VMOSError) else "That machine could not be started. Try again, or ask the person who runs the system."
                    c.audit.log("portal.enter_failed", actor=s.uid, vm=vid, err=str(e)[:200])
                s.wants = None
                self.queue.pop(0)

    def backup(self, s, vid):
        """A person backs up their own machine. The copy is ciphertext; the key is needed only to read what changed, and is let go again after."""
        with self.mu:
            if s.locked or s.priv is None:
                raise PortalLocked("Your session is locked. Type your password to continue.")
            if vid not in self._mine(s):
                raise VMLocked("That machine isn't assigned to you.")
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
                if now - s.created > self.max_s:
                    self._end(s, "expired")
                elif not s.locked and now - s.active > self.idle_s:
                    self._lock(s, "idle")
            self._running_session()
            self._drain()

    # ---- what the person sees --------------------------------------------------------------------------------------------
    def state(self, s):
        c = self.core
        with self.mu:
            mine, awake = self._mine(s), None
            if self.running and self.running[0] == s.token and c.runtime.active == self.running[1]:
                awake = self.running[1]
            machines = []
            for v in c.index.vms():
                if v["id"] in mine:
                    st = "awake" if v["id"] == awake else ("asleep" if v["state"] in ("suspended",) else "off")
                    machines.append({"id": v["id"], "name": v["name"], "state": st, "mem_mb": v["mem"], "cpus": v["cpus"]})
            waiting = None
            if s.wants and s.token in self.queue:
                waiting = {"vm": s.wants, "position": self.queue.index(s.token) + 1, "ahead": self.queue.index(s.token)}
            busy = bool(c.runtime.active) and awake is None
            return {"user": {"id": s.uid, "name": s.name, "role": s.role}, "locked": s.locked, "machines": machines, "awake": awake,
                    "waiting": waiting, "note": s.note, "pool": {"slots": 1, "busy": busy},
                    "idle_s": self.idle_s, "idle_left": max(0, int(self.idle_s - (self.now() - s.active)))}

    def overview(self):
        """For the operator: who is signed in and what they hold. Never anything that opens a machine."""
        with self.mu:
            out = []
            for s in self.sessions.values():
                awake = self.running[1] if self.running and self.running[0] == s.token else None
                name = None
                if awake:
                    try:
                        name = self.core.index.vm(awake)["name"]
                    except KeyError:
                        pass
                out.append({"sid": s.sid, "user": s.name, "role": s.role, "locked": s.locked, "idle": int(self.now() - s.active),
                            "awake": name, "waiting": bool(s.wants and s.token in self.queue)})
            return out

    def end_by_sid(self, sid):
        with self.mu:
            for s in list(self.sessions.values()):
                if s.sid == sid:
                    self._end(s, "ended by operator")
                    self._drain()
                    return True
            return False
