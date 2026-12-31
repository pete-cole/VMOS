"""Public Preview: a cap on how many visitors are active at once, with a waiting queue, and an idle clean-up.

Why this exists. The Public Preview runs on modest hardware (a laptop's Ubuntu VM). Letting an unbounded crowd sign in at once would exhaust its memory, processors, disk and the home upload
link, and could bring the whole thing down. So at most *Max Preview Users* (set on the Developers page; default 5) are active at a time. A visitor who signs in correctly while that many are
already in is NOT turned away: they join a first-come queue, see their place in line on the sign-in page, and are let in automatically the moment a slot opens.

Two timers, for two different kinds of "gone":

  * **seen** -- a heartbeat the signed-in page sends every few seconds. A browser that closes or crashes stops sending it, so within ACTIVE_TTL that slot is freed and the queue keeps moving.
    The visitor's machine is kept for now, in case it was only a blink and they come right back.
  * **act** -- the same heartbeat also says whether the person actually did anything since the last beat. A visitor who does nothing for IDLE_KICK is signed out and everything they made --
    their machine and any system they downloaded for it -- is cleaned up, so an abandoned session cannot sit on the laptop's memory and disk.

The password is checked once, at the first sign-in attempt, so nobody ever waits in a queue on a wrong password. A queued visitor's validated portal session is held server-side and handed to
their browser (its cookie set) only when they are admitted, so no password is kept and nobody signs in twice.

Everything here lives in memory and in one process. If Yado One restarts, the queue simply clears and visitors sign in again -- there is nothing on disk to grow stale. The clean-up of a kicked
visitor is done OUTSIDE this object's lock (see tick()), so it never nests the portal's or the core's locks inside ours.
"""
from __future__ import annotations

import secrets
import threading
import time

MAX_DEFAULT = 5             # Max Preview Users, until the administrator changes it on the Developers page
MAX_CAP = 100               # an outer bound on the setting itself (the laptop would die long before this)
MAX_QUEUE = 300             # the most people who may wait in line at once
ACTIVE_TTL = 30.0           # an admitted visitor whose heartbeat has gone quiet this long has left: free their slot
WAIT_TTL = 15.0             # a waiting visitor whose page has stopped polling this long has gone: drop their ticket
IDLE_KICK = 15 * 60.0       # a signed-in visitor who does nothing for this long is signed out and cleaned up


class PreviewQueue:
    def __init__(self, core, clock=time.time):
        self.c, self.now = core, clock
        self.mu = threading.RLock()
        self.active: dict[str, dict] = {}       # sid -> {"seen", "act", "uid", "token"}  (the visitors holding a slot right now)
        self.waiting: list[dict] = []           # [{"ticket", "token", "sid", "uid", "name", "poll"}]  (first come, first served)

    # ---- the setting -------------------------------------------------------------------------------------------------
    def max_users(self) -> int:
        try:
            n = int(self.c.index.kv_get("preview:max_users", str(MAX_DEFAULT)) or MAX_DEFAULT)
        except (ValueError, TypeError, AttributeError):
            n = MAX_DEFAULT
        return max(1, min(MAX_CAP, n))

    def set_max_users(self, n) -> int:
        """Lowering it does not throw anyone out mid-use: the number tightens as visitors leave. Raising it lets waiters in on their next poll."""
        try:
            n = max(1, min(MAX_CAP, int(n)))
        except (TypeError, ValueError):
            raise ValueError("Max Preview Users must be a whole number.")
        self.c.index.kv_set("preview:max_users", str(n))
        self.c.index.save()
        return n

    # ---- fast pruning: only ever touches our own state, so it is safe to hold self.mu ------------------------------
    def _prune(self):
        now = self.now()
        for sid in [k for k, v in list(self.active.items()) if now - v["seen"] > ACTIVE_TTL]:
            self.active.pop(sid, None)
        if self.waiting:
            self.waiting[:] = [w for w in self.waiting if now - w["poll"] <= WAIT_TTL]

    # ---- the gate at sign-in -----------------------------------------------------------------------------------------
    def admit(self, s) -> dict:
        """Called right after a Public Preview sign-in's password has checked out, with the (held) portal session. Returns {"in": True} to let them straight in -- and counts them against the
        cap -- or {"queued": True, ...} to make them wait, or {"full": True} when even the queue is full."""
        with self.mu:
            self._prune()
            if len(self.active) < self.max_users():
                self.active[s.sid] = {"seen": self.now(), "act": self.now(), "uid": s.uid, "token": s.token}
                return {"in": True}
            if len(self.waiting) >= MAX_QUEUE:
                return {"full": True}
            ticket = secrets.token_urlsafe(18)
            self.waiting.append({"ticket": ticket, "token": s.token, "sid": s.sid, "uid": s.uid, "name": s.name, "poll": self.now()})
            return {"queued": True, "ticket": ticket, "position": len(self.waiting), "max": self.max_users()}

    def poll(self, ticket: str):
        """A waiting page asks for its place. Returns ("admitted", token) the moment a slot opens and it is this ticket's turn (the caller then sets the visitor's cookie to token),
        ("waiting", {"position", "max"}) otherwise, or ("gone", None) if the ticket has been dropped (an abandoned, then re-opened, page: it starts sign-in again)."""
        with self.mu:
            self._prune()
            idx = next((i for i, w in enumerate(self.waiting) if w["ticket"] == ticket), -1)
            if idx < 0:
                return ("gone", None)
            self.waiting[idx]["poll"] = self.now()
            if idx == 0 and len(self.active) < self.max_users():
                w = self.waiting.pop(0)
                self.active[w["sid"]] = {"seen": self.now(), "act": self.now(), "uid": w["uid"], "token": w["token"]}
                self._touch(w["token"])                                        # so a long wait does not land them on an already-idle session
                return ("admitted", w["token"])
            return ("waiting", {"position": idx + 1, "max": self.max_users()})

    def beat(self, s, active: bool = False) -> dict:
        """An admitted visitor's page checks in. Keeps their slot alive (seen), and marks real activity (act) when the page says the person actually did something. If their slot was freed while
        they were briefly silent, or they returned on a still-valid cookie, re-admit them when there is room, else tell them the Preview is full so their page sends them to the queue."""
        if not s or not getattr(s, "sid", ""):
            return {"ok": False}
        with self.mu:
            self._prune()
            cur = self.active.get(s.sid)
            if cur is not None:
                cur["seen"] = self.now()
                if active:
                    cur["act"] = self.now()
                return {"ok": True}
            if len(self.active) < self.max_users():
                self.active[s.sid] = {"seen": self.now(), "act": self.now(), "uid": s.uid, "token": s.token}
                return {"ok": True}
            return {"ok": False, "full": True}

    def leave(self, sid: str):
        """A clean sign-out frees the slot at once (the signed-in user's own doing, so no clean-up of their machine here -- that is only for the idle kick)."""
        if not sid:
            return
        with self.mu:
            self.active.pop(sid, None)

    # ---- the idle kick + clean-up: driven by the scheduler, with clean-up done outside our lock -------------------
    def tick(self):
        """Signs out visitors who have done nothing for IDLE_KICK and cleans up what they made. Runs on the scheduler's visitor-machines thread, alongside previewer.expire_made(). The clean-up
        itself runs AFTER our lock is released, so it never nests the portal's or the core's lock inside ours."""
        now = self.now()
        with self.mu:
            self._prune()
            idle = [(sid, v.get("uid", "")) for sid, v in self.active.items() if now - v["act"] > IDLE_KICK]
            for sid, _ in idle:
                self.active.pop(sid, None)
        for _, uid in idle:
            self._cleanup(uid)

    def _cleanup(self, uid: str):
        if not uid:
            return
        try:
            if uid in self.c.previewer.members():
                self.c.signup.remove(uid)                 # ends their sessions and drops the member; previewer.expire_made then purges their machine and any system they downloaded
            else:
                self.c.previewer.end_sessions(uid)        # a visitor with no member record (should not happen): at least sign them out
            self.c.audit.log("preview.queue_idle_kick", user=str(uid)[:40])
        except Exception as e:
            try:
                self.c.audit.log("preview.queue_kick_failed", user=str(uid)[:40], err=str(e)[:160])
            except Exception:
                pass

    def status(self) -> dict:
        with self.mu:
            self._prune()
            return {"max": self.max_users(), "active": len(self.active), "waiting": len(self.waiting)}

    def _touch(self, token: str):
        try:
            s = self.c.portal.sessions.get(token)
            if s:
                self.c.portal.touch(s)
        except Exception:
            pass
