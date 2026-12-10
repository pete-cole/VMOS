"""Timed windows for one signed-in console.

Two separate things, started and ended on their own:

 admin window  While it is open, an admin change from this console does not ask for the admin password. It is opened by typing the
               admin password once (never by another window), and the server keeps the admin signing key in memory, not the password.
 lock window   While it is open, this console is not locked for being idle, so it stays unlocked up to the chosen time.
               Opening it also needs the admin password (or an open admin window), because it loosens the rule.

Both belong to one console session (its cookie), never to the whole server. They end by themselves when the time is up, when the console
session ends, when the system is locked, and when the server restarts (nothing is written to disk). Ending one early ("back to normal")
never needs a password: tightening is always allowed.
"""
import threading
import time

CHOICES = (15, 30, 60, 1440)            # minutes: 15 minutes, 30 minutes, 1 hour, 24 hours
KINDS = ("admin", "lock")


class Windows:
    def __init__(self, clock=time.time, on_start=None, on_end=None, timers=True):
        self.clock = clock
        self.on_start, self.on_end = on_start, on_end        # callbacks (kind, minutes) and (kind, minutes, why): for the audit log
        self.timers = timers
        self._mu = threading.Lock()
        self._w = {k: {} for k in KINDS}                      # kind -> session token -> {until, minutes, since, key}
        self._t = {}                                          # (kind, token) -> timer that forgets the window when its time is up

    # ---- start / end -----------------------------------------------------------------------------------------------
    def start(self, kind, tok, minutes, key=None):
        if kind not in KINDS or minutes not in CHOICES or not tok:
            raise ValueError("Choose 15 minutes, 30 minutes, 1 hour or 24 hours.")
        now = self.clock()
        old = self._take(kind, tok)
        with self._mu:
            self._w[kind][tok] = {"until": now + minutes * 60, "minutes": minutes, "since": now, "key": key}
        self._arm(kind, tok, minutes * 60)
        if old and self.on_end:
            self.on_end(kind, old["minutes"], "replaced")
        if self.on_start:
            self.on_start(kind, minutes)

    def end(self, tok, kind=None, why="reverted"):
        """Back to normal. kind=None ends both."""
        for k in (KINDS if kind is None else (kind,)):
            w = self._take(k, tok)
            if w and self.on_end:
                self.on_end(k, w["minutes"], why)

    def forget(self, tok, why):
        """The console session is over: its windows go with it."""
        self.end(tok, None, why)

    def clear(self, why="locked"):
        for k in KINDS:
            with self._mu:
                toks = list(self._w[k])
            for t in toks:
                self.end(t, k, why)

    def _take(self, kind, tok):
        with self._mu:
            w = self._w[kind].pop(tok, None)
            tm = self._t.pop((kind, tok), None)
        if tm:
            tm.cancel()
        return w

    def _arm(self, kind, tok, secs):
        if not self.timers:
            return
        tm = threading.Timer(secs + 0.5, self._due, (kind, tok))
        tm.daemon = True
        with self._mu:
            self._t[(kind, tok)] = tm
        tm.start()

    def _due(self, kind, tok):
        with self._mu:
            w = self._w[kind].get(tok)
            late = w is not None and w["until"] <= self.clock()
        if late:
            w = self._take(kind, tok)
            if w and self.on_end:
                self.on_end(kind, w["minutes"], "expired")

    def expire_due(self):
        """Forget every window whose time is up (the timers do this by themselves; tests call it with a fake clock)."""
        for k in KINDS:
            with self._mu:
                toks = list(self._w[k])
            for t in toks:
                self._due(k, t)

    # ---- looking ---------------------------------------------------------------------------------------------------
    def _live(self, kind, tok):
        with self._mu:
            w = self._w[kind].get(tok or "")
            ok = w is not None and w["until"] > self.clock()
        if w is not None and not ok:
            self._due(kind, tok)
        return w if ok else None

    def admin_key(self, tok):
        w = self._live("admin", tok)
        return w["key"] if w else None

    def lock_open(self, tok):
        return self._live("lock", tok) is not None

    def left(self, kind, tok):
        w = self._live(kind, tok)
        return max(0, int(w["until"] - self.clock())) if w else 0

    def status(self, tok):
        out = {"choices": list(CHOICES), "normal_minutes": 15}
        for k in KINDS:
            w = self._live(k, tok)
            out[k] = {"open": bool(w), "minutes": w["minutes"] if w else 0, "left_s": max(0, int(w["until"] - self.clock())) if w else 0}
        return out
