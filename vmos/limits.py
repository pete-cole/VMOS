"""A small, bounded rate limiter: "at most N of these per window, for this key". Used by the public sign-up and sign-in pages, where the keys (addresses, e-mail addresses) come from strangers,
so the table is capped and old keys are forgotten: nobody can make it grow without end."""
from __future__ import annotations

import threading
import time


class Limiter:
    def __init__(self, clock=time.time, max_keys: int = 20000):
        self.now, self.max_keys = clock, max_keys
        self.mu = threading.Lock()
        self.hits: dict[str, list[float]] = {}

    def _prune(self, now: float, horizon: float):
        if len(self.hits) < self.max_keys:
            return
        for k in [k for k, v in self.hits.items() if not v or now - v[-1] > horizon]:
            self.hits.pop(k, None)
        while len(self.hits) >= self.max_keys:                       # still full of fresh keys: drop the oldest, never refuse to count
            self.hits.pop(next(iter(self.hits)), None)

    def count(self, key: str, window: float) -> int:
        now = self.now()
        with self.mu:
            return len([t for t in self.hits.get(key, []) if now - t < window])

    def allow(self, key: str, limit: int, window: float, record: bool = True) -> bool:
        """True (and counted) while fewer than `limit` have happened in the last `window` seconds."""
        now = self.now()
        with self.mu:
            self._prune(now, window)
            v = self.hits[key] = [t for t in self.hits.get(key, []) if now - t < window]
            if len(v) >= limit:
                return False
            if record:
                v.append(now)
            return True

    def gap_ok(self, key: str, seconds: float) -> bool:
        """True when the last hit for this key is at least `seconds` ago (or there is none). Does not record."""
        now = self.now()
        with self.mu:
            v = self.hits.get(key)
            return not v or now - v[-1] >= seconds
