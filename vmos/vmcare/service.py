"""The VM Care service: an on/off switch, and a tick that collects each machine's agentless signals, runs the engine, and keeps the current alerts
for the page to read. It never raises from the scheduler.

This first slice feeds the signals that are reliably available from outside a machine today: missing exploited/critical patches and SmartSecurity's
quarantine, plus the machine's OS and run state. The remaining collectors (crashes, memory, disk free space, Windows clock and services) are added
in later slices; until then the engine simply does not judge the conditions whose signals are absent, so no false alerts.
"""
import time

from . import engine

KV_ON = "vmcare:on"
EVERY = 60                         # seconds between collections


class VmCare:
    def __init__(self, core):
        self.c = core
        self._by_vid = {}          # vid -> {"vid", "name", "worst", "alerts": [dict]}
        self._ran = 0.0

    # ---- on / off ----
    def enabled(self) -> bool:
        try:
            return self.c.index.kv_get(KV_ON) == "1"
        except Exception:
            return False

    def set_enabled(self, on: bool, admin_pw) -> bool:
        self.c.admin(admin_pw, "vmcare.enable" if on else "vmcare.disable")
        self.c.index.kv_set(KV_ON, "1" if on else "0")
        if not on:
            self._by_vid = {}      # keep no stale alerts around while switched off
        else:
            self._ran = 0.0        # collect on the next tick, not up to a minute later
        return self.enabled()

    # ---- the machines we watch, and one machine's observations ----
    def _rows(self) -> list:
        v = getattr(self.c, "vuln", None)
        if not v:
            return []
        return [r for r in v.machines()                                   # one row per machine, with os family, severity counts and exploited count
                if not r.get("host") and not r.get("outside") and not r.get("template") and not r.get("private")]

    def _running(self, vid) -> bool:
        try:
            return bool(self.c.is_running(vid))
        except Exception:
            return False

    def _obs(self, row: dict) -> dict:
        vid = row["vid"]
        sev = row.get("sev") or {}
        obs = {
            "os": (row.get("family") or ""),
            "state": "running" if (row.get("state") == "awake" or self._running(vid)) else "stopped",
            "patches": {"exploited": int(row.get("exploited") or 0), "critical": int(sev.get("critical") or 0)},
        }
        sm = getattr(self.c, "smart", None)
        if sm is not None:
            try:
                obs["security"] = {"quarantined": bool(sm.is_quarantined(vid))}
            except Exception:
                pass
        return obs

    # ---- the scheduler tick ----
    def tick(self, now=None):
        now = now or time.time()
        if not self.enabled() or now - self._ran < EVERY:
            return
        self._ran = now
        try:
            rows = self._rows()
        except Exception:
            return                                                        # never raise from the scheduler
        fresh = {}
        for row in rows:
            vid = row.get("vid")
            if not vid:
                continue
            try:
                alerts = engine.evaluate(self._obs(row))
            except Exception:
                alerts = []
            if alerts:
                fresh[vid] = {"vid": vid, "name": row.get("name", vid),
                              "worst": engine.worst_severity(alerts), "alerts": [a.as_dict() for a in alerts]}
        self._by_vid = fresh

    # ---- what the page reads ----
    def overview(self) -> dict:
        machines = sorted(self._by_vid.values(), key=lambda m: engine.RANK.get(m["worst"], 0), reverse=True)
        counts = {"critical": 0, "high": 0, "medium": 0, "info": 0}
        for m in machines:
            for a in m["alerts"]:
                counts[a["severity"]] = counts.get(a["severity"], 0) + 1
        return {"on": self.enabled(), "ran": self._ran, "machines": machines, "counts": counts}
