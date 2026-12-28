"""The VM Care service: an on/off switch, and a tick that collects each machine's agentless signals, runs the engine, and keeps the current alerts
for the page to read. It never raises from the scheduler.

This first slice feeds the signals that are reliably available from outside a machine today: missing exploited/critical patches and SmartSecurity's
quarantine, plus the machine's OS and run state. The remaining collectors (crashes, memory, disk free space, Windows clock and services) are added
in later slices; until then the engine simply does not judge the conditions whose signals are absent, so no false alerts.
"""
import time

from . import engine, repair

KV_ON = "vmcare:on"
EVERY = 60                         # seconds between collections
CRASH_WINDOW = 1800               # a crash counts towards "crashed" / "keeps crashing" for this long (30 min)


class VmCare:
    def __init__(self, core):
        self.c = core
        self._by_vid = {}          # vid -> {"vid", "name", "worst", "alerts": [dict]}
        self._last_fix = {}        # vid -> the last auto-repair attempt and its result
        self._crashes = {}         # vid -> [recent crash timestamps] (fed by core.reap via note_crash)
        self._ran = 0.0

    def note_crash(self, vid, code):
        """Called by core.reap when a guest's QEMU ended abnormally (non-zero exit). Recorded so the next collection can raise 'crashed' / 'keeps crashing'."""
        self._crashes.setdefault(vid, []).append(time.time())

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
            self._last_fix = {}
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

    def _obs(self, row: dict, now: float) -> dict:
        vid = row["vid"]
        sev = row.get("sev") or {}
        running = row.get("state") == "awake" or self._running(vid)
        cr = [t for t in self._crashes.get(vid, []) if now - t < CRASH_WINDOW]
        if cr:
            self._crashes[vid] = cr                                    # prune to the window
        else:
            self._crashes.pop(vid, None)
        obs = {"os": (row.get("family") or ""),
               "patches": {"exploited": int(row.get("exploited") or 0), "critical": int(sev.get("critical") or 0)}}
        if cr and not running:
            obs["state"] = "crashed"                                   # it ended abnormally and is not running again
            obs["recent_crashes"] = len(cr)
        else:
            obs["state"] = "running" if running else "stopped"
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
                alerts = engine.evaluate(self._obs(row, now))
            except Exception:
                alerts = []
            if alerts:
                adicts = []
                for a in alerts:
                    d = a.as_dict()                              # d["fix"] is the recommendation text (from the catalogue)
                    d["action"] = repair.action_for(a.id)        # "" when recommend-only; otherwise the action the Fix now button runs
                    adicts.append(d)
                fresh[vid] = {"vid": vid, "name": row.get("name", vid),
                              "worst": engine.worst_severity(alerts), "alerts": adicts}
        self._by_vid = fresh

    # ---- admin-pressed "Fix now" (slice 2a): one agentless recovery action, a restore point taken first ----
    def fix(self, vid, cid, admin_pw) -> dict:
        self.c.admin(admin_pw, "vmcare.fix", vm=vid, cond=cid)       # authorise + audit
        action = repair.action_for(cid)
        if not action:
            res = {"ok": False, "action": "", "detail": "There is no automatic fix for this; use the recommended fix."}
        else:
            res = repair.run_fix(self.c, vid, action, actor="vmcare")
        self._last_fix[vid] = {**res, "cond": cid, "at": time.time(), "name": self._by_vid.get(vid, {}).get("name", vid)}
        self._ran = 0.0                                             # re-collect on the next tick so the page reflects the result
        return {"result": res, "last_fix": self._last_fix[vid]}

    # ---- what the page reads ----
    def overview(self) -> dict:
        machines, seen = [], set()
        for m in sorted(self._by_vid.values(), key=lambda mm: engine.RANK.get(mm["worst"], 0), reverse=True):
            mm = dict(m)
            if m["vid"] in self._last_fix:
                mm["last_fix"] = self._last_fix[m["vid"]]
            machines.append(mm)
            seen.add(m["vid"])
        for vid, lf in self._last_fix.items():                        # a machine whose alert cleared after a fix: still show the outcome
            if vid not in seen:
                machines.append({"vid": vid, "name": lf.get("name", vid), "worst": "info", "alerts": [], "last_fix": lf})
        counts = {"critical": 0, "high": 0, "medium": 0, "info": 0}
        for m in machines:
            for a in m["alerts"]:
                counts[a["severity"]] = counts.get(a["severity"], 0) + 1
        return {"on": self.enabled(), "ran": self._ran, "machines": machines, "counts": counts}
