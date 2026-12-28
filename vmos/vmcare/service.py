"""The VM Care service: an on/off switch, and a tick that collects each machine's agentless signals, runs the engine, and keeps the current alerts
for the page to read. It never raises from the scheduler.

The signals collected today are the ones reliably available from outside a machine, with nothing read inside a guest: run state, crashes (event-driven
via core.reap), missing exploited/critical patches, SmartSecurity's quarantine, and host-side memory pressure (from the capacity engine). Signals that
live inside a guest (its own memory use, disk free space, Windows clock and services) need a way into the machine (an agent, or remote WMI/SSH with
credentials) and are not collected yet; until then the engine simply does not judge the conditions whose signals are absent, so no false alerts.
"""
import time

from .. import capacity
from . import engine, journal, repair

KV_ON = "vmcare:on"
KV_AUTO = "vmcare:auto"            # slice 2b: auto-repair sub-switch (default off); only ever runs the safe action (restart)
EVERY = 60                         # seconds between collections
CRASH_WINDOW = 1800               # a crash counts towards "crashed" / "keeps crashing" for this long (30 min)
AUTO_COOLDOWN = 300               # do not auto-restart the same machine more than once in this long; a machine that keeps crashing becomes "crash_loop" (rollback, never auto) anyway
BRAKE_MIN = 2                     # the Business Continuity Brake: with at least this many machines down at once (and a quarter of them), hold off auto-repair - a host-wide problem a restart will not fix


class VmCare:
    def __init__(self, core):
        self.c = core
        self._by_vid = {}          # vid -> {"vid", "name", "worst", "alerts": [dict]}
        self._last_fix = {}        # vid -> the last repair attempt and its result (manual or auto)
        self._crashes = {}         # vid -> [recent crash timestamps] (fed by core.reap via note_crash)
        self._auto_at = {}         # vid -> when auto-repair last acted on it (the cooldown)
        self._readings = {}        # vid -> the last raw readings taken from each machine (for the "what was checked" detail and the change trail)
        self.journal = journal.Journal(core)   # the live, per-day activity feed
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
        try:
            self.journal.add("info", "VM Care monitoring turned " + ("on." if on else "off."), "info")
        except Exception:
            pass
        if not on:
            self._by_vid = {}      # keep no stale alerts around while switched off
            self._last_fix = {}
            self._auto_at = {}
            self._readings = {}
        else:
            self._ran = 0.0        # collect on the next tick, not up to a minute later
        return self.enabled()

    # ---- auto-repair sub-switch (slice 2b): when on, VM Care runs the safe action (restart) on its own, immediately, within the same guards as the Fix now button ----
    def auto_enabled(self) -> bool:
        try:
            return self.c.index.kv_get(KV_AUTO) == "1"
        except Exception:
            return False

    def set_auto(self, on: bool, admin_pw) -> bool:
        self.c.admin(admin_pw, "vmcare.auto-on" if on else "vmcare.auto-off")   # authorise + audit
        self.c.index.kv_set(KV_AUTO, "1" if on else "0")
        try:
            self.journal.add("info", "Auto-restart turned " + ("on." if on else "off."), "info")
        except Exception:
            pass
        if not on:
            self._auto_at = {}
        return self.auto_enabled()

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

    def _host_pressured(self) -> bool:
        """True when the server is short of memory for its awake machines (actively waiting on memory, or over-committed after its reserve). Host-side only; nothing is read inside a guest."""
        try:
            st = self.c.capacity()
            return float(st.get("pressure", 0) or 0) >= capacity.PRESSURE_LIMIT or float(st.get("mem_free", 1) or 0) <= 0
        except Exception:
            return False

    def _obs(self, row: dict, now: float, host_pressured: bool = False) -> dict:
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
        if host_pressured and obs["state"] == "running":
            obs["host_can_give"] = False                               # the server cannot comfortably give this awake machine its full memory while others are on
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
        fresh, readings = {}, {}
        pressured = self._host_pressured()                                # one host-side reading, shared by every machine this cycle
        for row in rows:
            vid = row.get("vid")
            if not vid:
                continue
            try:
                obs = self._obs(row, now, pressured)
                alerts = engine.evaluate(obs)
            except Exception:
                obs, alerts = {}, []
            readings[vid] = self._readings_of(row, obs)                    # what was read from this machine this cycle
            if alerts:
                adicts = []
                for a in alerts:
                    d = a.as_dict()                              # d["fix"] is the recommendation text (from the catalogue)
                    d["action"] = repair.action_for(a.id)        # "" when recommend-only; otherwise the action the Fix now button runs
                    adicts.append(d)
                fresh[vid] = {"vid": vid, "name": row.get("name", vid),
                              "worst": engine.worst_severity(alerts), "alerts": adicts}
        try:
            self._log_scan(self._by_vid, fresh, len(rows), now)           # heartbeat + what appeared / cleared since the last tick
            self._log_changes(self._readings, readings, now)              # the change trail: a line for every reading that moved
        except Exception:
            pass
        self._readings = readings
        self._by_vid = fresh
        try:
            self._auto_repair(len(rows), now)
        except Exception:
            pass                                                          # never raise from the scheduler
        try:
            self.journal.rollover(now)                                    # collapse finished quiet days, drop very old ones
        except Exception:
            pass

    def _readings_of(self, row: dict, obs: dict) -> dict:
        """A compact snapshot of what was read from one machine this cycle - shown in 'what was checked', and compared tick to tick for the change trail."""
        p = obs.get("patches") or {}
        sec = obs.get("security") or {}
        return {"vid": row.get("vid"), "name": row.get("name", row.get("vid")), "os": obs.get("os", ""),
                "state": obs.get("state", "?"), "exploited": int(p.get("exploited") or 0), "critical": int(p.get("critical") or 0),
                "quarantined": bool(sec.get("quarantined")), "host_mem": obs.get("host_can_give") is False}

    def _log_changes(self, prev: dict, cur: dict, now: float):
        """A feed line for every reading that moved since the last cycle. The first sighting of a machine only records a baseline (no line), so enabling does not flood."""
        for vid, r in cur.items():
            was = prev.get(vid)
            if not was:
                continue
            name = r["name"]
            if r["state"] != was["state"]:
                self._jlog("change", f"{name}: {was['state']} \u2192 {r['state']}", "info", vid, name, now)
            if r["exploited"] != was["exploited"]:
                self._jlog("change", f"{name}: exploited-patch count {was['exploited']} \u2192 {r['exploited']}", "high" if r["exploited"] > was["exploited"] else "ok", vid, name, now)
            if r["critical"] != was["critical"]:
                self._jlog("change", f"{name}: critical-patch count {was['critical']} \u2192 {r['critical']}", "info", vid, name, now)
            if r["quarantined"] != was["quarantined"]:
                self._jlog("change", f"{name}: SmartSecurity {'quarantined it' if r['quarantined'] else 'released it'}", "high" if r["quarantined"] else "ok", vid, name, now)
            if r.get("host_mem") != was.get("host_mem"):
                self._jlog("change", f"{name}: host memory {'is now tight for it' if r.get('host_mem') else 'is comfortable again'}", "medium" if r.get("host_mem") else "ok", vid, name, now)

    def _log_scan(self, prev: dict, fresh: dict, watched: int, now: float):
        """Write the live feed: a heartbeat for this check (repeats collapse), plus a line for each condition that has newly appeared or cleared."""
        def ids(by):
            return {vid: {a["id"]: a for a in m["alerts"]} for vid, m in by.items()}
        pi, fi = ids(prev), ids(fresh)
        for vid, m in fresh.items():
            for aid, a in fi[vid].items():
                if aid not in pi.get(vid, {}):
                    self.journal.add("issue", f"{m['name']}: {a['title']}", a.get("severity", "high"), vid, m["name"], now)
        for vid, m in prev.items():
            for aid, a in pi[vid].items():
                if aid not in fi.get(vid, {}):
                    self.journal.add("cleared", f"{m['name']}: {a['title']} \u2014 cleared", "ok", vid, m["name"], now)
        nalerts = sum(len(m["alerts"]) for m in fresh.values())
        s = "s" if watched != 1 else ""
        if not nalerts:
            self.journal.add("scan", f"Checked {watched} machine{s} \u2014 all clear.", "ok", t=now)
        else:
            worst = "info"
            for m in fresh.values():
                if engine.RANK.get(m["worst"], 0) > engine.RANK.get(worst, 0):
                    worst = m["worst"]
            aff = len(fresh)
            self.journal.add("scan", f"Checked {watched} machine{s} \u2014 {nalerts} condition{'s' if nalerts != 1 else ''} on {aff} machine{'s' if aff != 1 else ''}.", worst, t=now)

    def _auto_repair(self, watched: int, now: float):
        """Slice 2b: with the sub-switch on, run the safe action (restart) on machines that need it, right away. rollback and every recommend-only
        fix are never automatic. Guards: a per-machine cooldown, and a Business Continuity Brake so a host-wide outage does not trigger a storm of restarts."""
        if not self.auto_enabled():
            return
        due = []                                                          # (vid, cond, action, name) for machines with a safe auto action pending and off cooldown
        for m in self._by_vid.values():
            vid = m["vid"]
            if now - self._auto_at.get(vid, 0.0) < AUTO_COOLDOWN:
                continue
            for a in m["alerts"]:
                if a.get("action") in repair.AUTO_OK:
                    due.append((vid, a["id"], a["action"], m.get("name", vid)))
                    break
        if not due:
            return
        if len(due) >= max(BRAKE_MIN, max(1, watched) // 4):              # several down at once: likely the server itself - leave it to a person
            for vid, cid, action, name in due:
                self._last_fix[vid] = {"ok": False, "action": action, "auto": True, "held": True, "cond": cid, "at": now, "name": name,
                                       "detail": f"{len(due)} machines are down at once, so VM Care did not auto-restart them \u2014 this usually means the server itself needs attention. Start them yourself once you have looked."}
            self._jlog("held", f"Held off auto-restart: {len(due)} machines down at once \u2014 the server may need attention.", "high", now=now)
            return
        for vid, cid, action, name in due:
            self._auto_at[vid] = now
            try:
                res = repair.run_fix(self.c, vid, action, actor="vmcare-auto")
            except Exception as e:
                res = {"ok": False, "action": action, "detail": f"The automatic fix did not work: {e}"}
            self._last_fix[vid] = {**res, "auto": True, "cond": cid, "at": now, "name": name}
            self._jlog("repair", f"{name}: auto-restart \u2014 {res.get('detail', '')}", "ok" if res.get("ok") else "high", vid, name, now)
        self._ran = 0.0                                                   # re-collect promptly so the page shows the outcome

    def _jlog(self, kind, text, sev="info", vid="", name="", now=None):
        try:
            self.journal.add(kind, text, sev, vid, name, now)
        except Exception:
            pass

    # ---- admin-pressed "Fix now" (slice 2a): one agentless recovery action, a restore point taken first ----
    def fix(self, vid, cid, admin_pw) -> dict:
        self.c.admin(admin_pw, "vmcare.fix", vm=vid, cond=cid)       # authorise + audit
        action = repair.action_for(cid)
        if not action:
            res = {"ok": False, "action": "", "detail": "There is no automatic fix for this; use the recommended fix."}
        else:
            res = repair.run_fix(self.c, vid, action, actor="vmcare")
        name = self._by_vid.get(vid, {}).get("name", vid)
        self._last_fix[vid] = {**res, "cond": cid, "at": time.time(), "name": name}
        if action:
            self._jlog("repair", f"{name}: {action} (you pressed Fix now) \u2014 {res.get('detail', '')}", "ok" if res.get("ok") else "high", vid, name)
        self._ran = 0.0                                             # re-collect on the next tick so the page reflects the result
        return {"result": res, "last_fix": self._last_fix[vid]}

    # ---- the activity journal (the live feed, download and delete) ----
    def log_export(self, frm: str, to: str) -> str:
        return self.journal.export(frm, to)

    def log_delete(self, day: str):
        self.journal.delete_day(day)
        return {"ok": True}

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
        feed, days = [], []
        try:
            feed, days = self.journal.feed(), self.journal.days()
        except Exception:
            pass
        checked = sorted(self._readings.values(), key=lambda r: (r.get("name") or "").lower())
        return {"on": self.enabled(), "auto": self.auto_enabled(), "ran": self._ran, "machines": machines, "counts": counts,
                "feed": feed, "days": days, "today": self.journal.today(), "checked": checked}
