"""VM Care's activity journal: a live, per-day feed of what was checked and what happened.

One key per day in the vault index (``vmcare:log:YYYY-MM-DD``), so a day can be listed, downloaded or deleted on its own. A "day" is a local
calendar date (midnight to 23:59). Each tick appends a heartbeat ("scan") line - repeated identical heartbeats collapse into one rolling entry, so
a quiet day stays one line that keeps ticking rather than thousands. Real events (a condition appearing or clearing, an auto-repair, a held action)
are always their own line.

Retention (to save space): when a past day has no real events, it is collapsed to a single green "No issues found." line; days that had events are
kept in full. Days older than KEEP_DAYS are dropped. Today is never collapsed - it is the live feed.
"""
import json
import time

PREFIX = "vmcare:log:"
KEEP_DAYS = 90                 # drop whole days older than this
MAX_DAY = 1000                 # most entries kept for one day (events are prioritised; heartbeats are trimmed oldest-first)
EVENT = {"issue", "cleared", "repair", "held"}   # kinds that make a day "eventful" (kept in full, never auto-cleared)
SEV_RANK = {"ok": 0, "info": 0, "medium": 1, "high": 2, "critical": 3}


def _day_of(t: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(t))


class Journal:
    def __init__(self, core):
        self.c = core
        self._cache = {}           # day -> list[entry]

    # ---- storage ----
    def _key(self, day: str) -> str:
        return PREFIX + day

    def _get(self, day: str) -> list:
        if day not in self._cache:
            try:
                raw = self.c.index.kv_get(self._key(day))
                self._cache[day] = json.loads(raw) if raw else []
            except Exception:
                self._cache[day] = []
        return self._cache[day]

    def _put(self, day: str, entries: list):
        self._cache[day] = entries
        try:
            self.c.index.kv_set(self._key(day), json.dumps(entries))
        except Exception:
            pass

    def _day_keys(self) -> list:
        try:
            return sorted(self.c.index.kv_list(PREFIX).keys())
        except Exception:
            return []

    def today(self) -> str:
        return _day_of(time.time())

    # ---- writing ----
    def add(self, kind: str, text: str, sev: str = "info", vid: str = "", name: str = "", t: float = None):
        """Record one line. Repeated identical heartbeats collapse into the last one (its time and a count move on) so the feed stays readable."""
        t = t or time.time()
        day = _day_of(t)
        es = list(self._get(day))
        if kind == "scan" and es and es[-1].get("kind") == "scan" and es[-1].get("text") == text and es[-1].get("sev") == sev:
            es[-1] = {**es[-1], "t": int(t), "n": es[-1].get("n", 1) + 1}
        else:
            e = {"t": int(t), "kind": kind, "sev": sev, "text": text}
            if vid:
                e["vid"] = vid
            if name:
                e["name"] = name
            es.append(e)
        if len(es) > MAX_DAY:                                             # keep every event, trim the oldest heartbeats
            evs = [x for x in es if x.get("kind") in EVENT]
            scans = [x for x in es if x.get("kind") not in EVENT]
            keep = max(0, MAX_DAY - len(evs))
            es = sorted(evs + scans[-keep:], key=lambda x: x["t"])
        self._put(day, es)

    def rollover(self, now: float = None):
        """Collapse every finished (not-today) day with no events to one green line, and drop days past KEEP_DAYS. Safe to call every tick."""
        now = now or time.time()
        today = _day_of(now)
        oldest = _day_of(now - KEEP_DAYS * 86400)
        for key in self._day_keys():
            day = key[len(PREFIX):]
            if day < oldest:
                self.delete_day(day)
                continue
            if day >= today:
                continue
            es = self._get(day)
            if not es or any(x.get("kind") in EVENT for x in es):
                continue                                                 # already clean, or eventful (keep in full)
            if len(es) == 1 and es[0].get("kind") == "clean":
                continue
            last_t = es[-1]["t"] if es else int(time.mktime(time.strptime(day + " 23:59", "%Y-%m-%d %H:%M")))
            self._put(day, [{"t": last_t, "kind": "clean", "sev": "ok", "text": "No issues found."}])

    # ---- reading ----
    def feed(self, limit: int = 300) -> list:
        """The recent entries across all kept days, oldest first, for the live window (the UI scrolls to the newest at the bottom)."""
        out = []
        for key in self._day_keys():
            day = key[len(PREFIX):]
            for e in self._get(day):
                out.append({**e, "day": day})
        out.sort(key=lambda x: x["t"])
        return out[-limit:]

    def days(self) -> list:
        """One row per kept day, newest first: whether it had events, its worst severity and how many lines - for the download / delete list."""
        res = []
        for key in sorted(self._day_keys(), reverse=True):
            day = key[len(PREFIX):]
            es = self._get(day)
            eventful = any(x.get("kind") in EVENT for x in es)
            worst = "ok"
            for x in es:
                if x.get("kind") in EVENT and SEV_RANK.get(x.get("sev"), 0) > SEV_RANK.get(worst, 0):
                    worst = x.get("sev")
            res.append({"day": day, "eventful": eventful, "entries": len(es), "worst": worst})
        return res

    def export(self, frm: str, to: str) -> str:
        """A plain-text log for the days in [frm, to] inclusive (YYYY-MM-DD). Readable, one line per entry, grouped by day."""
        lines = ["Yado One - VM Care activity log", f"Days {frm} to {to}", ""]
        label = {"scan": "", "issue": "ISSUE", "cleared": "CLEARED", "repair": "AUTO-FIX", "held": "HELD", "clean": "", "info": "", "change": "change"}
        for key in self._day_keys():
            day = key[len(PREFIX):]
            if day < frm or day > to:
                continue
            lines.append(day)
            for e in self._get(day):
                hm = time.strftime("%H:%M:%S", time.localtime(e["t"]))
                tag = label.get(e.get("kind"), e.get("kind", "").upper())
                rep = f" (x{e['n']})" if e.get("n", 1) > 1 else ""
                lines.append(f"  {hm}  {(tag + '  ') if tag else ''}{e.get('text', '')}{rep}")
            lines.append("")
        if len(lines) == 3:
            lines.append("(no log for this range)")
        return "\n".join(lines) + "\n"

    def delete_day(self, day: str):
        self._cache.pop(day, None)
        try:
            self.c.index.kv_del(self._key(day))
        except Exception:
            pass

    def clear_all(self):
        for key in self._day_keys():
            self.delete_day(key[len(PREFIX):])
