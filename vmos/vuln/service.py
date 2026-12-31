"""The vulnerability service: keeps what is installed on every machine, checks it each day against public sources, tells the administrator, patches
on request and then checks that the patch really worked.

What runs where. Reading and matching never wakes anything: the stored list of what is installed on each machine is matched against the
advisory database, so a CVE published this morning is found for machines that are switched off. A machine's software is read from its disk, from outside,
so no machine is started, frozen or touched to be read, and nothing is installed inside it. One job runs at a time because only one machine can be awake at a time.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import aliases as A, collect, dnsprobe, inventory as I, match as M, notify as N, plan as P
from .db import VulnDB
from .net import Http
from .patching import PatchMixin
from .sources import ADVICE_ONLY, INFO, ORDER, askwoody, epss, kev, msrc, mshealth, nvd, osv
from .store import Store

def _same_findings(new: list, old: list) -> bool:
    """True when two lists of findings say the same (when they were first seen, whether they were told and the like are carried over before this is asked)."""
    if len(new) != len(old):
        return False
    skip = ("last", "matched")
    for a, b in zip(new, old):
        if a.keys() - set(skip) != b.keys() - set(skip) or any(a[k] != b[k] for k in a if k not in skip):
            return False
    return True


class _Beside:
    """Work that goes on in its own thread while the check does something else, and hands over what it made (or what stopped it) when it is asked for."""
    def __init__(self, fn, name):
        self.out, self.err = None, None

        def run():
            try:
                self.out = fn()
            except BaseException as e:                                       # handed to whoever asks for the result, not lost in a thread nobody watches
                self.err = e
        self.th = threading.Thread(target=run, name=name, daemon=True)
        self.th.start()

    def alive(self) -> bool:
        return self.th.is_alive()

    def result(self):
        self.th.join()
        if self.err is not None:
            raise self.err
        return self.out


_READER_ID = ""


def _reader_id() -> str:
    """Which version of the code that reads a disk this is. A report made by older code is not trusted to still be right, so a change to it means every machine is read again once."""
    global _READER_ID
    if not _READER_ID:
        h, base = hashlib.sha1(), Path(__file__).resolve().parent
        for p in (base / "offline.py", base / "inventory.py", base / "hive.py", base / "collect.py", base.parent / "prefetch.py"):
            try:
                h.update(p.read_bytes())
            except OSError:
                h.update(b"?")
        _READER_ID = h.hexdigest()[:16]
    return _READER_ID


def _dump(o) -> bytes:
    return json.dumps(o, ensure_ascii=False, allow_nan=False, separators=(",", ":"), default=_plain).encode("utf-8")


def _plain(o):
    if isinstance(o, (set, frozenset)):
        return sorted(o)
    return str(o)


SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
MOD = {"kev": kev, "osv": osv, "msrc": msrc, "nvd": nvd, "epss": epss, "mshealth": mshealth, "askwoody": askwoody}
TTL = {"kev": 6 * 3600, "msrc": 6 * 3600, "epss": 12 * 3600, "mshealth": 6 * 3600, "askwoody": 6 * 3600}
RESCAN_H, STALE_H, DAY = 6, 36, 86400
HOST = "host"
OSV_NOW = 45                       # seconds a check or a reading spends on advisories itself; whatever is left is read in the background (see _catchup_run)
CATCH_SLICE = 120                  # seconds of one stretch of that background reading; the machines are matched again after each
OUTSIDE = "oc-"                    # computers outside VMOS that report through the check-in agent (health.py) are kept like machines, under oc-<id>
MAX_NOTES, MAX_RUNS, MAX_HISTORY = 100, 40, 80


class VulnError(ValueError):
    """A problem to show to the person, in plain words. (A ValueError, so the web layer reports it as a 400.)"""


class Cancelled(Exception):
    pass


class _Interruptible:
    """A machine's disk as the reader sees it, with one difference: every read first asks whether the check was told to stop, so even a long reading of a big disk ends within a moment."""
    def __init__(self, store, stop):
        self._s, self._stop = store, stop

    @property
    def size(self):
        return self._s.size

    def read(self, off, ln):
        self._stop()
        return self._s.read(off, ln)


def default_settings() -> dict:
    return {"daily": True, "hour": 3, "restore_point": True, "restart_after": True, "min_notify": "medium", "nvd_key": "", "winjob_launcher": "auto",
            "email": N.clean_email({}), "hook": N.clean_hook({}), "aliases": []}


def day_start(ts: float) -> float:
    d = dt.datetime.fromtimestamp(ts)
    return d.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


class VulnService(PatchMixin):
    def __init__(self, core, http=None, notifier=None, now=time.time, sleep=time.sleep, host_inventory=None):
        self.c, self.now, self.sleep = core, now, sleep
        self.http = http or Http()
        self.notifier = notifier or N.Notifier()
        self.db = VulnDB(Path(core.cfg.vuln_dir) / "advisories.db", clock=lambda: self.now())
        self.store = Store(Path(core.cfg.vault_dir) / "vuln", core.vault.subkey("vuln"))
        self.mu = threading.RLock()
        self.docs: dict = {}
        self._rev = 0                                   # goes up whenever anything this service keeps is saved or dropped
        self._cmu = threading.RLock()                   # one person at a time builds the lists below; the others wait and take the result
        self.parallel = max(2, min(4, (os.cpu_count() or 2) // 2))   # how many machines' disks are read at the same time (each at a lower priority than the rest of the program)
        self._queued: list = []                         # machines asked to be read while a reading could not take them in; they are read as soon as it has finished
        self._amu = threading.Lock()                    # one reading at a time writes the list of attempts
        self._dmu = threading.RLock()                   # whoever reads a machine's document and writes it back holds this: a reading, the matching and the notices all do, and the matching now also runs in the background
        self.catchup = None                             # the advisories still being read after a check has ended (see _catchup_run): what the Security page shows under the summary
        self._catch_thread = None
        self._catch_cancel = threading.Event()
        self._catch_on = False
        self._catch_rev = 0                             # goes up when the background reading has matched something new
        self._catch_retry = 0.0
        self._match_cache: dict = {}                    # what matching one package at one version found, with the revision of its rules (see match.findings_for)
        self._gc_hold = 0.0                             # (monotonic seconds) until when groups() may go on giving the last list while a check is reading
        self._gc = self._mc = self._gj = (None, None)   # the lists last built (with what they were built from), and the same list already written as JSON
        self.job = None
        self._thread = None
        self._cancel = threading.Event()
        self._yielded = False                                 # the reading was stopped because someone wanted to start, stop or switch a machine
        self._stopped = False
        self.started = now()
        self.retry_at = 0.0
        self.backoff: dict[str, float] = {}
        self._active_seen = (None, 0.0)
        self._job_what = ""
        self.host_inventory = host_inventory
        self.wait = {"patch": 7200, "patch_max": 21600, "settle": 90, "job_start": 900}      # seconds: a Windows update is given 2 hours, and up to 6 while its machine keeps writing to its disk
        self.dns_probe = dnsprobe.probe                                                       # asks the machines' name servers one real question before a Windows patch starts (tests replace it)

    # ------------------------------------------------------------------------------------------------ lifecycle
    def stop(self):
        self._stopped = True
        self._cancel.set()
        self._catch_cancel.set()
        ct = self._catch_thread
        if ct and ct.is_alive():
            ct.join(20)
        t = self._thread
        if t and t.is_alive():
            t.join(20)
        self.c.bay_hold = None
        try:
            self.db.close()
        except Exception:
            pass

    def _audit(self, event, **kw):
        if self.c.audit:
            self.c.audit.log(event, **kw)

    # ------------------------------------------------------------------------------------------------ stored documents
    def _get(self, name, default):
        with self.mu:
            if name not in self.docs:
                self.docs[name] = self.store.load(name, default)
            return self.docs[name]

    def _put(self, name, obj):
        with self.mu:
            self.docs[name] = obj
            self.store.save(name, obj)
            self._rev += 1

    def settings(self) -> dict:
        s = default_settings()
        s.update(self._get("settings", {}))
        return s

    def public_settings(self) -> dict:
        s = self.settings()
        return {"daily": s["daily"], "hour": s["hour"], "restore_point": s["restore_point"], "restart_after": s["restart_after"], "min_notify": s["min_notify"], "winjob_launcher": s["winjob_launcher"],
                "nvd_key_set": bool(s["nvd_key"]), "email": N.public_email(s["email"]), "hook": s["hook"], "aliases": s["aliases"]}

    def save_settings(self, admin_pw: str, raw: dict) -> dict:
        self.c.admin(admin_pw, "vuln.settings")
        s = self.settings()
        raw = raw if isinstance(raw, dict) else {}
        if "daily" in raw:
            s["daily"] = bool(raw["daily"])
        if "hour" in raw:
            if isinstance(raw["hour"], bool) or not isinstance(raw["hour"], int) or not 0 <= raw["hour"] <= 23:
                raise VulnError("Choose an hour between 0 and 23.")
            s["hour"] = raw["hour"]
        for k in ("restore_point", "restart_after"):
            if k in raw:
                s[k] = bool(raw[k])
        if "min_notify" in raw:
            if raw["min_notify"] not in ("low", "medium", "high", "critical"):
                raise VulnError("Choose which severity to be told about: low, medium, high or critical.")
            s["min_notify"] = raw["min_notify"]
        if "winjob_launcher" in raw:
            if raw["winjob_launcher"] not in ("auto", "gpo", "service"):
                raise VulnError("Choose how Windows is told to run its update job: automatic, group policy script or service.")
            s["winjob_launcher"] = raw["winjob_launcher"]
        if raw.get("clear_nvd_key"):
            s["nvd_key"] = ""
        elif raw.get("nvd_key"):
            key = str(raw["nvd_key"]).strip()
            if not re.fullmatch(r"[A-Za-z0-9\-]{20,80}", key):
                raise VulnError("That does not look like an NVD API key (it is letters, numbers and dashes, about 36 characters).")
            s["nvd_key"] = key
        if "email" in raw:
            s["email"] = N.clean_email(raw["email"], s["email"])
        if "hook" in raw:
            s["hook"] = N.clean_hook(raw["hook"])
        if "aliases" in raw:
            s["aliases"] = self._clean_aliases(raw["aliases"])
        self._put("settings", s)
        if "aliases" in raw:
            self.rematch()
        self._audit("vuln.settings", keys=sorted(k for k in raw if k not in ("nvd_key",)), nvd_key_changed=bool(raw.get("nvd_key") or raw.get("clear_nvd_key")))
        return self.public_settings()

    def _clean_aliases(self, rows) -> list[dict]:
        if not isinstance(rows, list) or len(rows) > 200:
            raise VulnError("The list of software names is not in the expected form.")
        out = []
        for r in rows:
            if not isinstance(r, dict):
                raise VulnError("The list of software names is not in the expected form.")
            m = re.sub(r"\s+", " ", str(r.get("match", ""))).strip().lower()[:80]
            pair = A.clean_pair(f"{r.get('vendor', '')}:{r.get('product', '')}")
            if not m or not pair:
                raise VulnError("Each entry needs part of the program's name as it appears on the machine, and the vendor and product names used by the public database (letters, numbers, dots and dashes).")
            out.append({"match": m, "vendor": pair[0], "product": pair[1]})
        return out

    # ------------------------------------------------------------------------------------------------ machines
    def targets(self) -> list[dict]:
        from ..selftest import NAME as SELFTEST_NAME
        tpl = {r["vm_id"]: r["label"] for r in self.c.index.q("SELECT vm_id, label FROM templates")}
        out = []
        for vm in self.c.index.vms():
            if vm["name"] == SELFTEST_NAME or self.c.is_template_copy(vm["id"]):      # a template copy never starts: what is found in machines made from it is what counts
                continue
            out.append({"vid": vm["id"], "name": vm["name"], "state": vm["state"], "private": bool(self.c.accounts.keyed(vm["id"])), "template": vm["id"] in tpl, "label": tpl.get(vm["id"], "")})
        return out

    def _mdoc(self, vid) -> dict:
        return self._get(f"m-{vid}", {})

    def _save_m(self, vid, doc):
        self._put(f"m-{vid}", doc)

    def _reports(self) -> dict:
        out = {}
        for n in self.store.names("m-"):
            d = self._get(n, {})
            if d.get("report"):
                out[n[2:]] = d["report"]
        return out

    def forget(self, vid):
        """What the last check found inside one machine is dropped (the machine has become a person's private machine)."""
        n = "m-" + vid
        self.store.delete(n)
        self.docs.pop(n, None)
        self._rev += 1

    def _forget_gone(self):
        """A machine that no longer exists no longer has weaknesses."""
        live = {t["vid"] for t in self.targets()} | {HOST}
        for n in self.store.names("m-"):
            if n[2:] not in live and not n[2:].startswith(OUTSIDE):
                self.store.delete(n)
                self.docs.pop(n, None)
                self._rev += 1

    # ------------------------------------------------------------------------------------------------ computers outside VMOS (health.py)
    def outside_ingest(self, cid: str, name: str, raw: dict) -> dict:
        """Keeps what the check-in agent on a computer outside VMOS reported, the way a machine's list is kept, so that the Security page and its notices cover it too, and matches it
        against the lists at once. Raises ValueError (in plain words) when the report is not a report. Returns what the health rules need (see outside_exposure)."""
        rep = I.clean_report(raw, now=self.now())
        rep["source"] = "agent"
        vid = OUTSIDE + cid
        with self._dmu:
            self._save_m(vid, dict(self._mdoc(vid), vid=vid, name=name, outside=True, report=rep, scanned=rep["at"], error=""))
        self.rematch(only=vid)
        return self.outside_exposure(cid)

    def outside_exposure(self, cid: str) -> dict:
        """What the lists say about one computer outside VMOS, for the health rules: the weaknesses being used in attacks right now that it could be protected from but is not (a fix exists,
        or its pending update names the weakness), and how many security updates are waiting. A weakness the administrator has accepted is left out."""
        vid = OUTSIDE + cid
        d = self._mdoc(vid)
        rep = d.get("report")
        if not rep:
            return {}
        pend = rep.get("pending") or []
        meta = self.db.get([f["cve"] for f in d.get("findings", [])] + [c for u in pend for c in u["cves"]])
        rules, expl = self._ignores(), set()
        for f in d.get("findings", []):
            if meta.get(f["cve"], {}).get("kev") and f.get("fixed") and not self._ignored(rules, f["cve"], vid):
                expl.add(f["cve"])
        for u in pend:
            for c in u["cves"]:
                if meta.get(c, {}).get("kev") and not self._ignored(rules, c, vid):
                    expl.add(c)
        sev = [str(u.get("sev") or "").lower() for u in pend]
        sec = [u for u, v in zip(pend, sev) if v in ("critical", "important", "moderate", "low") or u["cves"]]
        return {"exploited": sorted(expl), "critical": sev.count("critical"), "important": sev.count("important"), "security_pending": len(sec),
                "reboot_for_security": bool(rep.get("reboot_required")), "pending": len(pend), "open": len(d.get("findings", []))}

    def outside_forget(self, cid: str):
        """A computer was removed from the health check: what was kept about it goes too."""
        self.forget(OUTSIDE + cid)

    # ------------------------------------------------------------------------------------------------ jobs
    def _start(self, kind, title, fn, detail=None):
        with self.mu:
            if self._stopped:
                raise VulnError("The vulnerability check is stopped because the vault is locked.")
            if self.job and self.job["state"] == "running":
                raise VulnError(f"{self.job['title']} is still running. Wait for it to finish, or cancel it.")
            self._cancel.clear()
            self._yielded = False
            job = self.job = {"id": secrets.token_hex(4), "kind": kind, "title": title, "state": "running", "started": self.now(), "finished": 0, "steps": [], "log": [], "pct": 0, "result": None, "error": "", "detail": detail or {}, "data_rev": 0}
            self._thread = threading.Thread(target=self._run, args=(job, fn), daemon=True)
            self._thread.start()
        return {"job": job["id"]}

    def _run(self, job, fn):
        try:
            job["result"] = fn(job)
            job["state"] = "cancelled" if self._cancel.is_set() else "done"
        except Cancelled:
            job["state"] = "cancelled"
        except Exception as e:
            job["state"] = "error"
            job["error"] = str(e) if isinstance(e, VulnError) else f"{type(e).__name__}: {str(e)[:200]}"
            self._audit("vuln.error", kind=job["kind"], error=job["error"][:200])
        finally:
            beside = job.pop("_beside", None)
            if beside is not None and beside.alive():                       # the check ended some other way than by waiting for it: it is told to stop, and given a moment to
                self._cancel.set()
                beside.th.join(30)
            job["finished"] = self.now()
            job["pct"] = 100 if job["state"] == "done" else job["pct"]
            self._job_what = ""
            self.c.bay_hold = None
            self._start_queued()

    def job_view(self) -> dict | None:
        j = self.job
        if not j:
            return None
        return {k: j[k] for k in ("id", "kind", "title", "state", "started", "finished", "steps", "log", "pct", "error", "detail", "data_rev")} | {"result": j["result"] if j["state"] != "running" else None}

    def patching(self) -> bool:
        j = self.job
        return bool(j and j["state"] == "running" and j["kind"] in ("patch", "restart"))

    def cancel(self):
        if not (self.job and self.job["state"] == "running"):
            raise VulnError("Nothing is running.")
        self._cancel.set()
        return {"cancelling": True}

    def _check_cancel(self):
        if self._cancel.is_set() or self._stopped:
            raise Cancelled()

    def _step(self, job, name):
        s = {"name": name, "state": "running", "text": "", "at": self.now()}
        job["steps"].append(s)
        job["log"].append(name)
        del job["log"][:-60]
        return s

    @staticmethod
    def _progress(job, step, text, frac=None):
        """What the card shows while one long step runs. It is not added to the log, which would fill with one line every few seconds."""
        step["text"] = text[:200]
        if frac is not None:
            job["pct"] = max(job["pct"], min(79, 20 + int(frac * 55)))

    @staticmethod
    def _end(step, ok=True, text=""):
        step["state"] = "done" if ok else "failed"
        if text:
            step["text"] = text

    def _say(self, job, step, text, pct=None, log=True):
        step["text"] = text[:200]
        if text and log:
            job["log"].append(text[:200])
            del job["log"][:-60]
        if isinstance(pct, int):
            job["pct"] = max(job["pct"], min(99, pct))

    # ------------------------------------------------------------------------------------------------ the machine bay
    def _hold(self, vid, name, what):
        self.c.bay_hold = {"vid": vid, "name": name, "what": f"{what} “{name}”"}

    def _hold_job(self, what):
        """Keep the machine bay for the whole job, so nobody can pull a machine away between two steps."""
        self._job_what = what
        self.c.bay_hold = {"vid": "", "name": "", "what": what}

    def _hold_read(self, vid, name):
        """While one machine's disk is being read it cannot be deleted, copied or handed over. Starting, stopping or switching machines is NOT held back: whoever wants to is let
        through at once, and the reading stops (see _yield_bay). Several machines can be held at once (see _hold_add)."""
        self._job_what = ""
        self.c.bay_hold = {"vid": vid, "vids": {vid}, "name": name, "what": f"checking “{name}”", "read": True, "yield": self._yield_bay}

    def _hold_add(self, vid, name):
        h = self.c.bay_hold
        if h and h.get("read"):
            h["vids"] = set(h.get("vids") or ()) | {vid}
            h["what"] = f"checking {len(h['vids'])} machines" if len(h["vids"]) > 1 else f"checking “{name}”"

    def _yield_bay(self, timeout=20):
        """Called (from another thread) when someone wants to start, stop or switch a machine while a disk is being read: the reading stops where it is and lets go.
        It can be run again afterwards. Returns when the machine bay is free, or after `timeout` seconds."""
        self._yielded = True
        self._cancel.set()
        end = time.time() + timeout
        while time.time() < end and (self.c.bay_hold or {}).get("read"):
            time.sleep(0.02)

    def _release(self):
        w = self._job_what
        self.c.bay_hold = {"vid": "", "name": "", "what": w} if w else None

    def _settle(self, t, prior, job):
        """Put a machine back as it was: switched off stays switched off, frozen stays frozen."""
        vid = t["vid"]
        if not self.c.is_running(vid):
            return
        try:
            if prior == "dormant":
                try:
                    self.c.shutdown_active(vid, timeout=self.wait["settle"], _hold_ok=True)
                except Exception:
                    self.c.suspend_active(vid, _hold_ok=True)              # it would not switch off by itself: freeze it instead of pulling the plug
                    job["log"].append(f"“{t['name']}” did not switch itself off, so it was frozen instead.")
            else:
                self.c.suspend_active(vid, _hold_ok=True)
        except Exception as e:
            job["log"].append(f"“{t['name']}” could not be put back: {str(e)[:120]}")

    # ------------------------------------------------------------------------------------------------ reading a machine
    def _disk_fp(self, vid):
        """A short description of the machine's disk as it is now: if it is the same later, nothing has been written to it, and reading it again would give the same list."""
        try:
            parts = []
            for d in sorted(self.c._vmdir(vid).iterdir()):
                f = d / "disk.xts"
                if f.exists():
                    s = f.stat()
                    parts.append([d.name, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_ino])
            return [_reader_id(), parts] if parts else None
        except OSError:
            return None

    def _store_report(self, t, rep: dict, fp=None):
        with self._dmu:
            doc = self._mdoc(t["vid"])
            doc = dict(doc, vid=t["vid"], name=t["name"], report=rep, scanned=rep["at"], error="", private=False)
            if fp:
                doc["disk_fp"] = fp
            else:
                doc.pop("disk_fp", None)                                   # a report that was not made from this disk's file must not stand in for a reading of it later
            self._save_m(t["vid"], doc)
        with self._amu:
            att = dict(self._get("attempts", {}))
            att[t["vid"]] = {"at": self.now(), "ok": True, "error": ""}
            self._put("attempts", att)
        self.backoff.pop(t["vid"], None)

    def _fail(self, t, why):
        with self._amu:
            att = dict(self._get("attempts", {}))
            att[t["vid"]] = {"at": self.now(), "ok": False, "error": why[:300]}
            self._put("attempts", att)
        self.backoff[t["vid"]] = self.now() + 1800

    def _read_disk(self, t, job=None, step=None) -> dict:
        """Read what is installed straight from the machine's disk: nothing runs inside it and it is not started, frozen or touched."""
        from . import offline
        if job is not None:
            self._say(job, step, f"Reading the disk of “{t['name']}”…", 20)
        fp = self._disk_fp(t["vid"])                                       # taken before the reading: a write that lands meanwhile makes the next check read again
        try:
            raw = offline.read_machine(_Interruptible(self.c._store(t["vid"]), self._check_cancel))
        except Cancelled:
            raise
        except offline.Unreadable as e:
            self._check_cancel()                                           # a reading that was stopped can look like an unreadable disk: it is reported as stopped
            raise VulnError(str(e))
        except Exception:
            self._check_cancel()
            raise
        self._check_cancel()
        try:
            rep = I.clean_report(raw, now=self.now())
        except ValueError as e:
            raise VulnError(f"The list read from “{t['name']}” could not be understood: {e}")
        self._store_report(t, rep, fp)
        return rep

    def _unchanged(self, t) -> bool:
        """True when this machine's disk has not been written to since it was last read successfully, with the same reading code."""
        doc = self._mdoc(t["vid"])
        fp = doc.get("disk_fp")
        failed = (self._get("attempts", {}).get(t["vid"]) or {}).get("ok", True) is False
        return bool(fp and doc.get("report") and not failed and fp == self._disk_fp(t["vid"]))

    def read_machine(self, t, job=None, step=None, why_not=None) -> dict:
        """What is installed on a machine, read from its disk."""
        return self._read_disk(t, job, step)

    def _scan_one(self, t, job, force=False) -> str:
        """Read one machine from its disk. Returns '' when read, otherwise why it was not. A disk that has not been written to since it was last read is not read again
        (the list would come out the same), unless force: the Read again button always reads."""
        step = self._step(job, f"Reading “{t['name']}”")
        try:
            if t["private"]:
                self._end(step, False, "Belongs to one person, so the administrator cannot look inside it.")
                return "private"
            if not force and self._unchanged(t):
                rep = dict(self._mdoc(t["vid"])["report"], at=self.now())
                self._store_report(t, rep, self._mdoc(t["vid"])["disk_fp"])
                self._end(step, True, "Nothing has been written to its disk since the last reading, so it was not read again")
                return ""
            try:
                self._read_disk(t, job, step)
            except VulnError as e:
                reason = str(e)
                self._fail(t, reason)
                self._end(step, False, reason)
                return reason
            self._end(step, True, "Done (read from its disk)")
            return ""
        except Cancelled:
            self._end(step, False, "Cancelled")
            raise
        except Exception as e:
            why = str(e) if isinstance(e, (VulnError,)) or type(e).__name__ in ("VMOSError", "VMLocked") else f"{type(e).__name__}: {str(e)[:160]}"
            self._fail(t, why)
            self._end(step, False, why)
            return why

    def _read_all(self, job, work, fn, done=None):
        """Run fn(t) for every machine in `work`, up to self.parallel at a time, each reader at a lower priority than the rest of the program (a machine's disk is read through
        the decrypting disk server, which costs processor time that the running machines need). done(t, result) is called as each one finishes. Returns [(t, result)] in the order
        given; a reading that was stopped makes the whole call end in Cancelled once the others have stopped too."""
        def run(t):
            try:
                os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 10)       # this thread only: Linux keeps a niceness for each thread
            except (AttributeError, OSError):
                pass
            return fn(t)
        if len(work) <= 1 or self.parallel <= 1:
            out = []
            for t in work:
                self._check_cancel()
                r = fn(t)
                out.append((t, r))
                if done:
                    done(t, r)
            return out
        res, stopped = {}, None
        with ThreadPoolExecutor(max_workers=min(self.parallel, len(work)), thread_name_prefix="vmos-vuln-read") as ex:
            futs = [(t, ex.submit(run, t)) for t in work]
            for t, f in futs:
                try:
                    res[t["vid"]] = f.result()
                except Cancelled as e:
                    stopped = e
                    continue
                if done:
                    done(t, res[t["vid"]])
        if stopped is not None:
            raise stopped
        return [(t, res[t["vid"]]) for t in work]

    def _scan_host(self, job):
        step = self._step(job, "Reading this server")
        try:
            inv = self.host_inventory
            if inv is None:
                if collect.IS_WIN:
                    raise VulnError("This server's package list could not be read here.")
                inv = collect.linux_inventory
            rep = I.clean_report(inv(), now=self.now())
            with self._dmu:
                self._save_m(HOST, dict(self._mdoc(HOST), vid=HOST, name="This server (Yado One)", host=True, report=rep, scanned=rep["at"], error=""))
            self._end(step, True, f"{len(rep['items'])} packages")
        except Exception as e:
            self._end(step, False, str(e)[:160])

    # ------------------------------------------------------------------------------------------------ feeds and matching
    def _queries(self, reports):
        extra = self.settings()["aliases"]
        osvq, prods = set(), set()
        for rep in reports:
            eco = I.osv_ecosystem(rep["os"])
            for it in rep["items"]:
                if it.get("i"):
                    continue
                if it["k"] == "deb" and eco:
                    osvq.add((eco, it["s"], it["sv"]))
                elif it["k"] in ("win", "dotnet"):
                    pair = A.cpe_of(it, extra)
                    if pair:
                        prods.add(pair)
        return sorted(osvq), sorted(prods)

    def feed_status(self) -> list[dict]:
        reports = list(self._reports().values())
        any_win = any(r["os"]["family"] == "windows" for r in reports)
        osvq, prods = self._queries(reports)
        rel = {"kev": True, "epss": True, "osv": bool(osvq), "msrc": any_win, "nvd": bool(prods), "mshealth": any_win, "askwoody": any_win}
        out = []
        for s in ORDER:
            st = self.db.meta(f"status:{s}", {})
            out.append({"id": s, **{k: INFO[s][k] for k in ("label", "about", "url", "covers")}, "relevant": rel[s], "at": st.get("at", 0), "ok": st.get("ok"), "last_ok": st.get("last_ok", 0),
                        "n": st.get("n", 0), "note": st.get("note", ""), "error": st.get("error", ""), "warn": st.get("warn", "")})
        return out

    def _record(self, src, r):
        old = self.db.meta(f"status:{src}", {})
        now = self.now()
        self.db.set_meta(f"status:{src}", {"at": now, "ok": bool(r.get("ok")), "n": r.get("n", 0), "note": str(r.get("note", ""))[:200], "error": str(r.get("error", ""))[:300], "warn": str(r.get("warn", ""))[:300],
                                           "last_ok": now if r.get("ok") else old.get("last_ok", 0)})

    def refresh_feeds(self, job=None, force=False, tried=None, osv_budget=None) -> dict:
        """Read the advisory sources for what is installed. tried: when one check reads the sources twice (once while the disks are read, once for whatever they turned up),
        this is where the first time is written down, so the second only asks about what is new and never repeats a source that has just been read or has just failed."""
        reports = list(self._reports().values())
        osvq, prods = self._queries(reports)
        any_win = any(r["os"]["family"] == "windows" for r in reports)
        key = self.settings()["nvd_key"]
        now = self.now()
        todo = [("kev", {})]
        if osvq:
            todo.append(("osv", {"queries": osvq, "force": force}))
        if any_win:
            todo.append(("msrc", {"months": 3, "now": now}))
        if prods:
            todo.append(("nvd", {"products": prods, "api_key": key, "now": now}))
        if any_win:                                                        # which Windows updates are known to cause trouble (advice only: a failure here never stops a check)
            builds = sorted({(r["os"].get("build"), bool(r["os"].get("server"))) for r in reports if r["os"]["family"] == "windows" and isinstance(r["os"].get("build"), int)})
            todo.append(("mshealth", {"builds": builds, "now": now}))
            todo.append(("askwoody", {"now": now}))
        out = {}
        for src, kw in todo:
            self._check_cancel()
            if tried is not None:
                asked = set(kw.get("queries") or kw.get("products") or kw.get("builds") or ())
                if src in tried and asked <= tried[src]:
                    continue
                tried[src] = asked
            st = self.db.meta(f"status:{src}", {})
            if src in TTL and not force and st.get("ok") and now - st.get("at", 0) < TTL[src]:
                out[src] = {"ok": True, "skipped": True}
                continue
            step = self._step(job, f"Reading {INFO[src]['label']}") if job is not None else None
            if src == "osv":                                               # the slow one: it shows how far it has got and stops when asked
                kw = dict(kw, stop=self._check_cancel, say=(lambda t, f, s=step: self._progress(job, s, t, f)) if step is not None else None)
                if osv_budget:
                    kw["budget"] = osv_budget
            try:
                r = MOD[src].update(self.db, self.http, **kw)
            except Cancelled:
                if step is not None:
                    self._end(step, False, "Cancelled")
                raise
            except Exception as e:
                r = {"ok": False, "error": f"{type(e).__name__}: {str(e)[:150]}"}
            if r.get("busy"):                                                # another reading of advisories is going on in the background and carries on with the same list
                out[src] = r
                if step is not None:
                    self._end(step, True, "Being read in the background")
                continue
            self._record(src, r)
            out[src] = r
            if step is not None:
                self._end(step, bool(r.get("ok")), r.get("error") or r.get("warn") or (r.get("note", "") if r.get("partial") else f"{r.get('n', 0)} records" if r.get("n") else r.get("note", "")))
        return out

    # ------------------------------------------------------------------------------------------------ advisories read in the background
    def catchup_view(self) -> dict | None:
        c = self.catchup
        if not c:
            return None
        return {k: c.get(k) for k in ("state", "started", "finished", "left", "total", "text", "error")}

    def _catch_check(self):
        if self._catch_cancel.is_set() or self._stopped:
            raise Cancelled()

    def _catchup_kick(self, baseline=False):
        """Advisories that a check or a reading did not get to in its first minute are read on in a thread of their own, a few at a time, at a lower priority, and the machines are matched
        again after each stretch, so what has been read shows up while the rest comes in. Nothing waits for it: a machine can be read, a check started or an update installed meanwhile."""
        if self._stopped or self.now() < self._catch_retry:
            return
        with self.mu:
            t = self._catch_thread
            n = osv.pending(self.db)
            if (t and t.is_alive()) or not n:
                if n and self.catchup and baseline:
                    self.catchup["baseline"] = True
                return
            self._catch_cancel.clear()
            self._catch_on = True
            self.catchup = {"state": "running", "started": self.now(), "finished": 0, "left": n, "total": n, "text": "Starting", "error": "", "baseline": bool(baseline)}
            self._catch_thread = threading.Thread(target=self._catchup_run, args=(self.catchup,), name="vmos-vuln-catchup", daemon=True)
            self._catch_thread.start()

    def _catchup_run(self, st):
        try:
            os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 10)         # the program's other work comes first
        except (AttributeError, OSError):
            pass
        fails = 0
        try:
            while True:
                self._catch_check()
                left0 = osv.pending(self.db)
                if not left0:
                    break
                osvq, _ = self._queries(list(self._reports().values()))

                def say(text, frac, left0=left0):
                    st["text"] = text[:200]
                    if frac is not None:
                        st["left"] = max(0, int(left0 * (1 - frac)))
                r = osv.update(self.db, self.http, queries=osvq, say=say, stop=self._catch_check, budget=CATCH_SLICE, wait=True)
                self._record("osv", r)
                self.rematch()
                self._catch_rev += 1
                left = osv.pending(self.db)
                st["left"] = left
                if left == 0:
                    break
                if r.get("ok") and left < left0:
                    fails = 0
                    continue
                fails += 1
                st["text"] = "Waiting to try again"
                if fails >= 3:
                    st["error"] = (r.get("error") or r.get("warn") or "The advisory source did not answer.")[:200]
                    self._catch_retry = self.now() + 900
                    break
                for _ in range(60):                                                   # a minute, in one-second steps so that a cancel is heard
                    self._catch_check()
                    time.sleep(1)
        except Cancelled:
            st["state"] = "stopped"
        except Exception as e:                                                        # noqa: BLE001 - a thread nobody watches must not die without a word
            st["error"] = f"{type(e).__name__}: {str(e)[:160]}"
            self._catch_retry = self.now() + 900
        finally:
            self._catch_on = False
            if st["state"] == "running":
                st["state"] = "error" if st["error"] else "done"
            st["finished"] = self.now()
            st["text"] = ""
            if st["state"] == "done" and not self._stopped:
                try:                                                                  # what turned up while it ran is told once, now
                    j = {"steps": [], "log": [], "pct": 0, "data_rev": 0}
                    fresh = self.rematch()
                    self._announce(fresh, bool(st.get("baseline")), {n[2:] for n in self.store.names("m-")}, j)
                    if not st.get("baseline"):
                        self._announce_fixes(j)
                except Exception:                                                     # noqa: BLE001
                    pass
            self._catch_rev += 1

    def rematch(self, only=None) -> dict:
        """Match every stored report (or just the one for `only`) against the advisory database. Returns {vid: [new findings]} (those not told to the administrator yet)."""
        extra, now, fresh = self.settings()["aliases"], self.now(), {}
        for n in ([f"m-{only}"] if only else self.store.names("m-")):
            with self._dmu:
                doc = self._get(n, {})
                rep = doc.get("report")
                if not rep:
                    continue
                running = (rep.get("kernel") or {}).get("running") or (rep.get("os") or {}).get("kernel")
                if running and (rep.get("os") or {}).get("family") == "linux":
                    collect.mark_kernels(rep.get("items", []), running)      # what belongs to a kernel that is not the one running is set aside, also for a reading made before the rule for it was this wide
                raw = M.findings_for(self.db, rep, extra, self._match_cache)
                M.tag_components(raw, lambda raw=raw: self.db.get([f["cve"] for f in raw]), rep)
                old = doc.get("findings", [])
                prev = {(f["cve"], f["item"]["n"]): f for f in old}
                for f in raw:
                    p = prev.get((f["cve"], f["item"]["n"]))
                    f["first"] = p["first"] if p else now
                    f["noted"] = bool(p and p.get("noted"))
                    if p and p.get("fix_new"):                                  # a fix that appeared earlier and has not been told yet is still news
                        f["fix_new"], f["fix_told"] = p["fix_new"], bool(p.get("fix_told"))
                    if p and not p.get("fixed") and f["fixed"] and f["how"] in ("apt", "windows-update"):
                        f["fix_new"], f["fix_told"] = now, False                 # nobody had published a fix for this one; now there is one that can be installed
                if not _same_findings(raw, old):                               # nothing changed: the document is not written again, and nothing that was built from it is built again
                    self._save_m(n[2:], dict(doc, findings=raw))
                fresh[n[2:]] = [f for f in raw if not f["noted"]]
        return fresh

    # ------------------------------------------------------------------------------------------------ what is wrong (reading)
    def _ignores(self) -> list[dict]:
        now = self.now()
        return [r for r in self._get("ignores", []) if not r.get("until") or r["until"] > now]

    @staticmethod
    def _ignored(rules, cve, vid):
        for r in rules:
            if r["cve"] == cve and r["vid"] in ("", vid):
                return r
        return None

    def _stamp(self) -> tuple:
        """What the lists depend on, in one value: when it is the same as last time the list built then is still right. The clock counts in five minutes, which is as exact as "new today"
        needs (a rebuild of a long list is not free). The last two parts say whether a check is reading and how far it has got (see groups)."""
        j = self.job
        return (self._rev, self.db.rev, int(self.now() // 300), bool(j and j["state"] == "running" and j["kind"] in ("check", "scan")) or self._catch_on, (j["data_rev"] if j else 0, self._catch_rev))

    def groups(self) -> list[dict]:
        """Every open weakness, one row per CVE, with the machines it touches. Built once, and again only after something it is made from has changed. Nobody may change what it returns.
        While a check is reading, advisories arrive many times a second and every one of them is a change; building a list of tens of thousands of rows for each page that asks would
        take longer than the check itself. So then the last list is kept for a few seconds (as long as the last build took, several times over), unless the check says it has new
        results (data_rev) or has ended."""
        stamp = self._stamp()
        got, val = self._gc
        if got == stamp:
            return val
        if got is not None and stamp[3] and got[2:] == stamp[2:] and time.monotonic() < self._gc_hold:
            return val
        with self._cmu:
            got, val = self._gc
            if got == stamp:
                return val
            t0 = time.monotonic()
            val = self._build_groups()
            self._gc = (stamp, val)
            self._gc_hold = time.monotonic() + max(2.0, 4 * (time.monotonic() - t0))
            return val

    def _build_groups(self) -> list[dict]:
        rules, now = self._ignores(), self.now()
        names = {}
        by: dict[str, list] = {}
        for n in self.store.names("m-"):
            d = self._get(n, {})
            for f in d.get("findings", []):
                by.setdefault(f["cve"], []).append((d, f))
                names[d["vid"]] = d.get("name", d["vid"])
        meta = self.db.get(list(by))
        day = dt.datetime.fromtimestamp(now - 2 * DAY).strftime("%Y-%m-%d")
        out = []
        for cve, rows in by.items():
            c = meta.get(cve, {})
            ms = []
            for d, f in rows:
                ig = self._ignored(rules, cve, d["vid"])
                rep = d["report"]
                kern = rep.get("kernel") or {}
                restart = P.is_kernel(f) and bool(kern.get("newest")) and kern.get("newest") != kern.get("running")
                ms.append({"vid": d["vid"], "name": d.get("name", d["vid"]), "host": bool(d.get("host")), "software": P.label(f), "base": f["item"]["n"], "have": f["item"]["v"], "fixed": f["fixed"], "how": f["how"],
                           "kb": f["kb"], "state": "ignored" if ig else "restart" if restart else "open", "first": f["first"], "new": now - f["first"] < DAY, "ignore": {"until": ig.get("until", 0), "reason": ig.get("reason", ""), "vid": ig.get("vid", "")} if ig else None,
                           "component": f.get("component", ""), "kind": f["item"]["k"], "auto": P.can_automate(f) and not d.get("outside"), "note": f.get("note", "")})
            if not ms:
                continue
            live = [m for m in ms if m["state"] != "ignored"]
            out.append({"cve": cve, "title": c.get("title") or cve, "summary": (c.get("summary") or "")[:400], "sev": c.get("sev", "unknown"), "score": c.get("score"), "kev": c.get("kev", False), "kev_due": c.get("kev_due", ""),
                        "ransom": c.get("ransom", False), "epss": c.get("epss"), "published": c.get("published", ""), "published_today": bool(c.get("published")) and c["published"][:10] >= day, "refs": c.get("refs", [])[:4],
                        "known": bool(c), "machines": sorted(ms, key=lambda m: m["name"].lower()), "open": len(live), "ignored": len(ms) - len(live), "new": any(m["new"] and m["state"] != "ignored" for m in ms),
                        "fixable": any(m["auto"] and not m["host"] and m["state"] == "open" for m in ms), "component": next((m["component"] for m in ms if m["component"]), "")})
        out.sort(key=lambda g: (not g["kev"], not g["ransom"], -SEV_RANK.get(g["sev"], 0), -(g["epss"] or 0), -(g["score"] or 0), g["cve"]))
        return out

    def machines(self) -> list[dict]:
        """One row per machine. Built once, like groups(); a machine that is added, renamed, started or stopped counts as a change."""
        tg = self.targets()
        stamp = self._stamp() + (tuple((t["vid"], t["name"], t["state"], t["private"], t["template"], t["label"]) for t in tg),)
        got, val = self._mc
        if got == stamp:
            return val
        with self._cmu:
            got, val = self._mc
            if got == stamp:
                return val
            val = self._build_machines(tg)
            self._mc = (stamp, val)
            return val

    def _build_machines(self, tg) -> list[dict]:
        now, rules = self.now(), self._ignores()
        att = self._get("attempts", {})
        out = []
        rows = [dict(t, host=False) for t in tg] + [{"vid": HOST, "name": "This server (Yado One)", "state": "active", "private": False, "template": False, "label": "", "host": True}]
        rows += [{"vid": n[2:], "name": self._get(n, {}).get("name", n[2:]), "state": "outside", "private": False, "template": False, "label": "", "host": False, "outside": True}
                 for n in self.store.names("m-" + OUTSIDE)]
        for t in rows:
            d = self._mdoc(t["vid"])
            rep = d.get("report")
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
            kevn = 0
            fixnow = 0             # weaknesses with a fix in the standard channel (apt / Windows Update): these are what a normal update clears
            fixnow_kev = 0         # of those, how many are being exploited
            fixnow_std = 0         # of the apt ones, how many have a NON-kernel package (the one-click "Apply security updates" button handles exactly these)
            fixnow_kernel = 0      # of the apt ones, how many are fixable only by a kernel package -> a kernel update, which needs a reboot done deliberately
            if d.get("findings"):
                meta = self.db.get([f["cve"] for f in d["findings"]])
                for f in d["findings"]:
                    if self._ignored(rules, f["cve"], t["vid"]):
                        continue
                    m = meta.get(f["cve"], {})
                    sev[m.get("sev", "unknown")] = sev.get(m.get("sev", "unknown"), 0) + 1
                    kev = bool(m.get("kev"))
                    kevn += 1 if kev else 0
                    apt = f.get("how") == "apt" and f.get("pkgs")
                    standard = apt or (f.get("how") == "windows-update" and f.get("kb"))
                    if standard:
                        fixnow += 1
                        fixnow_kev += 1 if kev else 0
                    if apt:
                        if any(not str(p).startswith("linux-") for p in f["pkgs"]):
                            fixnow_std += 1
                        else:
                            fixnow_kernel += 1
            a = att.get(t["vid"]) or {}
            if t["private"]:
                cover, why = "private", "Belongs to one person, so it cannot be read from here. Patch its template, or ask the person to check it from their portal."
            elif not rep:
                cover, why = ("failed", a.get("error", "")) if a.get("error") else ("never", "Not read yet.")
            elif now - rep["at"] > STALE_H * 3600:
                cover, why = "stale", "Last read more than a day and a half ago."
            else:
                cover, why = "ok", ""
            out.append({"vid": t["vid"], "name": t["name"], "host": t["host"], "outside": bool(t.get("outside")), "template": t["template"], "label": t["label"], "state": t["state"], "private": t["private"], "cover": cover, "why": why,
                        "scanned": rep["at"] if rep else 0, "os": I.os_label(rep["os"]) if rep else "", "items": len(rep["items"]) if rep else 0, "family": rep["os"]["family"] if rep else "",
                        "sev": sev, "open": sum(sev.values()), "exploited": kevn, "fixable_now": fixnow, "fixable_std": fixnow_std, "fixable_kernel": fixnow_kernel, "exploited_fixable": fixnow_kev, "reboot": bool(rep and rep.get("reboot_required")), "reasons": (rep or {}).get("reboot_reasons", []),
                        "error": a.get("error", "") if not a.get("ok", True) else "", "pending": len(rep["pending"]) if rep else 0, "dropped": rep["dropped"] if rep else 0})
        return out

    def machine_detail(self, vid, findings=200) -> dict:
        """What was read from one machine. Its weaknesses are the most urgent `findings` of them (the whole list can be tens of thousands long, and nothing on a page shows more
        than a screenful); `findings_total` says how many there are."""
        d = self._mdoc(vid)
        if not d.get("report"):
            raise KeyError(vid)
        rep = d["report"]
        fs = []
        if findings:
            for g in self.groups():                                       # already ordered, most urgent first, and kept
                m = next((m for m in g["machines"] if m["vid"] == vid), None)
                if m:
                    fs.append({"cve": g["cve"], "title": g["title"], "sev": g["sev"], "kev": g["kev"], "software": m["software"], "have": m["have"], "fixed": m["fixed"], "how": m["how"], "kb": m["kb"],
                               "ignored": m["state"] == "ignored"})
                    if len(fs) >= findings:
                        break
        items = [{"k": i["k"], "n": i["n"], "v": i["v"], "i": bool(i.get("i"))} for i in rep["items"]]
        return {"vid": vid, "name": d.get("name", vid), "scanned": rep["at"], "os": rep["os"], "items": items, "hotfixes": rep["hotfixes"], "pending": rep["pending"], "pending_known": rep["pending_known"],
                "reboot": rep["reboot_required"], "reasons": rep["reboot_reasons"], "kernel": rep["kernel"], "findings": fs, "findings_total": len(d.get("findings", [])), "dropped": rep["dropped"]}

    def summary(self, gs=None, ms=None) -> dict:
        gs = self.groups() if gs is None else gs
        op = [g for g in gs if g["open"]]
        sev = {s: sum(1 for g in op if g["sev"] == s) for s in ("critical", "high", "medium", "low", "unknown")}
        ms = self.machines() if ms is None else ms
        real = [m for m in ms if not m["host"]]
        scanned = [m for m in real if m["scanned"]]
        st = self.settings()
        s = {"cves": len(op), "sev": sev, "exploited": sum(1 for g in op if g["kev"]), "new": sum(1 for g in op if g["new"]), "fixable": sum(1 for g in op if g["fixable"]),
             "machines": len(real), "scanned": len(scanned), "stale": sum(1 for m in real if m["cover"] == "stale"), "private": sum(1 for m in real if m["private"]), "uncovered": sum(1 for m in real if m["cover"] in ("never", "failed")),
             "last_check": self.db.meta("last_check", 0), "next_check": self.next_check() if st["daily"] else 0, "unread": sum(1 for n in self._get("notes", []) if not n.get("read")), "job": self.job_view() and {"state": self.job["state"], "title": self.job["title"]},
             "data_age_h": self._data_age_h(), "restart": sum(1 for m in real if m["reboot"]), "alert": self._alert(gs)}
        s["level"] = "none" if not scanned and not self._mdoc(HOST).get("report") else "act" if s["exploited"] or sev["critical"] else "watch" if op else "ok"
        return s

    def _alert(self, gs: list[dict]) -> dict:
        """What the pop-up on Home says: the machines with a weakness that attackers are using, or that is rated critical or high, that is still open, and how many of those VMOS can fix by itself.
        Lower ratings are left to the badge on the menu. "newest" is when the latest of them was first seen: the pop-up comes back at once for something newer than it has already shown."""
        by: dict[str, dict] = {}
        newest = 0
        for g in gs:
            if not (g["kev"] or g["sev"] in ("critical", "high")):
                continue
            for m in g["machines"]:
                if m["state"] != "open":
                    continue
                r = by.setdefault(m["vid"], {"vid": m["vid"], "name": m["name"], "host": bool(m["host"]), "exploited": 0, "critical": 0, "high": 0, "fixable": 0})
                r["exploited" if g["kev"] else "critical" if g["sev"] == "critical" else "high"] += 1          # each weakness is counted once, under the worst thing that is true of it
                r["fixable"] += 1 if m["auto"] and not m["host"] else 0
                newest = max(newest, int(m["first"] or 0))
        ms = sorted(by.values(), key=lambda r: (-r["exploited"], -r["critical"], -r["high"], r["name"].lower()))
        return {"machines": ms[:20], "total": len(ms), "newest": newest, "fixable": sum(1 for r in ms if r["fixable"]), "patchable": [r["vid"] for r in ms if r["fixable"]][:200]}

    def _data_age_h(self):
        ok = [x["last_ok"] for x in self.feed_status() if x["relevant"] and x["id"] not in ADVICE_ONLY]
        if not ok or not all(ok):
            return None
        return round((self.now() - min(ok)) / 3600, 1)

    def overview(self, cves=True) -> dict:
        gs, ms = self.groups(), self.machines()
        return {"now": self.now(), "summary": self.summary(gs, ms), "cves": gs[:1500] if cves else [], "machines": ms, "runs": self._get("runs", [])[:15], "history": self._get("history", [])[:30],
                "notes": self._get("notes", [])[:40], "feeds": self.feed_status(), "settings": self.public_settings(), "job": self.job_view(), "catchup": self.catchup_view(), "db": self.db.stats(), "ignores": self._ignores()}

    def overview_json(self) -> bytes:
        """overview() already written out as JSON, for the web page. The long list of weaknesses is written once and kept with the list; only the small parts are written each time."""
        gs = self.groups()
        got, frag = self._gj
        if got is not gs:
            frag = _dump(gs[:1500])
            self._gj = (gs, frag)
        o = self.overview(cves=False)
        del o["cves"]
        return _dump(o)[:-1] + b',"cves":' + frag + b"}"

    # ------------------------------------------------------------------------------------------------ schedule
    def next_check(self) -> float:
        s = self.settings()
        now = self.now()
        d = dt.datetime.fromtimestamp(now).replace(hour=s["hour"], minute=0, second=0, microsecond=0)
        if d.timestamp() <= now:
            d += dt.timedelta(days=1)
        return d.timestamp()

    def _due(self) -> bool:
        s = self.settings()
        if not s["daily"] or self.now() < self.retry_at:
            return False
        last = self.db.meta("last_check", 0)
        if not last:
            return self.now() - self.started > 90                             # first run: a minute and a half after the vault was opened
        sched = dt.datetime.fromtimestamp(self.now()).replace(hour=s["hour"], minute=0, second=0, microsecond=0)
        if sched.timestamp() > self.now():
            sched -= dt.timedelta(days=1)
        return last < sched.timestamp()

    def tick(self):
        """Called by the scheduler every half minute. Starts the daily check when it is due and reads the awake machine's disk now and then; never waits."""
        if self._stopped or not self.c.index or (self.job and self.job["state"] == "running"):
            return
        sj = self.c.selftest_job
        if sj and not sj["done"]:
            return                                                                # the self-test needs the machine bay to itself
        try:
            self._catchup_kick()                                                 # advisories left over from before a restart are read on
            if self._get("winjobs", {}):
                self.c.reap()                                                         # a machine that switched itself off while nobody was looking is noticed, so its leftover job can be taken away
            if self.recover_jobs():
                return
            if self._due():
                self.check(scope="auto", kind="daily")
                return
            vid = self.c.runtime.active
            if not vid:
                self._active_seen = (None, 0.0)
                return
            if self._active_seen[0] != vid:
                self._active_seen = (vid, self.now())
            t = next((x for x in self.targets() if x["vid"] == vid), None)
            if not t or t["private"] or self.now() - self._active_seen[1] < 40:
                return
            last = self._mdoc(vid).get("scanned", 0)
            if self.now() - last > RESCAN_H * 3600 and self.now() >= self.backoff.get(vid, 0):
                self.check(scope="awake", kind="auto")
        except VulnError:
            pass
        except Exception as e:
            self._audit("vuln.error", where="tick", error=f"{type(e).__name__}: {str(e)[:150]}")

    # ------------------------------------------------------------------------------------------------ checking
    def check(self, scope="awake", kind="manual"):
        """scope: 'awake' reads every machine from its disk (nothing is started, no password); 'auto' is the daily run, which leaves a machine alone that was read recently."""
        if scope not in ("awake", "auto"):
            raise VulnError("Unknown kind of check.")
        title = {"awake": "Checking the machines and the advisory sources", "auto": "Daily vulnerability check"}[scope]
        return self._start("check", title, lambda job: self._check_job(job, scope, kind), {"scope": scope})

    def scan(self, vid):
        """Read one machine now. Its disk is read from outside, so no password is needed and nothing is started. When a reading is already going on, this machine joins it (and is read
        alongside the others); when that one is past reading disks, this one is read as soon as it has finished. Neither is an error."""
        if vid == HOST:
            title = "Reading this server"
        else:
            t = next((x for x in self.targets() if x["vid"] == vid), None)
            if not t:
                raise KeyError(vid)
            if t["private"]:
                raise VulnError("This machine belongs to one person, so the administrator cannot look inside it.")
            title = f"Reading “{t['name']}”"
        with self.mu:
            j = self.job
            if j and j["state"] == "running" and j["kind"] in ("scan", "check") and not self._stopped:
                if j.get("reading") and vid not in j["more"]:
                    j["more"].append(vid)
                    if vid != HOST:
                        self._hold_add(vid, t["name"])
                    return {"job": j["id"], "joined": True}
                if not j.get("reading") and vid not in self._queued:
                    self._queued.append(vid)
                return {"job": j["id"], "queued": True}
        return self._start("scan", title, lambda job: self._scan_job(job, [vid]), {"vid": vid})

    def _read_joined(self, job, fn, done):
        """Whatever was asked for while the machines were being read is read now, until nobody is waiting."""
        while True:
            with self.mu:
                more, job["more"] = job["more"], []
                if not more:
                    job["reading"] = False                                   # a request that comes after this is queued for the next reading, not lost
                    return
            tg = {t["vid"]: t for t in self.targets()}
            work = [tg[v] for v in more if v in tg and not tg[v]["private"]]
            if HOST in more:
                self._scan_host(job)
            if work:
                for t in work:
                    self._hold_add(t["vid"], t["name"])
                job["title"] = f"Reading {len(work)} more machine{'s' if len(work) != 1 else ''}"
                self._read_all(job, work, fn, done)

    def _start_queued(self):
        """The machines that were asked for while a reading could not take them in are read now."""
        with self.mu:
            vids, self._queued = self._queued, []
        if not vids or self._stopped:
            return
        try:
            tg = {t["vid"]: t for t in self.targets()}
            vids = [v for v in vids if v == HOST or (v in tg and not tg[v]["private"])]
            if vids:
                self._start("scan", f"Reading {len(vids)} machine{'s' if len(vids) != 1 else ''}" if len(vids) > 1 else "Reading the machine asked for", lambda job: self._scan_job(job, vids), {"vids": vids})
        except Exception:
            pass

    def _scan_job(self, job, vids):
        """Read the machines asked for (up to self.parallel at a time), then the advisories they need, then match and tell."""
        tg = {t["vid"]: t for t in self.targets()}
        work = [tg[v] for v in vids if v in tg and not tg[v]["private"]]
        why = [""]
        job["more"], job["reading"] = [], True
        try:
            if work:
                self._hold_read(work[0]["vid"], work[0]["name"])
                for t in work[1:]:
                    self._hold_add(t["vid"], t["name"])
            if HOST in vids:
                self._scan_host(job)
            self._read_all(job, work, lambda t: self._scan_one(t, job, force=True), lambda t, r: why.__setitem__(0, why[0] or r or ""))
            self._read_joined(job, lambda t: self._scan_one(t, job, force=True), lambda t, r: None)
        finally:
            job["reading"] = False
            self._release()
            if self._yielded:
                job["log"].append("The reading was stopped so that a machine could be started, stopped or switched. Press Read again to check it later.")
        self.refresh_feeds(job, osv_budget=OSV_NOW)
        fresh = self.rematch()
        self._announce(fresh, False, {n[2:] for n in self.store.names("m-")}, job)
        self._announce_fixes(job)
        self._catchup_kick()
        return {"why": why[0]}

    def _check_job(self, job, scope, kind) -> dict:
        t0, now = self.now(), self.now()
        prev_docs = {n[2:] for n in self.store.names("m-") if self._get(n, {}).get("report")}
        first_run = not self.db.meta("last_check", 0)
        self._forget_gone()
        tg = self.targets()
        awake_id = self.c.runtime.active
        counts = {"read": 0, "skipped": 0, "failed": 0, "asleep": 0}
        self._scan_host(job)
        tried: dict = {}
        early = job["_beside"] = _Beside(lambda: self.refresh_feeds(job, tried=tried, osv_budget=OSV_NOW), "vmos-vuln-feeds")      # the downloads for what is already known go on while the disks are read
        order = sorted(tg, key=lambda t: (t["vid"] != awake_id, self._mdoc(t["vid"]).get("scanned", 0)))
        stale_after = (STALE_H - 16) * 3600 if scope == "auto" else 0
        work = []
        for t in order:
            awake = t["vid"] == awake_id
            if not awake and t["private"]:
                counts["skipped"] += 1
            elif not awake and scope == "auto" and self.now() - self._mdoc(t["vid"]).get("scanned", 0) < stale_after:
                pass                                                           # read recently enough: let it sleep
            else:
                work.append(t)
        total, fin = max(1, len(work)), [0]

        def tally(t, r):
            counts["read" if not r else "asleep" if r == "asleep" else "skipped" if r == "private" else "failed"] += 1
            fin[0] += 1
            job["pct"] = max(job["pct"], 5 + int(35 * fin[0] / total))
        job["more"], job["reading"] = [], True
        try:
            self._check_cancel()
            self._read_all(job, work, lambda t: self._scan_one(t, job), tally)
            self._read_joined(job, lambda t: self._scan_one(t, job, force=True), tally)         # machines asked for while this was reading
        finally:
            job["reading"] = False
            self._release()                                                  # (reading a disk never starts, stops or switches a machine, so nothing has to be put back)
        self._check_cancel()
        if early.alive():                                                           # the downloads are not finished: what was just read is matched with what is known so far, and shows at once
            step = self._step(job, "Matching what was just read against what is already known")
            self.rematch()
            self._end(step, True, "More is still being downloaded")
            job["data_rev"] += 1
        feeds = early.result()
        feeds.update(self.refresh_feeds(job, tried=tried, osv_budget=OSV_NOW))                          # whatever the disks turned up that was not asked about yet
        step = self._step(job, "Matching what is installed against known weaknesses")
        fresh = self.rematch()
        self._end(step, True, "")
        job["data_rev"] += 1
        job["pct"] = max(job["pct"], 85)
        cves = sorted({f["cve"] for fl in (self._mdoc(n[2:]).get("findings", []) for n in self.store.names("m-")) for f in fl})
        if cves:
            st = self.db.meta("status:epss", {})
            if kind == "manual" or not st.get("ok") or self.now() - st.get("at", 0) > TTL["epss"]:
                step = self._step(job, f"Reading {INFO['epss']['label']}")
                try:
                    r = epss.update(self.db, self.http, cves=cves)
                except Exception as e:
                    r = {"ok": False, "error": f"{type(e).__name__}: {str(e)[:150]}"}
                self._record("epss", r)
                feeds["epss"] = r
                self._end(step, bool(r.get("ok")), r.get("error", ""))
        note = self._announce(fresh, first_run, prev_docs, job)
        if not first_run:
            self._announce_fixes(job)
        self._catchup_kick(baseline=first_run)
        if not any(r.get("ok") for k, r in feeds.items() if k != "epss") and any(not r.get("ok") for r in feeds.values()):
            self.retry_at = self.now() + 3600                                       # nothing could be read: try again in an hour, not tomorrow
        else:
            self.db.set_meta("last_check", self.now())
        run = {"id": secrets.token_hex(3), "at": t0, "kind": kind, "scope": scope, "seconds": round(self.now() - t0, 1), "feeds": {k: {"ok": bool(v.get("ok")), "n": v.get("n", 0), "error": v.get("error", ""), "warn": v.get("warn", ""), "skipped": bool(v.get("skipped"))} for k, v in feeds.items()},
               "machines": counts, "new": sum(len(v) for v in fresh.values()), "total": len(self.groups()), "notified": bool(note)}
        self._put("runs", ([run] + self._get("runs", []))[:MAX_RUNS])
        self._audit("vuln.check", scope=scope, kind=kind, new=run["new"], total=run["total"], read=counts["read"], failed=counts["failed"])
        return run

    # ------------------------------------------------------------------------------------------------ telling the administrator
    def _announce(self, fresh: dict, first_run: bool, prev_docs: set, job) -> dict | None:
        """Notify about weaknesses not told before. fresh: {vid: [findings not yet noted]}."""
        rules, s = self._ignores(), self.settings()
        mark = {vid: {(f["cve"], f["item"]["n"]) for f in fl} for vid, fl in fresh.items() if fl}
        if not mark:
            return None
        gs = [dict(g, machines=[m for m in g["machines"] if m["vid"] in mark and (g["cve"], m["base"]) in mark[m["vid"]] and m["state"] != "ignored"])         # copies: groups() is kept and shared
              for g in self.groups() if any((m["vid"] in mark and (g["cve"], m["base"]) in mark[m["vid"]] and m["state"] != "ignored") for m in g["machines"])]
        baseline = first_run or all(v not in prev_docs for v in mark)
        loud = [g for g in gs if g["kev"] or SEV_RANK.get(g["sev"], 0) >= SEV_RANK[s["min_notify"]]]
        note = N.compose(loud, baseline, len(self.machines()))
        step = self._step(job, "Telling the administrator") if note else None
        out = None
        if note:
            out = {"id": secrets.token_hex(4), "at": self.now(), "kind": "found", **note, "read": False}
            sent = self.notifier.deliver(s, out)
            out["sent"] = sent
            self._put("notes", ([out] + self._get("notes", []))[:MAX_NOTES])
            self._audit("vuln.notify", title=note["title"][:120], channels=sorted(sent))
            self._end(step, True, ", ".join(f"{k}: {'sent' if v['ok'] else 'failed'}" for k, v in sent.items()) or "In the app")
        for vid, keys in mark.items():                                              # whatever was seen is now "told", loud or not
            with self._dmu:
                d = self._mdoc(vid)
                for f in d.get("findings", []):
                    if (f["cve"], f["item"]["n"]) in keys:
                        f["noted"] = True
                self._save_m(vid, d)
        return out

    def _announce_fixes(self, job=None) -> dict | None:
        """Tell the administrator about weaknesses that had no fix until now and have one that can be installed: what it is, which version fixes it, and one
        click to apply it. A fix is told once. Nothing is installed by this; the note carries the machines and CVEs to hand to the patch dialog."""
        rules, s = self._ignores(), self.settings()
        news: dict[str, list] = {}
        marks: dict[str, set] = {}
        for n in self.store.names("m-"):
            d = self._get(n, {})
            for f in d.get("findings", []):
                if f.get("fix_new") and not f.get("fix_told") and not self._ignored(rules, f["cve"], d["vid"]):
                    news.setdefault(f["cve"], []).append((d, f))
                    marks.setdefault(d["vid"], set()).add((f["cve"], f["item"]["n"]))
        if not news:
            return None
        meta = self.db.get(list(news))
        order = sorted(news, key=lambda c: (-int(bool(meta.get(c, {}).get("kev"))), -SEV_RANK.get(meta.get(c, {}).get("sev", "unknown"), 0), c))
        loud = [c for c in order if meta.get(c, {}).get("kev") or SEV_RANK.get(meta.get(c, {}).get("sev", "unknown"), 0) >= SEV_RANK[s["min_notify"]]]
        out = None
        if loud:
            rows = {c: [{"vid": d["vid"], "name": d.get("name", d["vid"]), "software": P.label(f), "have": f["item"]["v"], "fixed": f["fixed"], "how": f["how"], "kb": f["kb"],
                         "auto": P.can_automate(f) and not d.get("outside") and not d.get("host"), "host": bool(d.get("host"))} for d, f in news[c]] for c in loud}
            note = N.compose_fixes([{"cve": c, "title": meta.get(c, {}).get("title", ""), "sev": meta.get(c, {}).get("sev", "unknown"), "kev": bool(meta.get(c, {}).get("kev")), "machines": rows[c]} for c in loud])
            if note:
                step = self._step(job, "Telling the administrator that fixes now exist") if job else None
                out = {"id": secrets.token_hex(4), "at": self.now(), "kind": "fix", **note, "read": False}
                sent = self.notifier.deliver(s, out)
                out["sent"] = sent
                self._put("notes", ([out] + self._get("notes", []))[:MAX_NOTES])
                self._audit("vuln.notify", title=note["title"][:120], channels=sorted(sent))
                if step:
                    self._end(step, True, ", ".join(f"{k}: {'sent' if v['ok'] else 'failed'}" for k, v in sent.items()) or "In the app")
        for vid, keys in marks.items():                                            # told, loud or not: it is not news again
            with self._dmu:
                d = self._mdoc(vid)
                for f in d.get("findings", []):
                    if (f["cve"], f["item"]["n"]) in keys:
                        f["fix_told"] = True
                self._save_m(vid, d)
        return out

    def notes_read(self, ids=None):
        ns = [dict(n, read=True) if (ids is None or n["id"] in ids) else n for n in self._get("notes", [])]
        self._put("notes", ns)
        return {"unread": 0 if ids is None else sum(1 for n in ns if not n.get("read"))}

    def test_notify(self, admin_pw, channel) -> dict:
        self.c.admin(admin_pw, "vuln.notify.test", channel=channel)
        s = self.settings()
        note = {"title": "Test notification", "body": "This is a test from Yado One. If you can read this, vulnerability alerts will reach you here.", "sev": "info", "cves": [], "machines": []}
        if channel == "email":
            ok, msg = self.notifier.email(s["email"], "Yado One: test notification", note["body"])
        elif channel == "hook":
            ok, msg = self.notifier.hook(s["hook"], {"text": note["body"], "title": note["title"], "severity": "info", "cves": [], "machines": []})
        else:
            raise VulnError("Choose e-mail or the web hook.")
        self._audit("vuln.notify.test", channel=channel, ok=ok)
        return {"ok": ok, "message": msg}

    # ------------------------------------------------------------------------------------------------ ignore
    def ignore(self, admin_pw, cve, vid="", days=0, reason=""):
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve or ""):
            raise VulnError("That is not a CVE number.")
        if vid and vid != HOST and vid not in {t["vid"] for t in self.targets()}:
            raise KeyError(vid)
        if isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= 3650:
            raise VulnError("Choose how many days to ignore it for (0 means until you change your mind).")
        self.c.admin(admin_pw, "vuln.ignore", cve=cve, vm=vid or "all")
        reason = re.sub(r"[\x00-\x1f]", " ", str(reason or "")).strip()[:200]
        rules = [r for r in self._get("ignores", []) if not (r["cve"] == cve and r["vid"] == vid)]
        rules.append({"cve": cve, "vid": vid, "until": self.now() + days * DAY if days else 0, "reason": reason, "at": self.now()})
        self._put("ignores", rules)
        self._audit("vuln.ignore", cve=cve, vm=vid or "all", days=days, reason=reason[:80])
        return {"ok": True}

    # ------------------------------------------------------------------------------------------------ Windows updates that are known to cause trouble
    @staticmethod
    def _kb_view(e, key=None) -> dict | None:
        """One listed problem, cleaned up for the page: only plain text, and a link only if it is an https address."""
        try:
            kb = str(e["kb"])
        except (KeyError, TypeError):
            return None
        if not re.fullmatch(r"\d{6,8}", kb):
            return None
        url = str(e.get("url") or "")
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?(/[^\s<>\"']*)?", url) or len(url) > 400:
            url = ""
        fixed = str(e.get("fixed_in") or "")
        fixed = fixed if re.fullmatch(r"\d{6,8}", fixed) else ""
        state = "fixed" if e.get("state") == "fixed" else "open"
        advice = "Skip this update." if state == "open" else (f"Microsoft says KB{fixed} fixes this. Install that update, not this one." if fixed else "Microsoft says this is resolved.")
        clean = lambda s, n: re.sub(r"[\x00-\x1f<>]", " ", str(s or "")).strip()[:n]               # noqa: E731
        return {"kb": kb, "problem": clean(e.get("problem"), 300), "site": clean(e.get("site"), 80), "key": key or clean(e.get("key"), 20), "url": url, "state": state, "status": clean(e.get("status"), 40),
                "fixed_in": fixed, "product": clean(e.get("product"), 80), "listed": clean(e.get("listed"), 10), "advice": advice}

    def kb_issues(self) -> dict:
        """Every update (KB number) that one of the three sites lists as having a problem. Microsoft's list and AskWoody's patch lists are read by the check; patchmanagement.org is a
        mailing list with no feed to read, so what the administrator found there is added by hand. 'open' means skip it; 'fixed' means Microsoft says a newer update fixes it."""
        raw = []
        d = self.db.meta("kbissues:mshealth", {}) or {}
        for pg in (d.get("pages") or {}).values():
            raw += [(e, "mshealth") for e in pg.get("entries", [])]
        raw += [(e, "askwoody") for e in (self.db.meta("kbissues:askwoody", {}) or {}).get("entries", [])]
        raw += [(dict(e, state="open"), "manual") for e in self._get("kbmanual", [])]
        out, seen = [], set()
        for e, key in raw:
            v = self._kb_view(e, key)
            k = (v["kb"], v["key"], v["problem"][:60], v["site"]) if v else None
            if v and k not in seen:
                seen.add(k)
                out.append(v)
        out.sort(key=lambda v: (v["state"] != "open", v["kb"]))
        no = self._kb_rejected()
        for v in out:
            v["rejected"] = v["kb"] in no
        st = {x["id"]: x for x in self.feed_status()}
        src = [{"id": i, "label": st[i]["label"], "url": st[i]["url"], "auto": True, "at": st[i]["at"], "ok": st[i]["ok"], "n": st[i]["n"], "note": st[i]["note"], "error": st[i]["error"], "warn": st[i]["warn"],
                "relevant": st[i]["relevant"]} for i in ("mshealth", "askwoody")]
        src.append({"id": "manual", "label": "patchmanagement.org (added by hand)", "url": "https://patchmanagement.org/", "auto": False, "n": len(self._get("kbmanual", [])),
                    "note": "A mailing list for administrators. It has no feed Yado One can read, so add the updates it reports problems with below."})
        listed = {v["kb"] for v in out}
        rej = [dict(self._kb_rejected_view(r), listed=r["kb"] in listed) for r in no.values()]
        rej.sort(key=lambda r: -r["at"])
        return {"issues": out[:600], "rejected": rej, "sources": src, "sites": ["patchmanagement.org", "AskWoody", "Microsoft Windows release health"]}

    # ------------------------------------------------------------------------------------------------ rejecting an update that is listed as having a problem
    def _kb_rejected(self) -> dict:
        """{KB number: row} of the updates the administrator rejected. A rejected update is left out of every Windows update VMOS runs, on every machine."""
        out = {}
        for r in self._get("kbblock", []):
            if isinstance(r, dict) and re.fullmatch(r"\d{6,8}", str(r.get("kb", ""))):
                out[r["kb"]] = r
        return out

    def _kb_rejected_view(self, r) -> dict:
        """A rejected update as the page shows it: the reasons that were listed when it was rejected (kept, so they stay readable if a site stops listing it)."""
        reasons = [v for v in (self._kb_view(x, x.get("key")) for x in (r.get("reasons") or [])[:6] if isinstance(x, dict)) if v]
        try:
            at = float(r.get("at") or 0)
        except (TypeError, ValueError):
            at = 0.0
        return {"kb": r["kb"], "at": at, "reasons": reasons}

    def kb_decide(self, admin_pw, choices):
        """Reject or approve updates that the sites list as having a problem. choices: [{"kb": "5044277", "reject": True}]. Only an update that is listed with a problem can be rejected
        (the reasons listed for it are kept with the decision); approving one removes the rejection. A rejected update is not installed by any Windows update VMOS runs."""
        if not isinstance(choices, list) or not choices or len(choices) > 60:
            raise VulnError("Choose which updates to reject or approve.")
        clean = []
        for c in choices:
            m = re.fullmatch(r"(?:KB)?\s*(\d{6,8})", str(c.get("kb") if isinstance(c, dict) else "").strip(), re.I)
            if not m or not isinstance(c.get("reject"), bool):
                raise VulnError("Each choice needs an update's KB number and whether to reject it.")
            clean.append((m.group(1), c["reject"]))
        now, known = self._kb_rejected(), None
        todo = {kb: rej for kb, rej in clean}                                                             # the last choice for an update wins
        for kb, rej in todo.items():
            if rej and kb not in now:
                known = known if known is not None else self.kb_issues()["issues"]
                if not any(v["kb"] == kb for v in known):
                    raise VulnError(f"KB{kb} is not listed as having a problem by any of the three sites, so there is nothing to reject it for.")
        self.c.admin(admin_pw, "vuln.kbblock", reject=[k for k, r in todo.items() if r][:30], approve=[k for k, r in todo.items() if not r][:30])
        for kb, rej in todo.items():
            if rej and kb not in now:
                why = [{k: v[k] for k in ("kb", "problem", "site", "key", "url", "state", "status", "fixed_in", "product", "listed")} for v in known if v["kb"] == kb][:6]
                now[kb] = {"kb": kb, "reasons": why, "at": self.now()}
                self._audit("vuln.kb.reject", kb=kb, site=", ".join(sorted({w["site"] for w in why}))[:120])
            elif not rej:                                                                                  # approving is written down even when nothing was rejected: it is the decision to install a listed update
                self._audit("vuln.kb.approve", kb=kb, was_rejected=kb in now)
                now.pop(kb, None)
        self._put("kbblock", sorted(now.values(), key=lambda r: -float(r.get("at") or 0))[:200])
        return {"ok": True, "rejected": sorted(now)}

    def kb_add(self, admin_pw, kb, problem, site="patchmanagement.org", url=""):
        m = re.fullmatch(r"(?:KB)?\s*(\d{6,8})", str(kb or "").strip(), re.I)
        if not m:
            raise VulnError("Enter the update's KB number, for example KB5134635.")
        clean = lambda s, n: re.sub(r"[\x00-\x1f<>]", " ", str(s or "")).strip()[:n]               # noqa: E731
        problem, site, url = clean(problem, 300), clean(site, 60) or "patchmanagement.org", str(url or "").strip()
        if not problem:
            raise VulnError("Say in a few words what the problem is.")
        if url and (len(url) > 400 or not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?(/[^\s<>\"']*)?", url)):
            raise VulnError("The link must be a web address that starts with https://.")
        self.c.admin(admin_pw, "vuln.kbissue", kb=m.group(1))
        rows = [r for r in self._get("kbmanual", []) if not (r["kb"] == m.group(1) and r["site"] == site)]
        rows.insert(0, {"kb": m.group(1), "problem": problem, "site": site, "url": url, "at": self.now()})
        self._put("kbmanual", rows[:200])
        self._audit("vuln.kb.add", kb=m.group(1), site=site)
        return {"ok": True}

    def kb_remove(self, admin_pw, kb, site=""):
        m = re.fullmatch(r"(?:KB)?\s*(\d{6,8})", str(kb or "").strip(), re.I)
        if not m:
            raise VulnError("That is not a KB number.")
        self.c.admin(admin_pw, "vuln.kbissue.remove", kb=m.group(1))
        self._put("kbmanual", [r for r in self._get("kbmanual", []) if not (r["kb"] == m.group(1) and (not site or r["site"] == site))])
        self._audit("vuln.kb.remove", kb=m.group(1))
        return {"ok": True}

    def unignore(self, admin_pw, cve, vid=""):
        self.c.admin(admin_pw, "vuln.unignore", cve=cve, vm=vid or "all")
        self._put("ignores", [r for r in self._get("ignores", []) if not (r["cve"] == cve and r["vid"] == vid)])
        self._audit("vuln.unignore", cve=cve, vm=vid or "all")
        return {"ok": True}
