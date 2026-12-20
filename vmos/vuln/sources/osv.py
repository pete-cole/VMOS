"""OSV.dev: vulnerability records published by Ubuntu, Debian and others, with the exact package versions they were fixed in. The only source of truth for
Linux packages (a distribution fixes a bug in its own copy of the software without changing the version number the original authors gave it)."""
from __future__ import annotations

import concurrent.futures as cf
import re
import threading
import time

from .. import cvss
from ..net import FeedError

NAME = "osv"
QUERY = "https://api.osv.dev/v1/querybatch"
VULN = "https://api.osv.dev/v1/vulns/"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}\Z")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-]{2,80}\Z")
ECO_RE = re.compile(r"^(Ubuntu|Debian)(:[A-Za-z0-9.]+)*\Z")
PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.\-]{0,99}\Z")
TTL = 20 * 3600
PROBE = "osv2"                       # was "osv": the old one marked packages as asked before their advisories were safely stored, so those marks are not trusted
LOCK = threading.Lock()          # one reading of advisories at a time: two would fetch the same records and write the same to-do list
WORKERS, BATCH, BUDGET, GIVE_UP = 8, 64, 480, 3        # advisories are read eight at a time (over connections that are kept open), 64 per round; one run reads for at most 8 minutes


def _intervals(affected: dict) -> dict:
    """{'r': [{'si','ee'|'ei'}...], 'v': [...], 'fixed': last fix} from one 'affected' entry."""
    rs, fixed = [], ""
    for rng in affected.get("ranges") or []:
        if rng.get("type") != "ECOSYSTEM":
            continue
        cur = None
        for ev in rng.get("events") or []:
            if "introduced" in ev:
                cur = {"si": str(ev["introduced"])}
            elif "fixed" in ev:
                cur = cur or {"si": "0"}
                cur["ee"] = str(ev["fixed"])
                fixed = cur["ee"]
                rs.append(cur)
                cur = None
            elif "last_affected" in ev:
                cur = cur or {"si": "0"}
                cur["ei"] = str(ev["last_affected"])
                rs.append(cur)
                cur = None
        if cur is not None:
            rs.append(cur)                                          # introduced and never fixed: affected from then on
    spec = {}
    if rs:
        spec["r"] = rs
    vers = [str(v) for v in (affected.get("versions") or [])[:200]]
    if vers:
        spec["v"] = vers
    if fixed:
        spec["fixed"] = fixed
    return spec


def _severity(rec: dict):
    score, vec, word = None, "", ""
    for s in rec.get("severity") or []:
        if not isinstance(s, dict):
            continue
        t, val = str(s.get("type") or ""), str(s.get("score") or "")
        if t.startswith("CVSS_V3") and val.startswith("CVSS:3"):
            sc = cvss.score3(val)
            if sc is not None:
                score, vec = sc, val
        elif t == "Ubuntu":
            word = cvss.word(val)
    return score, vec, word


def parse(rec: dict, db) -> int:
    """Store the rules and the description of one OSV record. Returns how many rules were stored."""
    rid = str(rec.get("id") or "")
    if not ID_RE.match(rid):
        return 0
    cves = [a for a in (rec.get("aliases") or []) if isinstance(a, str) and CVE_RE.match(a)]
    if CVE_RE.match(rid):
        cves.append(rid)
    if rid.startswith(("UBUNTU-CVE-", "DEBIAN-CVE-")):
        cves.append(rid.split("-", 1)[1])
    cves = sorted(set(c for c in cves if CVE_RE.match(c))) or [rid]
    if rec.get("withdrawn"):
        for c in cves:
            db.drop(NAME, c)
        return 0
    score, vec, word = _severity(rec)
    n = 0
    for c in cves:
        db.put_cve(c, NAME, title=str(rec.get("summary") or rid), summary=str(rec.get("details") or rec.get("summary") or ""), sev=word, score=score, vector=vec,
                   published=str(rec.get("published") or ""), modified=str(rec.get("modified") or ""),
                   refs=[r["url"] for r in (rec.get("references") or []) if isinstance(r, dict) and str(r.get("url", "")).startswith("https://")][:10])
        per_key: dict[str, list] = {}
        for a in rec.get("affected") or []:
            pkg = a.get("package") or {}
            eco, name = str(pkg.get("ecosystem") or ""), str(pkg.get("name") or "")
            if not ECO_RE.match(eco) or not PKG_RE.match(name):
                continue
            spec = _intervals(a)
            if spec:
                per_key.setdefault(f"{eco}|{name}", []).append(spec)
        for key, specs in per_key.items():
            db.put_rules(NAME, "pkg", key, c, specs)
            n += len(specs)
    return n


def _left(db) -> dict:
    p = db.meta("osv:pending", {})
    return p if isinstance(p, dict) else {}


def pending(db) -> int:
    """How many advisories are on the to-do list (asked for, not read yet)."""
    return len(_left(db))


_CVE_IN_ID = re.compile(r"CVE-(\d{4})-\d{4,7}")


def _order(db, ids):
    """The order advisories are read in: the ones for weaknesses that are being exploited first, then the newest. The list can be thousands long and is read in the background;
    what matters most should not wait at the end of it."""
    try:
        hot = db.kev_set()
    except Exception:                                                     # noqa: BLE001 - an order is a convenience
        hot = set()

    def key(vid):
        m = _CVE_IN_ID.search(vid)
        return (0 if m and m.group(0) in hot else 1, -int(m.group(1)) if m else 0, vid)
    return sorted(ids, key=key)


def update(db, http, queries=(), force=False, say=None, stop=None, budget=BUDGET, clock=time.monotonic, wait=False, **_) -> dict:
    """One reading at a time (see _update). When another is going on, this one does not wait for it unless wait is set: it says so and the other carries on with the same list."""
    if not LOCK.acquire(blocking=bool(wait)):
        return {"ok": True, "n": 0, "busy": True, "note": "Advisories are being read in the background."}
    try:
        return _update(db, http, queries, force, say, stop, budget, clock)
    finally:
        LOCK.release()


def _update(db, http, queries=(), force=False, say=None, stop=None, budget=BUDGET, clock=time.monotonic) -> dict:
    """queries: (ecosystem, source package, version) of what is installed somewhere. Each is asked once a day.

    Two phases. First OSV is asked which advisories apply to which packages; the answers are written down at once, as a to-do list, before a package counts as asked. Then
    the advisories on that list are read a few at a time until the list is empty or this run's time is up (the next check carries on). So a machine with thousands of
    advisories never makes one check run for hours, a Cancel is honoured within seconds, and stopping half way loses nothing.
    say(text, fraction) shows progress; stop() raises if the administrator cancelled."""
    say, stop = say or (lambda *_: None), stop or (lambda: None)
    qs = sorted({q for q in queries if ECO_RE.match(q[0]) and PKG_RE.match(q[1]) and q[2]})
    todo = [q for q in qs if force or not db.probed(PROBE, "|".join(q), TTL)]
    pend = _left(db)
    if not todo and not pend:
        return {"ok": True, "n": 0, "note": "nothing new to ask" if qs else "no Ubuntu or Debian packages to check"}
    ids, errors, asked = {}, [], 0
    try:
        for i in range(0, len(todo), 400):
            stop()
            chunk = todo[i:i + 400]
            say(f"Asking OSV about packages {i + 1:,} to {i + len(chunk):,} of {len(todo):,}", None)
            pending = [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in chunk]
            found = {}
            while pending:
                stop()
                resp = http.post_json(QUERY, {"queries": pending})
                results = resp.get("results") if isinstance(resp, dict) else None
                if not isinstance(results, list) or len(results) != len(pending):
                    raise FeedError("OSV answered in a shape Yado One does not understand.")
                nxt = []
                for q, r in zip(pending, results):
                    for v in (r or {}).get("vulns") or []:
                        if isinstance(v, dict) and ID_RE.match(str(v.get("id") or "")):
                            found[v["id"]] = str(v.get("modified") or "")
                    tok = (r or {}).get("next_page_token")
                    if tok:
                        nxt.append(dict(q, page_token=tok))
                pending = nxt
            for vid, mod in found.items():
                if not (mod and db.meta(f"osv:rec:{vid}") == mod):
                    pend[vid] = {"m": mod, "f": (pend.get(vid) or {}).get("f", 0)}
            db.set_meta("osv:pending", pend)                                  # on the to-do list before the packages count as asked
            ids.update(found)
            for q in chunk:
                db.mark_probe(PROBE, "|".join(q))
                asked += 1
    except FeedError as e:
        errors.append(str(e))

    work = []
    for vid in _order(db, pend):
        m = pend[vid].get("m", "")
        if m and db.meta(f"osv:rec:{vid}") == m:
            del pend[vid]                                                     # already stored by an earlier run
        else:
            work.append(vid)
    total, done, got, stored, t0, said = len(work), 0, 0, 0, clock(), -1e9
    try:
        with cf.ThreadPoolExecutor(WORKERS) as pool:
            for i in range(0, total, BATCH):
                stop()
                if clock() - t0 > budget or len(errors) > 5:
                    break
                batch = work[i:i + BATCH]
                futs = [(vid, pool.submit(http.get_json, VULN + vid)) for vid in batch]
                for vid, fu in futs:
                    try:
                        stop()                                            # a cancel is heard within one request, not at the end of 64 of them
                    except BaseException:
                        for _, f in futs:
                            f.cancel()
                        raise
                    done += 1
                    try:
                        rec = fu.result()
                    except FeedError as e:
                        errors.append(str(e))
                        item = pend[vid]
                        item["f"] = item.get("f", 0) + 1
                        if "404" in str(e) or item["f"] >= GIVE_UP:
                            del pend[vid]                                     # gone, or hopeless: do not keep the check "unfinished" for ever
                        continue
                    if isinstance(rec, dict):
                        stored += parse(rec, db)
                        db.set_meta(f"osv:rec:{vid}", pend[vid].get("m", ""))
                        got += 1
                    del pend[vid]
                if clock() - said > 2:
                    said = clock()
                    say(f"Reading advisory {done:,} of {total:,}", done / total if total else None)
                if (i // BATCH) % 8 == 7:
                    db.set_meta("osv:pending", pend)
    finally:
        db.set_meta("osv:pending", pend)
    if errors and not asked and not got:
        return {"ok": False, "error": errors[0]}
    left = len(pend)
    out = {"ok": True, "n": len(ids) or got, "note": f"{asked} packages asked about, {len(ids)} advisories apply" if asked else f"{got:,} advisories read"}
    if left:
        out["partial"] = True
        out["note"] += f"; {left:,} still to read, the rest is read in the background"
    if errors:
        out["warn"] = f"{len(errors)} request(s) failed: {errors[0]}"
    return out
