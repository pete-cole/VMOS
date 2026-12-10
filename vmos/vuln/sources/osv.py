"""OSV.dev: vulnerability records published by Ubuntu, Debian and others, with the exact package versions they were fixed in. The only source of truth for
Linux packages (a distribution fixes a bug in its own copy of the software without changing the version number the original authors gave it)."""
from __future__ import annotations

import re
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


def update(db, http, queries=(), force=False, **_) -> dict:
    """queries: (ecosystem, source package, version) of what is installed somewhere. Each is asked once a day."""
    qs = sorted({q for q in queries if ECO_RE.match(q[0]) and PKG_RE.match(q[1]) and q[2]})
    todo = [q for q in qs if force or not db.probed("osv", "|".join(q), TTL)]
    if not todo:
        return {"ok": True, "n": 0, "note": "nothing new to ask" if qs else "no Ubuntu or Debian packages to check"}
    ids, errors, asked = {}, [], 0
    try:
        for i in range(0, len(todo), 400):
            chunk = todo[i:i + 400]
            pending = [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in chunk]
            owners = list(range(len(chunk)))
            while pending:
                resp = http.post_json(QUERY, {"queries": pending})
                results = resp.get("results") if isinstance(resp, dict) else None
                if not isinstance(results, list) or len(results) != len(pending):
                    raise FeedError("OSV answered in a shape VMOS does not understand.")
                nxt, nown = [], []
                for q, own, r in zip(pending, owners, results):
                    for v in (r or {}).get("vulns") or []:
                        if isinstance(v, dict) and ID_RE.match(str(v.get("id") or "")):
                            ids[v["id"]] = str(v.get("modified") or "")
                    tok = (r or {}).get("next_page_token")
                    if tok:
                        nxt.append(dict(q, page_token=tok))
                        nown.append(own)
                pending, owners = nxt, nown
            for q in chunk:
                db.mark_probe("osv", "|".join(q))
                asked += 1
    except FeedError as e:
        errors.append(str(e))
    stored = 0
    for vid, modified in sorted(ids.items()):
        if modified and db.meta(f"osv:rec:{vid}") == modified:
            continue
        try:
            rec = http.get_json(VULN + vid)
        except FeedError as e:
            errors.append(str(e))
            if len(errors) > 5:
                break
            continue
        if not isinstance(rec, dict):
            continue
        stored += parse(rec, db)
        db.set_meta(f"osv:rec:{vid}", modified)
    if errors and not asked:
        return {"ok": False, "error": errors[0]}
    out = {"ok": True, "n": len(ids), "note": f"{asked} packages asked about, {len(ids)} advisories apply"}
    if errors:
        out["warn"] = f"{len(errors)} request(s) failed: {errors[0]}"
    return out
