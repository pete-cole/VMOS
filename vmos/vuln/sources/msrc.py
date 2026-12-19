"""Microsoft's Security Response Center (Security Update Guide, CVRF format): every Windows security fix, with the build number it arrives in.
Written from the published format; the field names are read defensively and an answer that yields nothing is reported as a problem, never as 'all clear'."""
from __future__ import annotations

import re
import time

from .. import cvss
from ..net import FeedError

NAME = "msrc"
BASE = "https://api.msrc.microsoft.com/cvrf/v3.0"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}\Z")
BUILD_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)\Z")
DOC_RE = re.compile(r"^(\d{4})-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\Z")
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
NET_RE = re.compile(r"^(?:\.NET|ASP\.NET Core|Microsoft \.NET)\s+(\d+\.\d+)\b(?!.*Framework)", re.I)
HDR = {"Accept": "application/json"}


def _v(x):
    """CVRF wraps most strings as {"Value": "..."}."""
    if isinstance(x, dict):
        return str(x.get("Value") or "")
    return str(x or "")


def recent_ids(now: float, months: int) -> list[str]:
    t = time.gmtime(now)
    y, m = t.tm_year, t.tm_mon - 1
    out = []
    for _ in range(months):
        out.append(f"{y}-{MONTHS[m]}")
        m -= 1
        if m < 0:
            y, m = y - 1, 11
    return out


def parse(doc: dict, db) -> int:
    """Store the Windows and .NET rules of one monthly document. Returns the number of vulnerabilities that produced rules."""
    tree = doc.get("ProductTree") or {}
    prod = {str(p.get("ProductID")): _v(p) for p in tree.get("FullProductName") or [] if isinstance(p, dict)}
    track = doc.get("DocumentTracking") or {}
    n = 0
    for v in doc.get("Vulnerability") or []:
        if not isinstance(v, dict):
            continue
        cve = v.get("CVE")
        if not isinstance(cve, str) or not CVE_RE.match(cve):
            continue
        win: dict[str, dict] = {}
        net: dict[str, dict] = {}
        for r in v.get("Remediations") or []:
            fb = str(r.get("FixedBuild") or "").strip()
            if not fb:
                continue
            kb = re.sub(r"\D", "", _v(r.get("Description")))[:8]
            for pid in r.get("ProductID") or []:
                name = prod.get(str(pid), "")
                m = BUILD_RE.match(fb)
                if m and name.startswith("Windows"):
                    key = f"{int(m.group(3))}|{'server' if 'Server' in name else 'client'}"
                    cur = win.get(key)
                    if not cur or int(m.group(4)) > cur["fix"]:
                        win[key] = {"fix": int(m.group(4)), "kb": kb}
                    continue
                mm = NET_RE.match(name)
                if mm and re.match(r"^\d+\.\d+\.\d+", fb):
                    cur = net.get(mm.group(1))
                    if not cur or fb > cur["fixed"]:
                        net[mm.group(1)] = {"fixed": fb}
        if not win and not net:
            continue
        sets = [s for s in v.get("CVSSScoreSets") or [] if isinstance(s, dict)]
        score = next((float(s["BaseScore"]) for s in sets if s.get("BaseScore") is not None), None)
        vec = next((str(s.get("Vector") or "") for s in sets if s.get("Vector")), "")
        sev = ""
        for t in v.get("Threats") or []:
            if isinstance(t, dict) and t.get("Type") == 3:
                sev = cvss.word(_v(t.get("Description")))
                break
        desc = next((_v(nn) for nn in v.get("Notes") or [] if isinstance(nn, dict) and str(nn.get("Title", "")).lower() == "description"), "")
        db.put_cve(cve, NAME, title=_v(v.get("Title")), summary=re.sub(r"<[^>]+>", " ", desc), sev=sev, score=score, vector=vec,
                   published=str(track.get("InitialReleaseDate") or ""), modified=str(track.get("CurrentReleaseDate") or ""),
                   refs=[f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"])
        for key, spec in win.items():
            db.put_rules(NAME, "win", key, cve, [spec])
        for key, spec in net.items():
            db.put_rules(NAME, "dotnet", key, cve, [spec])
        n += 1
    return n


def update(db, http, months=3, now=None, **_) -> dict:
    now = time.time() if now is None else now
    try:
        idx = http.get_json(BASE + "/updates", headers=HDR)
    except FeedError as e:
        return {"ok": False, "error": str(e)}
    docs = idx.get("value") if isinstance(idx, dict) else None
    if not isinstance(docs, list):
        return {"ok": False, "error": "Microsoft's list of monthly updates came back in a shape Yado One does not understand."}
    wanted = set(recent_ids(now, months))
    avail = {str(d.get("ID")): d for d in docs if isinstance(d, dict) and DOC_RE.match(str(d.get("ID")))}
    todo = [i for i in sorted(wanted) if i in avail]
    if not todo:
        return {"ok": False, "error": "Microsoft's list had none of the recent monthly documents."}
    got, rules, errs = 0, 0, []
    for i in todo:
        rev = str(avail[i].get("CurrentReleaseDate") or "")
        if rev and db.meta(f"msrc:doc:{i}") == rev:
            continue
        try:
            doc = http.get_json(f"{BASE}/cvrf/{i}", headers=HDR, max_bytes=160 << 20)
        except FeedError as e:
            errs.append(f"{i}: {e}")
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("Vulnerability"), list):
            errs.append(f"{i}: an unexpected shape")
            continue
        k = parse(doc, db)
        if not doc["Vulnerability"] or (k == 0 and len(doc["Vulnerability"]) > 20):
            errs.append(f"{i}: {len(doc['Vulnerability'])} vulnerabilities but none could be understood (has the format changed?)")
            continue
        db.set_meta(f"msrc:doc:{i}", rev)
        got += 1
        rules += k
    if errs and not got:
        return {"ok": False, "error": errs[0]}
    out = {"ok": True, "n": rules, "note": f"{got} monthly document(s) read, {rules} Windows or .NET vulnerabilities with a fixed build"}
    if errs:
        out["warn"] = errs[0]
    return out
