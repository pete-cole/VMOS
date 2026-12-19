"""CISA's Known Exploited Vulnerabilities catalogue: the vulnerabilities that attackers are using right now. It does not say which software versions are
affected, so it only marks vulnerabilities found elsewhere (and fills in a name and description when nobody else has)."""
from __future__ import annotations

import re
import time

from ..net import FeedError

NAME = "kev"
URLS = ["https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"]        # the same file, published by CISA on GitHub too
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}\Z")


def update(db, http, **_) -> dict:
    data, err = None, ""
    for url in URLS:
        try:
            data = http.get_json(url, max_bytes=20 << 20)
            break
        except FeedError as e:
            err = str(e)
    if data is None:
        return {"ok": False, "error": err or "No answer."}
    vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulns, list) or not vulns:
        return {"ok": False, "error": "The catalogue came back in a shape Yado One does not understand, so nothing was changed."}
    keep, seen = [], 0
    for v in vulns:
        seen += 1
        cve = v.get("cveID") if isinstance(v, dict) else None
        if not isinstance(cve, str) or not CVE_RE.match(cve):
            continue
        keep.append(cve)
        db.put_flags(cve, kev=1, kev_added=str(v.get("dateAdded") or "")[:10], kev_due=str(v.get("dueDate") or "")[:10], ransom=1 if v.get("knownRansomwareCampaignUse") == "Known" else 0)
        db.put_cve(cve, "kev", title=str(v.get("vulnerabilityName") or ""), summary=str(v.get("shortDescription") or ""), modified=str(v.get("dateAdded") or ""))
    if not keep:
        return {"ok": False, "error": f"The catalogue held {seen} entries but none could be read, so nothing was changed."}
    db.clear_kev(keep)
    return {"ok": True, "n": len(keep), "note": f"{len(keep)} vulnerabilities are known to be exploited"}
