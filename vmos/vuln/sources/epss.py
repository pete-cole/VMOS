"""FIRST's Exploit Prediction Scoring System: the chance (0 to 1) that a vulnerability will be exploited in the next 30 days. Used only to rank what matters first."""
from __future__ import annotations

from ..net import FeedError

NAME = "epss"
URL = "https://api.first.org/data/v1/epss?cve="


def update(db, http, cves=(), **_) -> dict:
    cves = sorted({c for c in cves if isinstance(c, str)})
    if not cves:
        return {"ok": True, "n": 0, "note": "nothing to look up"}
    n = 0
    try:
        for i in range(0, len(cves), 80):
            data = http.get_json(URL + ",".join(cves[i:i + 80]))
            rows = data.get("data") if isinstance(data, dict) else None
            if not isinstance(rows, list):
                return {"ok": False, "error": "The scores came back in a shape Yado One does not understand."}
            for r in rows:
                try:
                    db.put_flags(str(r["cve"]), epss=float(r["epss"]), epss_pct=float(r["percentile"]))
                    n += 1
                except (KeyError, TypeError, ValueError):
                    continue
    except FeedError as e:
        return {"ok": False, "error": str(e), "n": n}
    return {"ok": True, "n": n, "note": f"{n} scores"}
