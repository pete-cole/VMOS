"""NIST's National Vulnerability Database: the reference list of CVEs, with which versions of which products they affect (CPE data).
Used for ordinary software (browsers, tools, runtimes), never for Linux distribution packages: a distribution patches its own copy, so a version-range
match against the original authors' numbers would report problems that were fixed long ago."""
from __future__ import annotations

import re
import time
import urllib.parse

from .. import aliases as A, cvss
from ..net import FeedError

NAME = "nvd"
BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}\Z")
MAX_WINDOW_S = 118 * 86400                       # NVD refuses a "changed since" window longer than 120 days
MAX_PAGES = 12
PACE_NO_KEY, PACE_KEY = 6.5, 0.7                # NVD allows 5 requests per 30 seconds without a key and 50 with one


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000", time.gmtime(t))


def _metrics(c: dict):
    m = c.get("metrics") or {}
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        for e in m.get(k) or []:
            d = (e or {}).get("cvssData") or {}
            if d.get("baseScore") is not None:
                return float(d["baseScore"]), str(d.get("vectorString") or "")
    for e in m.get("cvssMetricV2") or []:
        d = (e or {}).get("cvssData") or {}
        if d.get("baseScore") is not None:
            return float(d["baseScore"]), ""
    return None, ""


def _specs(c: dict, vendor: str, product: str) -> list[dict]:
    out = []

    def walk(nodes):
        for n in nodes or []:
            for m in n.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                parts = A.cpe_split(str(m.get("criteria") or ""))
                if not parts or parts[0] != "a" or (parts[1], parts[2]) != (vendor, product):
                    continue
                spec = {k: str(m[f]) for k, f in (("si", "versionStartIncluding"), ("se", "versionStartExcluding"), ("ei", "versionEndIncluding"), ("ee", "versionEndExcluding")) if m.get(f)}
                ver = parts[3]
                if not spec:
                    if ver == "*":
                        spec = {"any": True}
                    elif ver != "-":
                        spec = {"v": ver}
                    else:
                        continue
                if spec not in out:
                    out.append(spec)
            walk(n.get("children"))

    for cfg in c.get("configurations") or []:
        walk(cfg.get("nodes"))
    return out


def parse(c: dict, db, vendor: str, product: str) -> bool:
    cve = c.get("id")
    if not isinstance(cve, str) or not CVE_RE.match(cve) or c.get("vulnStatus") == "Rejected":
        return False
    score, vec = _metrics(c)
    desc = next((d.get("value", "") for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
    title = str(c.get("cisaVulnerabilityName") or "") or re.split(r"(?<=[.!?])\s", desc, maxsplit=1)[0][:140]
    refs = sorted((r for r in c.get("references") or [] if str(r.get("url", "")).startswith("https://")), key=lambda r: "Vendor Advisory" not in (r.get("tags") or []))
    db.put_cve(cve, NAME, title=title, summary=desc, score=score, vector=vec, published=str(c.get("published") or ""), modified=str(c.get("lastModified") or ""), refs=[r["url"] for r in refs][:10])
    db.put_rules(NAME, "cpe", f"{vendor}:{product}", cve, _specs(c, vendor, product))
    return True


def update(db, http, products=(), api_key="", now=None, **_) -> dict:
    """products: (vendor, product) pairs of what is installed somewhere. A product seen for the first time is read in full; after that only what changed."""
    now = time.time() if now is None else now
    http.pace["services.nvd.nist.gov"] = PACE_KEY if api_key else PACE_NO_KEY
    hdr = {"apiKey": api_key} if api_key else {}
    done, failed, n = 0, [], 0
    for vendor, product in sorted(set(products)):
        key = f"{vendor}:{product}"
        seeded = db.meta(f"nvd:seed:{key}")
        q = {"virtualMatchString": f"cpe:2.3:a:{A.cpe_escape(vendor)}:{A.cpe_escape(product)}", "resultsPerPage": "2000", "noRejected": ""}
        if seeded and now - seeded < MAX_WINDOW_S:
            q.update(lastModStartDate=_iso(seeded - 3600), lastModEndDate=_iso(now))
        start, total = 0, None
        try:
            for _page in range(MAX_PAGES):
                qs = urllib.parse.urlencode(dict(q, startIndex=str(start)), safe=":", quote_via=urllib.parse.quote).replace("noRejected=", "noRejected")
                data = http.get_json(BASE + "?" + qs, headers=hdr, max_bytes=64 << 20)
                vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
                if not isinstance(vulns, list):
                    raise FeedError("NVD answered in a shape Yado One does not understand.")
                total = int(data.get("totalResults") or 0)
                for v in vulns:
                    if isinstance(v, dict) and isinstance(v.get("cve"), dict) and parse(v["cve"], db, vendor, product):
                        n += 1
                start += len(vulns)
                if not vulns or start >= total:
                    break
            else:
                failed.append(f"{key}: more than {MAX_PAGES * 2000} results, the rest were skipped")
            db.set_meta(f"nvd:seed:{key}", now)
            done += 1
        except FeedError as e:
            failed.append(f"{key}: {e}")
    if failed and not done:
        return {"ok": False, "error": failed[0], "n": n}
    out = {"ok": True, "n": n, "note": f"{done} product(s) checked, {n} records read"}
    if failed:
        out["warn"] = f"{len(failed)} product(s) could not be read: {failed[0]}"
    return out
