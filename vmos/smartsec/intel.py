"""Horizon Watch: reading ten well-known security sources on a schedule (catalog.SOURCES), keeping what is useful, and writing the Horizon Brief.

What it takes from them:
  * indicators of compromise: addresses of live botnet control servers (abuse.ch Feodo Tracker) and, with the optional free abuse.ch key, malware hosts (URLhaus). service.py matches every machine's
    connections against them, so a machine that reaches a criminal server is caught at once and the address is shared in the block list (Herd Immunity).
  * what is being exploited right now (CISA KEV, NVD), what is being reported (CISA, SANS, Krebs, BleepingComputer, The Hacker News, Microsoft), and what techniques are new (MITRE ATT&CK, ATLAS).
  * from the headlines, which THEMES are rising, in plain words, with the guard that covers each and what to do. A burst (several newly exploited weaknesses in a day, or the Internet threat level
    raised) puts Yado One on Heightened Watch for 24 hours, which makes the guards a little more eager.

This is reading and counting, not a language model: the headlines are matched against a fixed list of words (catalog.THEMES). Everything it fetches comes from a fixed address on a fixed list of hosts over https;
nothing a person types is ever fetched. A source that cannot be reached is shown as such and the rest carry on.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from . import catalog as K

UA = "YadoOne-SmartSecurity/1.0 (+https://yado.one)"
MAX_BYTES = 6 << 20
TIMEOUT = 20
KEEP_ITEMS = 600
KEEP_DAYS = 21
HEIGHTEN_HOURS = 24
IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


class _NoRedirectOffList(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlparse(newurl)
        if u.scheme != "https" or u.hostname not in K.SOURCE_HOSTS:
            raise urllib.error.URLError("redirected somewhere that is not on the list of sources")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_get(url: str, timeout: int = TIMEOUT, max_bytes: int = MAX_BYTES, headers: dict | None = None) -> str:
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or u.hostname not in K.SOURCE_HOSTS:
        raise urllib.error.URLError("not a listed source")
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*", **(headers or {})})
    with urllib.request.build_opener(_NoRedirectOffList).open(req, timeout=timeout) as r:
        data = r.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("the answer is larger than allowed")
    return data.decode("utf-8", "replace")


# ---- parsers -----------------------------------------------------------------------------------------------------------------------------------------
def _safe_xml(text: str):
    """A feed is plain XML. One that declares a document type or entities of its own (the way an XML bomb is built) is refused, wherever in the text the declaration sits."""
    if re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.I):
        raise ValueError("unsafe XML")
    return ET.fromstring(text.lstrip("\ufeff \r\n\t"))


def _ts(s: str) -> float:
    s = (s or "").strip()
    if not s:
        return 0.0
    for fmt in ("%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S %Z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
        try:
            d = datetime.strptime(s.replace("GMT", "+0000").replace("UTC", "+0000") if "%Z" not in fmt else s, fmt)
            return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
        except ValueError:
            continue
    return 0.0


def _txt(e, *names):
    for n in names:
        x = e.find(n)
        if x is not None and (x.text or "").strip():
            return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", x.text)).strip()
    return ""


def parse_rss(text: str) -> list[dict]:
    root = _safe_xml(text)
    out = []
    ns = {"a": "http://www.w3.org/2005/Atom"}
    for it in root.iter("item"):
        link = _txt(it, "link")
        out.append({"title": _txt(it, "title")[:200], "link": link[:300], "at": _ts(_txt(it, "pubDate")), "summary": _txt(it, "description")[:400]})
    for en in root.findall("a:entry", ns):
        lk = en.find("a:link", ns)
        out.append({"title": _txt(en, "{http://www.w3.org/2005/Atom}title")[:200], "link": (lk.get("href") if lk is not None else "")[:300],
                    "at": _ts(_txt(en, "{http://www.w3.org/2005/Atom}updated", "{http://www.w3.org/2005/Atom}published")), "summary": _txt(en, "{http://www.w3.org/2005/Atom}summary")[:400]})
    return [x for x in out if x["title"] and x["link"].startswith("https://")][:80]


def parse_kev(text: str) -> dict:
    d = json.loads(text)
    vs = d.get("vulnerabilities") or []
    items = [{"cve": str(v.get("cveID", ""))[:20], "vendor": str(v.get("vendorProject", ""))[:60], "product": str(v.get("product", ""))[:80], "name": str(v.get("vulnerabilityName", ""))[:120],
              "added": _ts(str(v.get("dateAdded", ""))), "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"} for v in vs if isinstance(v, dict)]
    items.sort(key=lambda x: -x["added"])
    return {"version": str(d.get("catalogVersion", "")), "count": len(items), "recent": items[:40]}


def parse_nvd(text: str) -> list[dict]:
    d = json.loads(text)
    out = []
    for v in d.get("vulnerabilities") or []:
        c = v.get("cve") or {}
        desc = next((x.get("value", "") for x in c.get("descriptions") or [] if x.get("lang") == "en"), "")
        score = 0.0
        for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
            m = (c.get("metrics") or {}).get(k)
            if m:
                score = float((m[0].get("cvssData") or {}).get("baseScore") or 0)
                break
        out.append({"cve": str(c.get("id", ""))[:20], "score": score, "text": desc[:240], "at": _ts(str(c.get("published", ""))[:19] + "Z")})
    return sorted(out, key=lambda x: -x["score"])[:30]


def listable(ip: str) -> bool:
    """May a published list name this address at all: a real address on the Internet, and not one of the name services every network uses. A list that names a private address, this
    computer itself or a public name server is wrong (or was tampered with), and believing it would get healthy machines flagged all at once."""
    from . import rules as R
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return R.is_public(str(a)) and str(a) not in R.NEVER_LIST


def parse_iplist(text: str) -> list[str]:
    out = []
    for ln in text.splitlines():
        ln = (ln.split("#", 1)[0].strip().replace(",", " ").split() or [""])[0].split(":")[0]
        if IPV4.match(ln) and all(0 <= int(p) <= 255 for p in ln.split(".")) and listable(ln):
            out.append(ln)
    return out[:K.INDICATOR_MAX]


def parse_urlhaus(text: str) -> tuple[list[str], list[str]]:
    ips, names = [], []
    rows = csv.reader(io.StringIO("\n".join(l for l in text.splitlines() if l and not l.startswith("#"))))
    for r in rows:
        if len(r) < 4 or "online" not in (r[3] or "").lower():
            continue
        host = urllib.parse.urlparse(r[2]).hostname or ""
        if IPV4.match(host):
            if listable(host):
                ips.append(host)
        elif host and "." in host:
            names.append(host.lower())
    return ips[:5000], names[:5000]


# ---- the reader ------------------------------------------------------------------------------------------------------------------------------------------
EMPTY = {"sources": {}, "items": [], "ioc_ips": {}, "ioc_domains": {}, "kev": {}, "nvd": [], "mitre": {}, "infocon": "", "heightened_until": 0, "heightened_why": "", "brief": None, "brief_at": 0}


class Intel:
    def __init__(self, load, save, get=http_get, now=time.time, key=lambda: ""):
        """load() -> dict (or None), save(dict): where the state is kept. get(url) -> text. key() -> the optional abuse.ch key."""
        self._load, self._save, self.get, self.now, self.key = load, save, get, now, key
        st = load()
        st = st if isinstance(st, dict) else {}
        self.st = {**json.loads(json.dumps(EMPTY)), **{k: v for k, v in st.items() if k in EMPTY and isinstance(v, type(EMPTY[k]) if EMPTY[k] is not None else object)}}

    # -- what the rest of Yado One asks --
    def iocs(self) -> tuple[dict, dict]:
        return self.st["ioc_ips"], self.st["ioc_domains"]

    def heightened(self) -> dict:
        t = self.now()
        on = self.st["heightened_until"] > t
        return {"on": on, "until": self.st["heightened_until"] if on else 0, "why": self.st["heightened_why"] if on else ""}

    def status(self) -> list[dict]:
        out = []
        for s in K.SOURCES:
            x = self.st["sources"].get(s["id"], {})
            out.append({"id": s["id"], "n": s["n"], "name": s["name"], "org": s["org"], "gives": s["gives"], "site": s["site"], "every_h": s["every_h"], "ok": x.get("ok"), "at": x.get("at", 0),
                        "error": x.get("error", ""), "count": x.get("count", 0), "optional_key": bool(s.get("optional_key")), "key_set": bool(self.key()) if s.get("optional_key") else None})
        return out

    # -- reading --
    def due(self, force=False) -> list[dict]:
        t = self.now()
        return [s for s in K.SOURCES if force or t - self.st["sources"].get(s["id"], {}).get("at", 0) >= s["every_h"] * 3600 * (0.9 if self.st["sources"].get(s["id"], {}).get("ok") else 0.25)]

    def refresh(self, force=False, only: str | None = None) -> dict:
        """Read what is due. Returns {read: [ids], failed: [ids]}. Never raises: a source that cannot be read is recorded as such."""
        did, bad = [], []
        for s in self.due(force):
            if only and s["id"] != only:
                continue
            ok, err, n = self._read(s)
            self.st["sources"][s["id"]] = {"ok": ok, "at": self.now(), "error": err[:160], "count": n}
            (did if ok else bad).append(s["id"])
        self._after()
        self._prune()
        self._save(self.st)
        return {"read": did, "failed": bad}

    def _read(self, s: dict) -> tuple[bool, str, int]:
        try:
            k = s["kind"]
            if k == "attack":
                return self._read_mitre(s)
            last = "no address answered"
            for url in s["urls"]:
                try:
                    if k == "kev":
                        r = parse_kev(self.get(url))
                        old = self.st["kev"].get("seen", [])
                        cur = [x["cve"] for x in r["recent"]]
                        new = [x for x in r["recent"] if x["cve"] not in old] if old else []
                        self.st["kev"] = {**r, "seen": cur, "new": (new or self.st["kev"].get("new", []))[:20], "new_at": self.now() if new else self.st["kev"].get("new_at", 0), "at": self.now(), "new_count_24h": len([x for x in r["recent"] if x["added"] > self.now() - 86400 * 1.5])}
                        return True, "", r["count"]
                    if k == "nvd":
                        start = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S.000")
                        end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")
                        q = urllib.parse.urlencode({"pubStartDate": start, "pubEndDate": end, "cvssV3Severity": "CRITICAL", "resultsPerPage": 40})
                        self.st["nvd"] = parse_nvd(self.get(f"{url}?{q}"))
                        return True, "", len(self.st["nvd"])
                    if k == "iplist":
                        ips = parse_iplist(self.get(url))
                        keep = {ip: v for ip, v in self.st["ioc_ips"].items() if not v.startswith("abuse.ch Feodo")}
                        keep.update({ip: "abuse.ch Feodo Tracker (botnet control server)" for ip in ips})
                        n = len(ips)
                        key = (self.key() or "").strip()
                        if key and re.fullmatch(r"[A-Za-z0-9._-]{8,80}", key):
                            try:
                                uips, unames = parse_urlhaus(self.get(f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"))
                                keep = {ip: v for ip, v in keep.items() if not v.startswith("abuse.ch URLhaus")}
                                keep.update({ip: "abuse.ch URLhaus (malware host)" for ip in uips})
                                self.st["ioc_domains"] = {d: "abuse.ch URLhaus (malware host)" for d in unames}
                                n += len(uips) + len(unames)
                            except Exception as e:  # noqa: BLE001 (the key may be wrong; Feodo still counts)
                                last = f"URLhaus: {e}"[:120]
                        self.st["ioc_ips"] = dict(list(keep.items())[:K.INDICATOR_MAX])
                        return True, "", n
                    if k == "rss":
                        items = parse_rss(self.get(url))
                        self._add_items(s, items)
                        if s["id"] == "sans":
                            self._infocon()
                        last_ok = len(items)
                        # the Microsoft source has two feeds: read both when the first worked
                        if s["id"] == "microsoft":
                            for extra in s["urls"][1:]:
                                try:
                                    self._add_items(s, parse_rss(self.get(extra)))
                                except Exception:  # noqa: BLE001
                                    pass
                        return True, "", last_ok
                except Exception as e:  # noqa: BLE001 (try the next address)
                    last = f"{type(e).__name__}: {e}"[:150]
                    continue
            return False, last, 0
        except Exception as e:  # noqa: BLE001
            return False, f"{type(e).__name__}: {e}"[:150], 0

    def _read_mitre(self, s) -> tuple[bool, str, int]:
        out, errs = {}, []
        for name, url in zip(("attack", "atlas"), s["urls"]):
            try:
                d = json.loads(self.get(url, headers={"Accept": "application/vnd.github+json"}))
                out[name] = {"tag": str(d.get("tag_name") or d.get("name") or "")[:30], "at": _ts(str(d.get("published_at", ""))[:19] + "Z"), "name": str(d.get("name") or "")[:80]}
            except Exception as e:  # noqa: BLE001
                errs.append(f"{name}: {e}"[:80])
        if not out:
            return False, "; ".join(errs) or "no answer", 0
        old = self.st["mitre"]
        changed = [n for n, v in out.items() if old.get(n) and old[n].get("tag") != v["tag"]]
        self.st["mitre"] = {**out, "changed": changed or (old.get("changed", []) if self.now() - old.get("changed_at", 0) < 7 * 86400 else []), "changed_at": self.now() if changed else old.get("changed_at", 0)}
        return True, "; ".join(errs), len(out)

    def _infocon(self):
        try:
            d = json.loads(self.get("https://isc.sans.edu/api/infocon?json"))
            self.st["infocon"] = str(d.get("status", ""))[:12].lower()
        except Exception:  # noqa: BLE001 (a nice-to-have)
            pass

    def _add_items(self, s, items):
        have = {x["link"] for x in self.st["items"]}
        for it in items:
            if it["link"] in have:
                continue
            th = themes_of(f"{it['title']} {it['summary']}")
            self.st["items"].append({"src": s["id"], "source": s["name"], "title": it["title"], "link": it["link"], "at": it["at"] or self.now(), "themes": th})
            have.add(it["link"])

    def _prune(self):
        cut = self.now() - KEEP_DAYS * 86400
        self.st["items"] = sorted([x for x in self.st["items"] if x["at"] >= cut], key=lambda x: -x["at"])[:KEEP_ITEMS]

    def _after(self):
        """Heightened Watch: a burst of weaknesses newly known to be exploited, or the Internet threat level raised."""
        t, why = self.now(), []
        kev = self.st["kev"]
        if kev.get("new_count_24h", 0) >= 8:                # a real burst: a handful are added in any ordinary week
            why.append(f"{kev['new_count_24h']} more weaknesses were just confirmed as being exploited (CISA)")
        if self.st["infocon"] in ("yellow", "orange", "red"):
            why.append(f"the SANS Internet threat level is {self.st['infocon']}")
        if why:
            self.st["heightened_until"] = t + HEIGHTEN_HOURS * 3600
            self.st["heightened_why"] = "; ".join(why)
        self.st["brief"] = None

    # -- the brief --
    def brief(self, guards_on: set[str], force=False) -> dict:
        """The Horizon Brief: rising themes with what to do, the newest exploited weaknesses, what is new in the attack catalogs, and how healthy the sources are."""
        t = self.now()
        week, prev = [x for x in self.st["items"] if x["at"] >= t - 7 * 86400], [x for x in self.st["items"] if t - 14 * 86400 <= x["at"] < t - 7 * 86400]
        rows = []
        for th in K.THEMES:
            a = [x for x in week if th["id"] in x["themes"]]
            b = len([x for x in prev if th["id"] in x["themes"]])
            if not a:
                continue
            srcs = sorted({x["source"] for x in a})
            rows.append({"id": th["id"], "name": th["name"], "why": th["why"], "advice": th["advice"], "count": len(a), "before": b, "rising": len(a) > b and len(a) >= 2, "sources": srcs,
                         "guards": [{"id": g, "name": next(f["name"] for f in K.FEATURES if f["id"] == g), "on": g in guards_on} for g in th["guards"]],
                         "heads": [{"title": x["title"], "link": x["link"], "source": x["source"], "at": x["at"]} for x in sorted(a, key=lambda x: -x["at"])[:3]],
                         "gap": [g for g in th["guards"] if g not in guards_on]})
        rows.sort(key=lambda r: (-(r["rising"]), -r["count"] * (1 + len(r["sources"]) / 4)))
        kev = self.st["kev"]
        health = self.status()
        return {"at": t, "themes": rows[:6], "kev_new": (kev.get("new") or kev.get("recent") or [])[:6], "kev_total": kev.get("count", 0), "nvd": self.st["nvd"][:5], "mitre": self.st["mitre"], "infocon": self.st["infocon"],
                "heightened": self.heightened(), "sources_ok": len([h for h in health if h["ok"]]), "sources_total": len(health), "iocs": {"ips": len(self.st["ioc_ips"]), "domains": len(self.st["ioc_domains"])},
                "headlines": [{"title": x["title"], "link": x["link"], "source": x["source"], "at": x["at"]} for x in week[:8]],
                "to_do": sorted({f"Switch on {g['name']}" for r in rows[:6] for g in r["guards"] if not g["on"]})}


def themes_of(text: str) -> list[str]:
    low = text.lower()
    return [th["id"] for th in K.THEMES if any(w in low for w in th["words"])]
