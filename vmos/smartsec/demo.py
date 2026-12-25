"""Made-up answers for the preview (the Hot Staging Zone and the pictures): sample headlines, sample indicator lists and a few machines in different states. Nothing here is real and nothing
is fetched. The page says so."""
from __future__ import annotations

import json
import time


def _rss(items):
    body = "".join(f"<item><title>{t}</title><link>https://example.com/sample/{i}</link><pubDate>{d}</pubDate><description>{t}</description></item>" for i, (t, d) in enumerate(items))
    return f'<?xml version="1.0"?><rss><channel><title>Sample</title>{body}</channel></rss>'


def _date(hours_ago):
    return time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime(time.time() - hours_ago * 3600))


HEADS = [
    ("(sample) New AI-powered infostealer rewrites itself on every infection", 3), ("(sample) Ransomware crew deletes shadow copies minutes before encrypting file servers", 9),
    ("(sample) Deepfake voice call tricks finance team into a payment: how to confirm requests", 14), ("(sample) Malware found asking an AI service for its next commands", 20),
    ("(sample) Fake browser update delivers a stealer through a hijacked website", 30), ("(sample) Zero-day in a remote access tool is being exploited in the wild", 40),
    ("(sample) Prompt injection in an AI assistant leaks documents from an inbox", 52), ("(sample) Supply-chain attack: poisoned package steals saved passwords", 60),
    ("(sample) Living off the land: attackers use PowerShell and certutil to stay invisible", 70), ("(sample) Botnet command servers move to new addresses", 80)]


def get(url: str, **_kw) -> str:
    if "known_exploited" in url or "kev-data" in url:
        return json.dumps({"catalogVersion": "sample", "vulnerabilities": [{"cveID": f"CVE-0000-000{i}", "vendorProject": "Sample vendor", "product": "Sample product", "vulnerabilityName": "Sample weakness being exploited",
                                                                              "dateAdded": time.strftime("%Y-%m-%d"), "knownRansomwareCampaignUse": "Known" if i % 2 else "Unknown"} for i in range(5)]})
    if "feodotracker" in url:
        return "# sample list\n198.51.100.23\n198.51.100.77\n203.0.113.9\n"
    if "infocon" in url:
        return '{"status": "green"}'
    if "nvd.nist.gov" in url:
        return json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-0000-1001", "descriptions": [{"lang": "en", "value": "Sample critical weakness in a remote access product."}],
                                                       "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}, "published": time.strftime("%Y-%m-%dT%H:%M:%S.000")}}]})
    if "api.github.com" in url:
        return json.dumps({"tag_name": "sample", "published_at": time.strftime("%Y-%m-%dT%H:%M:%SZ"), "name": "Sample release"})
    return _rss([(t, _date(h)) for t, h in HEADS])


def seed(smart):
    """A few machines in different states, so the page can be shown."""
    ws = smart._watched()
    if not ws:
        return
    now = smart.now()
    fl = []

    def reasons(*rs):
        return [{"text": t, "level": lv, "guard": g, "evidence": ev, "tech": te, "rule": ru, "sig": f"demo{i:08d}", "fatal": False} for i, (t, lv, g, ev, te, ru) in enumerate(rs)]

    def teach(rs):
        return [{"sig": r["sig"], "rule": r["rule"], "text": r["text"]} for r in rs]
    if len(ws) >= 1:
        w = ws[0]
        fl.append({"id": "demo0001", "vid": w["vid"], "name": w["name"], "at": now - 1500, "updated": now - 300, "closed": 0, "why_closed": "", "isolated": True, "isolated_at": now - 1490, "ack": now - 1400, "state": "critical", "score": 96,
                   "reasons": reasons(("Calculator (calc.exe) sent 4.2 MB to rates-cdn.top. It is a small Windows tool: it only ever deals with its maker, and a few kilobytes at that.", "high", "pattern_guard", "calc.exe: 4.2 MB sent, 38 KB taken, rates-cdn.top", "T1041", "pol:out-of-place"),
                                      ("winword.exe opened powershell.exe. A document or e-mail attachment is running commands, which is the classic first step of an attack.", "high", "script_guard", "WINWORD.EXE -> powershell.exe -w hidden -enc ...", "T1204.002", "office-shell"),
                                      ("explorer.exe connected to files-sync-update.top (203.0.113.50) on the Internet, which is not one of Microsoft's own services. Something planted in it does this; so can a program plugged into it. It is cut off if it also sends data there, or if another sign appears.",
                                       "high", "egress_guard", "explorer.exe -> files-sync-update.top:443 (203.0.113.50)", "T1055", "never-net")),
                   "recommended": ["Isolate and look for what is using it.", "Isolate. Find the document or attachment that was opened.", "Change this person's passwords from a different, clean machine.", "Do not sign in to anything new from this machine.", "Keep the machine sealed until IT Security has looked at it."],
                   "sigs": [], "rules": ["never-net", "office-shell", "pol:out-of-place"], "n": 3, "swap": {}, "test": False, "herd": {"ips": ["203.0.113.50"], "hits": [], "at": now - 1400}, "mailed": True, "since_clean": now - 1600, "why": "serious and corroborated"})
        fl[-1]["teach"] = teach(fl[-1]["reasons"])
        smart._put(smart_kv_iso(), [{"vid": w["vid"], "ip": w["ip"], "mac": w["mac"], "at": now - 1490, "flag": "demo0001", "hidden": False}])
    if len(ws) >= 2:
        w = ws[1]
        fl.append({"id": "demo0002", "vid": w["vid"], "name": w["name"], "at": now - 5400, "updated": now - 1200, "closed": 0, "why_closed": "", "isolated": False, "ack": now - 600, "state": "suspicious", "score": 45,
                   "reasons": reasons(("This machine sent 1.8 GB to wetransfer.com, a place this machine has not sent data to before. Fine if the person meant to send files there.", "medium", "pattern_guard", "machine: 1.8 GB sent, 21 MB taken, wetransfer.com", "T1041", "pol:new-place")),
                   "recommended": ["Ask the person. Quarantine if nobody sent files on purpose.", "If it is something your business does, press “This is normal for us” and it will not be flagged again."], "sigs": ["demo"], "rules": ["pol:new-place"], "n": 1, "swap": {}, "test": False,
                   "herd": {}, "since_clean": now - 5400, "why": "", "sticky": True})
        fl[-1]["teach"] = teach(fl[-1]["reasons"])
    smart._put("smart:flags", fl)
    for i, w in enumerate(ws):
        m = smart._m(w["vid"])
        if i < 3:
            m["sensor"] = {"key": "demo", "at": now - 86400, "last": now - 60 * (i + 1), "os": "Windows 11 Pro", "n": 120, "host": w["name"].upper()}
        m["status"] = ["quarantined", "suspicious"][i] if i < 2 else "ok"
        m["score"] = [96, 45][i] if i < 2 else 0
        m["flag"] = ["demo0001", "demo0002"][i] if i < 2 else ""
        m["base"]["first"] = now - 5 * 86400
        m["base"]["graduated"] = True
        m["base"]["dest"] = {f"chrome.exe|20.1.{j}|443": 5 for j in range(12 + i)}
        m["base"]["boots"] = 9 - i
        if i == 2:                                           # one machine where something was taught by hand, so "What is normal here" shows how it is taken back
            m["base"]["taught"] = [{"sig": "de3000000001", "rule": "cmd:encoded-ps", "text": "PowerShell was given a hidden, encoded command so that nobody can read what it does.", "at": now - 3 * 86400}]
            m["base"]["approved"] = ["de3000000001"]
        smart._save_m(w["vid"], m)
    pictures(smart, ws[:6], now)
    smart.acct = True
    smart.intel.refresh(force=True)


def pictures(smart, ws, now):
    """Three weeks of made-up, ordinary life for each machine, so "What is normal here" has something to show."""
    from . import profile as P
    K, M = 1 << 10, 1 << 20
    apps = [("calc.exe", "utility", {"n:microsoft.com": [4 * K, 38 * K, 1]}), ("explorer.exe", "system", {"n:office.com": [60 * K, 900 * K, 3], "n:microsoft.com": [20 * K, 200 * K, 2]}),
            ("outlook.exe", "office", {"n:office365.com": [3 * M, 9 * M, 6], "n:microsoft.com": [100 * K, 400 * K, 2]}), ("chrome.exe", "open", {"n:google.com": [2 * M, 30 * M, 40]}),
            ("onedrive.exe", "sync", {"n:example-my.sharepoint.com": [40 * M, 6 * M, 8]}), ("acct.exe", "unknown", {"n:example-accounts.com": [600 * K, 2 * M, 4]})]
    for i, w in enumerate(ws):
        st = smart.ps.get(w["vid"])
        t0 = now - 21 * 86400
        st["m"], st["a"] = P.new_profile(t0), {}
        for d in range(21):
            for k in range(5 + i % 3):
                t = t0 + d * 86400 + (8 + k) * 3600
                whole: dict = {}
                for app, cls, win in apps[:len(apps) - (i % 2)]:
                    P.learn(st["a"].setdefault(app, P.new_profile(t0)), win, t, "app", cls)
                    for g, v in win.items():
                        a = whole.setdefault(g, [0, 0, 0])
                        a[0], a[1], a[2] = a[0] + v[0], a[1] + v[1], a[2] + v[2]
                P.learn(st["m"], whole, t, "machine")
        smart.ps.touch(w["vid"])


def smart_kv_iso():
    return "smart:iso"
