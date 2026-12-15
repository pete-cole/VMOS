"""The advisory database: what the public feeds say about each vulnerability and which software it touches.

Public information only, so it lives in an ordinary file beside the OS catalog (not in the encrypted vault). What it says about YOUR machines
(which of them are affected) is worked out on demand and kept in the vault.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from . import cvss

SCHEMA = """
CREATE TABLE IF NOT EXISTS cve_src(cve TEXT, src TEXT, title TEXT DEFAULT '', summary TEXT DEFAULT '', sev TEXT DEFAULT '', score REAL, vector TEXT DEFAULT '', published TEXT DEFAULT '', modified TEXT DEFAULT '', refs TEXT DEFAULT '[]', PRIMARY KEY(cve, src));
CREATE TABLE IF NOT EXISTS cve_flags(cve TEXT PRIMARY KEY, kev INT DEFAULT 0, kev_added TEXT DEFAULT '', kev_due TEXT DEFAULT '', ransom INT DEFAULT 0, epss REAL, epss_pct REAL);
CREATE TABLE IF NOT EXISTS rule(cve TEXT, src TEXT, kind TEXT, key TEXT, spec TEXT, PRIMARY KEY(cve, src, kind, key, spec));
CREATE INDEX IF NOT EXISTS rule_k ON rule(kind, key);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS probe(kind TEXT, key TEXT, at REAL, PRIMARY KEY(kind, key));
"""
# Which source to believe first when several describe the same CVE.
PRIORITY = {"nvd": 4, "msrc": 3, "osv": 2, "wu": 1}
TEXT_PRIORITY = {"msrc": 4, "nvd": 3, "osv": 2, "wu": 1}


class VulnDB:
    def __init__(self, path, clock=time.time):
        self.clock = clock
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.mu = threading.RLock()
        self.rev = 0                                  # goes up whenever a description of a vulnerability changes (what the Security page shows)
        self.wrev = 0                                 # goes up on every write at all (the counts under "db" change with it)
        self._stats = (-1, {})
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.mu:
            self.db.executescript(SCHEMA)
            self.db.commit()
        if self.path != ":memory:":
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def close(self):
        with self.mu:
            self.db.close()

    def _x(self, sql, *a):
        with self.mu:
            c = self.db.execute(sql, a)
            self.db.commit()
            self.wrev += 1
            return c

    def _q(self, sql, *a):
        with self.mu:
            return self.db.execute(sql, a).fetchall()

    # ---- what a source says about a vulnerability
    def put_cve(self, cve, src, title="", summary="", sev="", score=None, vector="", published="", modified="", refs=()):
        if score is None and vector:
            score = cvss.score3(vector)
        if not sev:
            sev = cvss.severity(score) if score is not None else ""
        with self.mu:
            self._x("INSERT OR REPLACE INTO cve_src(cve,src,title,summary,sev,score,vector,published,modified,refs) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    cve, src, str(title)[:300], str(summary)[:2000], sev, score, str(vector)[:120], str(published)[:32], str(modified)[:32], json.dumps(list(refs)[:12]))
            self.rev += 1

    def put_flags(self, cve, **f):
        cur = self._q("SELECT * FROM cve_flags WHERE cve=?", cve)
        row = dict(cur[0]) if cur else {"cve": cve, "kev": 0, "kev_added": "", "kev_due": "", "ransom": 0, "epss": None, "epss_pct": None}
        row.update({k: v for k, v in f.items() if k in row})
        with self.mu:
            self.db.execute("INSERT OR REPLACE INTO cve_flags(cve,kev,kev_added,kev_due,ransom,epss,epss_pct) VALUES(:cve,:kev,:kev_added,:kev_due,:ransom,:epss,:epss_pct)", row)
            self.db.commit()
            self.rev += 1
            self.wrev += 1

    def clear_kev(self, keep):
        """Entries that left the CISA catalogue are no longer 'exploited' flags."""
        with self.mu:
            marks = ",".join("?" * len(keep)) or "''"
            self.db.execute(f"UPDATE cve_flags SET kev=0, kev_added='', kev_due='', ransom=0 WHERE kev=1 AND cve NOT IN ({marks})", list(keep))
            self.db.commit()
            self.rev += 1
            self.wrev += 1

    def get(self, cves) -> dict:
        """The merged picture of each CVE: {cve: {title, summary, sev, score, vector, published, modified, refs, srcs, kev, kev_due, ransom, epss}}."""
        cves = list(dict.fromkeys(cves))
        out = {}
        for i in range(0, len(cves), 500):
            chunk = cves[i:i + 500]
            marks = ",".join("?" * len(chunk))
            rows = self._q(f"SELECT * FROM cve_src WHERE cve IN ({marks})", *chunk)
            flags = {r["cve"]: dict(r) for r in self._q(f"SELECT * FROM cve_flags WHERE cve IN ({marks})", *chunk)}
            by = {}
            for r in rows:
                by.setdefault(r["cve"], []).append(dict(r))
            for c in chunk:
                srcs = sorted(by.get(c, []), key=lambda r: -PRIORITY.get(r["src"], 0))
                tsrcs = sorted(by.get(c, []), key=lambda r: -TEXT_PRIORITY.get(r["src"], 0))
                f = flags.get(c, {})
                if not srcs and not f:
                    continue
                score = next((r["score"] for r in srcs if r["score"] is not None), None)
                sev = cvss.severity(score) if score is not None else next((cvss.word(r["sev"]) for r in srcs if cvss.word(r["sev"]) != "unknown"), "unknown")
                refs = []
                for r in srcs:
                    refs += [u for u in json.loads(r["refs"] or "[]") if u not in refs]
                pubs = [r["published"] for r in srcs if r["published"]]
                out[c] = {"cve": c, "title": next((r["title"] for r in tsrcs if r["title"]), ""), "summary": next((r["summary"] for r in tsrcs if r["summary"]), ""), "sev": sev, "score": score,
                          "vector": next((r["vector"] for r in srcs if r["vector"]), ""), "published": min(pubs) if pubs else "", "modified": max([r["modified"] for r in srcs if r["modified"]] or [""]),
                          "refs": refs[:12], "srcs": sorted({r["src"] for r in srcs}), "kev": bool(f.get("kev")), "kev_added": f.get("kev_added", ""), "kev_due": f.get("kev_due", ""),
                          "ransom": bool(f.get("ransom")), "epss": f.get("epss"), "epss_pct": f.get("epss_pct")}
        return out

    # ---- which software a vulnerability touches
    def put_rules(self, src, kind, key, cve, specs):
        """Replace everything this source said about this vulnerability for this piece of software."""
        with self.mu:
            self.db.execute("DELETE FROM rule WHERE src=? AND kind=? AND key=? AND cve=?", (src, kind, key, cve))
            for s in specs:
                self.db.execute("INSERT OR IGNORE INTO rule(cve,src,kind,key,spec) VALUES(?,?,?,?,?)", (cve, src, kind, key, json.dumps(s, sort_keys=True, separators=(",", ":"))))
            self.db.commit()
            self.wrev += 1

    def drop(self, src, cve):
        with self.mu:
            self.db.execute("DELETE FROM rule WHERE src=? AND cve=?", (src, cve))
            self.db.execute("DELETE FROM cve_src WHERE src=? AND cve=?", (src, cve))
            self.db.commit()
            self.rev += 1
            self.wrev += 1

    def rules(self, kind, key) -> list[tuple[str, str, dict]]:
        return [(r["cve"], r["src"], json.loads(r["spec"])) for r in self._q("SELECT cve,src,spec FROM rule WHERE kind=? AND key=?", kind, key)]

    def rule_keys(self, kind) -> set[str]:
        return {r["key"] for r in self._q("SELECT DISTINCT key FROM rule WHERE kind=?", kind)}

    # ---- bookkeeping
    def meta(self, k, default=None):
        r = self._q("SELECT v FROM meta WHERE k=?", k)
        if not r:
            return default
        try:
            return json.loads(r[0]["v"])
        except ValueError:
            return default

    def set_meta(self, k, v):
        self._x("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)", k, json.dumps(v))

    def probed(self, kind, key, max_age) -> bool:
        r = self._q("SELECT at FROM probe WHERE kind=? AND key=?", kind, key)
        return bool(r) and self.clock() - r[0]["at"] < max_age

    def mark_probe(self, kind, key, at=None):
        self._x("INSERT OR REPLACE INTO probe(kind,key,at) VALUES(?,?,?)", kind, key, at if at is not None else self.clock())

    def stats(self) -> dict:
        """How much is known. Counting a big table takes a while, so the answer is kept until something is written."""
        at, last = self._stats
        if at == self.wrev:
            return dict(last)
        at = self.wrev
        out = {"cves": self._q("SELECT COUNT(DISTINCT cve) n FROM cve_src")[0]["n"], "rules": self._q("SELECT COUNT(*) n FROM rule")[0]["n"], "kev": self._q("SELECT COUNT(*) n FROM cve_flags WHERE kev=1")[0]["n"]}
        self._stats = (at, out)
        return dict(out)
