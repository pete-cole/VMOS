"""Microsoft's Windows release health: the problems Microsoft itself says an update has (the "Known issues" table on each Windows release's page), with the update the
problem started in, whether it is still open, and the update that fixes it. Only the machines' own Windows releases are read. The pages are ordinary web pages, not a feed, so they are
read defensively: a page that does not look as expected is reported, never guessed at."""
from __future__ import annotations

import re

from ..net import FeedError
from . import htmlkit

NAME = "mshealth"
SITE = "Microsoft Windows release health"
BASE = "https://learn.microsoft.com/en-us/windows/release-health/"
# (build, server?) -> (page, what it is called). server None: the page covers both the client and the server release.
PAGES = {(26100, True): ("status-windows-server-2025", "Windows Server 2025"), (26100, False): ("status-windows-11-24h2", "Windows 11, version 24H2"),
         (26200, False): ("status-windows-11-25h2", "Windows 11, version 25H2"), (22631, False): ("status-windows-11-23h2", "Windows 11, version 23H2"),
         (20348, True): ("status-windows-server-2022", "Windows Server 2022"), (19045, False): ("status-windows-10-22h2", "Windows 10, version 22H2"),
         (17763, None): ("status-windows-10-1809-and-windows-server-2019", "Windows Server 2019 / Windows 10, version 1809"),
         (14393, None): ("status-windows-10-1607-and-windows-server-2016", "Windows Server 2016 / Windows 10, version 1607")}
KB_RE = re.compile(r"KB\s*(\d{6,8})", re.I)
DATE_RE = re.compile(r"\b(20\d\d-\d\d-\d\d)\b")
ANCHOR_RE = re.compile(r"\A#[A-Za-z0-9_-]{1,60}\Z")
MAX_PER_PAGE = 300


def page_for(build, server):
    try:
        b = int(build)
    except (TypeError, ValueError):
        return None
    return PAGES.get((b, bool(server))) or PAGES.get((b, None))


def entries(raw, url, product) -> tuple[list[dict], str]:
    """The problems on one page: (entries, '') or ([], why the page was not understood). A page with a known-issues table and no rows has no problems."""
    page = htmlkit.parse(raw)
    out, found = [], False
    for rows in page.tables:
        if not rows:
            continue
        head = [c["text"].lower() for c in rows[0]]
        col = {k: next((i for i, t in enumerate(head) if k in t), -1) for k in ("summary", "originating", "status", "last updated")}
        if col["summary"] < 0 or col["originating"] < 0 or col["status"] < 0:
            continue                                                    # another table (the details further down have no summary column)
        found = True
        for row in rows[1:]:
            if len(row) <= max(col["summary"], col["originating"], col["status"]):
                continue
            summ, orig, stat = row[col["summary"]], row[col["originating"]], row[col["status"]]
            kbs = list(dict.fromkeys(KB_RE.findall(orig["text"])))
            if not kbs:
                continue
            lines = summ["text"].split("\n")
            title = summ["bold"][0] if summ["bold"] else (lines[0] if lines else "")
            rest = " ".join(x for x in lines if x and x != title)
            problem = (title + (" — " + rest if rest else "")).strip()[:300]
            if not problem:
                continue
            anchor = next((h for h, _ in summ["links"] if ANCHOR_RE.match(h)), "")
            st = stat["text"].split("\n")
            status = (st[0] if st else "").strip()[:40]
            fixed = KB_RE.findall("\n".join(st[1:]))
            when = DATE_RE.findall(orig["text"])
            upd = DATE_RE.findall(row[col["last updated"]]["text"]) if 0 <= col["last updated"] < len(row) else []
            done = status.lower().startswith("resolved")
            for kb in kbs:
                out.append({"kb": kb, "problem": problem, "site": SITE, "key": NAME, "url": url + (anchor if anchor else ""), "state": "fixed" if done else "open", "status": status,
                            "fixed_in": fixed[0] if done and fixed else "", "product": product, "listed": when[-1] if when else "", "updated": upd[0] if upd else ""})
    if not found:
        if re.search(r"\b(no (known|active|open|current) issues|currently no (known |active |open )?issues|no issues)\b", page.text.lower()):
            return [], ""                                               # Microsoft says there is nothing to list
        return [], "the page has no table of known issues"
    return out[:MAX_PER_PAGE], ""


def update(db, http, builds=(), now=None, **_) -> dict:
    wanted = {}
    for b, s in builds:
        p = page_for(b, s)
        if p:
            wanted[p[0]] = p[1]
    if not wanted:
        return {"ok": True, "n": 0, "note": "no Windows machine has a release health page to read"}
    old = (db.meta("kbissues:mshealth", {}) or {}).get("pages", {})
    pages, bad, n_ok = {}, [], 0
    for slug, product in wanted.items():
        url = BASE + slug
        try:
            raw = http.get(url, headers={"Accept": "text/html"}, max_bytes=8 << 20)
            got, why = entries(raw, url, product)
        except FeedError as e:
            got, why = None, str(e)
        if got is None or why:
            bad.append(f"{product}: {why.rstrip('.')}")
            if slug in old:
                pages[slug] = old[slug]                                   # what was read before stays until the page can be read again
            continue
        n_ok += 1
        pages[slug] = {"at": now, "product": product, "entries": got}
    db.set_meta("kbissues:mshealth", {"pages": pages})
    n = sum(len(p["entries"]) for p in pages.values())
    openn = sum(1 for p in pages.values() for e in p["entries"] if e["state"] == "open")
    if not n_ok:
        return {"ok": False, "error": "Could not read Microsoft's list of known problems (" + "; ".join(bad)[:240] + ").", "n": n}
    r = {"ok": True, "n": n, "note": f"{openn} open problem{'s' if openn != 1 else ''}, {n - openn} resolved, on {len(pages)} Windows release{'s' if len(pages) != 1 else ''}"}
    if bad:
        r["warn"] = "Not read this time: " + "; ".join(bad)[:240]
    return r
