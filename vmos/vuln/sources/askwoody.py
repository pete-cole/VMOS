"""AskWoody's patch lists: Susan Bradley's write-ups of each month's Windows updates, including the ones that cause trouble. These are articles written by a person, not a data
feed, so VMOS reads the newest patch-list articles and keeps only the sentences that name an update (KB number) and say something is wrong with it, quoted exactly and with a link to
the article. It is a best-effort reading: a quoted sentence is a pointer to read the article, not a verdict."""
from __future__ import annotations

import re
import time
import urllib.parse

from ..net import FeedError
from . import htmlkit

NAME = "askwoody"
SITE = "AskWoody patch list"
LISTS = ["https://www.askwoody.com/category/microsoft-windows-patches-security/", "https://www.askwoody.com/tag/master-patch-list/"]
POST_RE = re.compile(r"\Ahttps://www\.askwoody\.com/(20\d\d)/([a-z0-9][a-z0-9-]{3,120})/?\Z")
WANT_RE = re.compile(r"patch|defcon|black-tuesday|master", re.I)
KB_RE = re.compile(r"\bKB\s?(\d{6,8})\b", re.I)
PROBLEM_RE = re.compile(r"\b(fail(?:s|ed|ure|ures|ing)?|errors?|problems?|issues?|bugs?|breaks?|broke|broken|crash(?:es|ed|ing)?|pulled|withdrawn|uninstall(?:ed|ing)?|rolled? back|"
                        r"don'?t install|do not install|hold off|avoid|known issue|blue screen|bsod|0x[0-9a-f]{8})\b", re.I)
NEGATIVE_RE = re.compile(r"\b(no (known )?(problems?|issues?|bugs?)( reported)?|without (any )?(problems?|issues?)|not (a )?(problem|issue)|(is|are|was|were|been) (now )?(fixed|resolved)|"
                         r"fixes? (the|a) (problem|issue|bug)|resolves? (the|a) (problem|issue))\b", re.I)
SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9(\[])")
MAX_POSTS, MAX_ENTRIES, MAX_DAYS = 3, 300, 120


def _day(s):
    m = re.match(r"(20\d\d-\d\d-\d\d)", s or "")
    return m.group(1) if m else ""


def _age_ok(day, year, now) -> bool:
    if day:
        try:
            t = time.mktime(time.strptime(day, "%Y-%m-%d"))
        except ValueError:
            return False
        return now - t <= MAX_DAYS * 86400
    cur = time.gmtime(now)
    return int(year) == cur.tm_year or (int(year) == cur.tm_year - 1 and cur.tm_mon <= 2)


def posts_on(raw, base) -> list[tuple[str, str]]:
    """The patch-list articles a list page links to, newest first as the page shows them: (address, title)."""
    seen, out = set(), []
    for href, text in htmlkit.parse(raw).links:
        try:
            u = urllib.parse.urljoin(base, href).split("#")[0].split("?")[0]
            u = re.sub(r"\Ahttp://(www\.)?askwoody\.com", "https://www.askwoody.com", u)
            u = re.sub(r"\Ahttps://askwoody\.com", "https://www.askwoody.com", u)
        except ValueError:
            continue
        m = POST_RE.match(u)
        if not m or u in seen or not WANT_RE.search(m.group(2) + " " + text):
            continue
        seen.add(u)
        out.append((u if u.endswith("/") else u + "/", text[:120]))
    return out


def problems_in(raw, url) -> tuple[list[dict], str]:
    """The sentences of one article that name an update and say something is wrong with it: (entries, the article's date)."""
    page = htmlkit.parse(raw)
    day = _day(page.meta.get("article:published_time") or page.meta.get("time") or page.meta.get("date") or "")
    out, seen = [], set()
    for line in page.text.split("\n"):
        if not KB_RE.search(line):
            continue
        for s in SENTENCE.split(line):
            s = s.strip()
            kbs = list(dict.fromkeys(KB_RE.findall(s)))
            if not kbs or not PROBLEM_RE.search(s) or NEGATIVE_RE.search(s) or len(kbs) > 6:
                continue                                                # a sentence that lists a dozen updates is a list, not a problem report
            for kb in kbs:
                k = (kb, s[:80])
                if k in seen:
                    continue
                seen.add(k)
                out.append({"kb": kb, "problem": s[:260], "site": SITE, "key": NAME, "url": url, "state": "open", "status": "", "fixed_in": "", "product": "", "listed": day, "updated": ""})
    return out, day


def update(db, http, now=None, **_) -> dict:
    now = now or time.time()
    hdr = {"Accept": "text/html"}
    cands, err = [], ""
    for lst in LISTS:
        try:
            cands = posts_on(http.get(lst, headers=hdr, max_bytes=4 << 20), lst)
        except FeedError as e:
            err = str(e)
            continue
        if cands:
            break
    if not cands:
        if re.search(r"answered 40[13]\b", err):
            # 401/403 is the site saying "not for programs", which a retry will not change. It is told plainly and is not an error: the list is only advice about Windows updates
            # that other people reported problems with, and nothing in the weakness counts depends on it. The request is not disguised to get past the refusal.
            return {"ok": True, "n": 0, "note": "AskWoody's website refuses to be read by programs (it answered 403, “not allowed”), so its list of reported update problems is not used. "
                                                "Nothing else depends on it; Microsoft's own release notes are still read."}
        if err:
            return {"ok": False, "error": err}
        return {"ok": True, "n": 0, "warn": "No patch-list article was found on AskWoody. The site may have changed; nothing was flagged from it."}
    entries, posts, bad = [], [], 0
    for url, title in cands:
        if len(posts) >= MAX_POSTS:
            break
        m = POST_RE.match(url)
        if m and int(m.group(1)) < time.gmtime(now).tm_year - 1:
            continue                                                    # an address from years ago is not worth asking for
        try:
            got, day = problems_in(http.get(url, headers=hdr, max_bytes=4 << 20), url)
        except FeedError:
            bad += 1
            continue
        if not _age_ok(day, m.group(1) if m else "0", now):
            continue
        posts.append({"url": url, "title": title, "date": day})
        entries += got
    if not posts:
        if bad:
            return {"ok": False, "error": "Could not read AskWoody's patch-list articles."}
        return {"ok": True, "n": 0, "warn": "The newest patch lists on AskWoody are older than four months, so nothing was flagged from them."}
    entries = entries[:MAX_ENTRIES]
    db.set_meta("kbissues:askwoody", {"at": now, "posts": posts, "entries": entries})
    r = {"ok": True, "n": len(entries), "note": f"{len(entries)} update{'s' if len(entries) != 1 else ''} mentioned with a problem, in {len(posts)} recent patch list{'s' if len(posts) != 1 else ''}"}
    if bad:
        r["warn"] = f"{bad} article{'s' if bad != 1 else ''} could not be read."
    return r
