"""Version ordering for the three kinds of version numbers we meet.

dpkg     Debian and Ubuntu package versions (epoch:upstream-revision), compared exactly the way dpkg does it.
generic  Everything else people install (1.2.3, 8.0.1, 1.1.1w, 7.0.0-rc.1, 2024.2).
build    Windows build numbers (10.0.17763.5329): four numbers, compared one by one.

Every function returns -1, 0 or 1. None of them ever raises on odd input: a version nobody can read simply compares as text.
"""
from __future__ import annotations

import re

# ---------------------------------------------------------------------------------------------------------------- dpkg


def _order(c: str) -> int:
    if c == "":
        return 0
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    """The comparison dpkg uses for the upstream part and for the revision (dpkg's verrevcmp)."""
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i] if i < len(a) else "")
            bc = _order(b[j] if j < len(b) else "")
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and j < len(b) and a[i].isdigit() and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return -1 if first_diff < 0 else 1
    return 0


def _split_dpkg(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, _, rest = v.partition(":")
        if e.isdigit():
            epoch, v = int(e), rest
    up, sep, rev = v.rpartition("-")
    if not sep:
        up, rev = v, ""
    return epoch, up, rev


def dpkg(a: str, b: str) -> int:
    ea, ua, ra = _split_dpkg(a)
    eb, ub, rb = _split_dpkg(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _verrevcmp(ua, ub) or _verrevcmp(ra, rb)


# ------------------------------------------------------------------------------------------------------------- generic
_PRE = {"a", "alpha", "b", "beta", "rc", "pre", "preview", "dev", "snapshot", "nightly", "m", "milestone", "canary"}
_TOK = re.compile(r"\d+|[a-z]+")


def _tokens(v: str) -> list:
    v = v.strip().lower()
    v = re.sub(r"^(v|ver|version)[\s.]*(?=\d)", "", v)
    v = v.split("+", 1)[0] if re.search(r"\d\+[a-z0-9]", v) and "." in v else v          # build metadata ("1.2.3+build5") does not take part in the ordering
    return [int(t) if t.isdigit() else t for t in _TOK.findall(v)]


def _cmp_tok(x, y) -> int:
    xn, yn = isinstance(x, int), isinstance(y, int)
    if xn and yn:
        return (x > y) - (x < y)
    if xn:                                                      # a number beats a word in the same place: 1.0.1 is newer than 1.0a
        return 1
    if yn:
        return -1
    return (x > y) - (x < y)


def generic(a: str, b: str) -> int:
    ta, tb = _tokens(a), _tokens(b)
    for x, y in zip(ta, tb):
        c = _cmp_tok(x, y)
        if c:
            if not isinstance(x, int) and not isinstance(y, int):
                px, py = x in _PRE, y in _PRE
                if px != py:                                    # 1.0-rc1 comes before 1.0-p1
                    return -1 if px else 1
            return c
    if len(ta) == len(tb):
        return 0
    longer, sign = (ta, 1) if len(ta) > len(tb) else (tb, -1)
    nxt = longer[min(len(ta), len(tb))]
    if isinstance(nxt, str) and nxt in _PRE:                    # "1.0" is newer than "1.0-rc1", so the longer one is the older one
        return -sign
    if isinstance(nxt, int) and nxt == 0 and all(t == 0 for t in longer[min(len(ta), len(tb)):] if isinstance(t, int)) and all(isinstance(t, int) for t in longer[min(len(ta), len(tb)):]):
        return 0                                                # 1.0 and 1.0.0 are the same release
    return sign


# --------------------------------------------------------------------------------------------------------------- builds
def _nums(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:6])


def build(a: str, b: str) -> int:
    x, y = _nums(a), _nums(b)
    n = max(len(x), len(y))
    x, y = x + (0,) * (n - len(x)), y + (0,) * (n - len(y))
    return (x > y) - (x < y)


KINDS = {"dpkg": dpkg, "generic": generic, "build": build}


def compare(kind: str, a: str, b: str) -> int:
    return KINDS.get(kind, generic)(str(a), str(b))


def in_range(kind: str, v: str, rng: dict) -> bool:
    """rng may hold si (start, included), se (start, excluded), ei (end, included), ee (end, excluded). Anything missing is open."""
    c = lambda x: compare(kind, v, x)
    if rng.get("si") not in (None, "") and c(rng["si"]) < 0:
        return False
    if rng.get("se") not in (None, "") and c(rng["se"]) <= 0:
        return False
    if rng.get("ei") not in (None, "") and c(rng["ei"]) > 0:
        return False
    if rng.get("ee") not in (None, "") and c(rng["ee"]) >= 0:
        return False
    return True
