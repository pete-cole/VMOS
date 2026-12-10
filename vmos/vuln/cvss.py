"""CVSS 3.x base score from a vector string (some feeds give only the vector), and the words we use for severities."""
from __future__ import annotations

import math
import re

_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44}, "UI": {"N": 0.85, "R": 0.62}, "CIA": {"H": 0.56, "L": 0.22, "N": 0.0}}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_V3 = re.compile(r"^CVSS:3\.[01]/((?:[A-Z]{1,3}:[A-Z]/?)+)\Z")


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def score3(vector: str) -> float | None:
    m = _V3.match((vector or "").strip())
    if not m:
        return None
    try:
        v = dict(p.split(":") for p in m.group(1).rstrip("/").split("/"))
        s = v["S"]
        iss = 1 - (1 - _W["CIA"][v["C"]]) * (1 - _W["CIA"][v["I"]]) * (1 - _W["CIA"][v["A"]])
        imp = 6.42 * iss if s == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        ex = 8.22 * _W["AV"][v["AV"]] * _W["AC"][v["AC"]] * _PR[s][v["PR"]] * _W["UI"][v["UI"]]
    except (KeyError, ValueError):
        return None
    if imp <= 0:
        return 0.0
    return _roundup(min(imp + ex, 10)) if s == "U" else _roundup(min(1.08 * (imp + ex), 10))


def severity(score) -> str:
    """critical, high, medium, low or unknown: the usual CVSS bands."""
    try:
        x = float(score)
    except (TypeError, ValueError):
        return "unknown"
    return "critical" if x >= 9 else "high" if x >= 7 else "medium" if x >= 4 else "low" if x > 0 else "unknown"


_WORDS = {"critical": "critical", "important": "high", "high": "high", "moderate": "medium", "medium": "medium", "low": "low", "negligible": "low", "minor": "low", "unknown": "unknown", "": "unknown"}


def word(s) -> str:
    return _WORDS.get(str(s or "").strip().lower(), "unknown")


RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
