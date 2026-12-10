"""What a machine says is installed on it.

The report comes from a program running INSIDE the machine, so it is treated as hostile: shape, sizes and characters are checked here
before anything is stored, shown or put into a request. An item that does not pass is dropped (and counted), never repaired.
"""
from __future__ import annotations

import hashlib
import re
import time

MAX_ITEMS = 8000
MAX_PENDING = 300
MAX_CVES_PER_UPDATE = 200
KINDS = {"deb", "rpm", "win", "dotnet", "dotnetfx", "feature", "app"}
FAMILIES = {"linux", "windows"}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}\Z")
KB_RE = re.compile(r"^\d{6,8}\Z")
DEB_NAME = re.compile(r"^[a-z0-9][a-z0-9+.\-]{0,99}\Z")
VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~:_\- ]{0,79}\Z")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._\-]{0,29}\Z")
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f  ‪-‮⁦-⁩]")


def text(x, n=160) -> str:
    """Printable text of at most n characters: control and direction-changing characters are removed, runs of spaces collapse."""
    if not isinstance(x, str):
        return ""
    return re.sub(r"\s+", " ", _CTRL.sub(" ", x)).strip()[:n]


def _int(x, lo=0, hi=2 ** 31) -> int:
    return x if isinstance(x, int) and not isinstance(x, bool) and lo <= x <= hi else 0


def _item(raw) -> dict | None:
    if not isinstance(raw, dict):
        return None
    k, n, v = raw.get("k"), text(raw.get("n")), text(raw.get("v"), 80)
    if k not in KINDS or not n or not VER_RE.match(v):
        return None
    out = {"k": k, "n": n, "v": v}
    if k in ("deb", "rpm"):
        if k == "deb" and not DEB_NAME.match(n):
            return None
        s, sv = text(raw.get("s"), 100) or n, text(raw.get("sv"), 80) or v
        if k == "deb" and (not DEB_NAME.match(s) or not VER_RE.match(sv)):
            return None
        out.update(s=s, sv=sv)
    if raw.get("a"):
        out["a"] = text(raw["a"], 20)
    if raw.get("p"):
        out["p"] = text(raw["p"], 100)
    if k == "dotnetfx":
        out["r"] = _int(raw.get("r"))
    if raw.get("i") and k in ("deb", "rpm"):
        out["i"] = 1                                   # installed but not the one running (an older kernel): kept for the list, never matched
    return out


def _update(raw) -> dict | None:
    if not isinstance(raw, dict):
        return None
    kb = str(raw.get("kb") or "").upper().removeprefix("KB")
    cves = [c for c in (raw.get("cves") or [])[:MAX_CVES_PER_UPDATE] if isinstance(c, str) and CVE_RE.match(c)]
    title = text(raw.get("title"), 200)
    if not title or (kb and not KB_RE.match(kb)):
        return None
    return {"kb": kb, "title": title, "cves": sorted(set(cves)), "sev": text(raw.get("sev"), 20), "reboot": bool(raw.get("reboot")), "size": _int(raw.get("size"), hi=2 ** 40)}


def clean_report(raw, now=None) -> dict:
    """Raises ValueError when the report is not a report at all. Individual bad entries are dropped and counted."""
    if not isinstance(raw, dict) or not isinstance(raw.get("os"), dict) or not isinstance(raw.get("items"), list):
        raise ValueError("The machine's report is not in the expected shape.")
    o = raw["os"]
    fam = o.get("family")
    if fam not in FAMILIES:
        raise ValueError("The machine's report does not say which kind of system it is.")
    osd = {"family": fam, "id": text(o.get("id"), 30).lower() if ID_RE.match(text(o.get("id"), 30).lower() or "!") else "", "name": text(o.get("name"), 120), "version": text(o.get("version"), 40),
           "codename": text(o.get("codename"), 30).lower(), "build": _int(o.get("build")), "ubr": _int(o.get("ubr")), "arch": text(o.get("arch"), 20), "edition": text(o.get("edition"), 60),
           "server": bool(o.get("server")), "core": bool(o.get("core")), "kernel": text(o.get("kernel"), 60)}
    items, dropped, seen = [], 0, set()
    for r in raw["items"][:MAX_ITEMS + 500]:
        it = _item(r)
        if it is None:
            dropped += 1
            continue
        key = (it["k"], it["n"], it["v"], it.get("a", ""))
        if key in seen:
            continue
        seen.add(key)
        items.append(it)
        if len(items) >= MAX_ITEMS:
            dropped += max(0, len(raw["items"]) - MAX_ITEMS)
            break
    items.sort(key=lambda i: (i["k"], i["n"].lower(), i["v"]))
    hot = sorted({str(h).upper().removeprefix("KB") for h in (raw.get("hotfixes") or [])[:2000] if isinstance(h, str) and KB_RE.match(str(h).upper().removeprefix("KB"))})
    pend = [u for u in (_update(x) for x in (raw.get("pending") or [])[:MAX_PENDING]) if u]
    reasons = [text(x, 80) for x in (raw.get("reboot_reasons") or [])[:10] if isinstance(x, str)]
    kern = raw.get("kernel") if isinstance(raw.get("kernel"), dict) else {}
    rep = {"at": float(now if now is not None else time.time()), "os": osd, "items": items, "hotfixes": hot, "pending": pend, "pending_known": bool(raw.get("pending_known")),
           "reboot_required": bool(raw.get("reboot_required")), "reboot_reasons": reasons, "dropped": dropped,
           "kernel": {"running": text(kern.get("running"), 60), "newest": text(kern.get("newest"), 60)},
           "agent": {"v": _int(raw.get("agent_v"), hi=1000), "os": fam},
           "source": "disk" if raw.get("source") == "disk" else "helper", "note": text(raw.get("note"), 200)}
    rep["fp"] = fingerprint(rep)
    return rep


def fingerprint(rep: dict) -> str:
    h = hashlib.sha256()
    for i in rep["items"]:
        h.update(f"{i['k']}|{i['n']}|{i['v']}\n".encode())
    h.update(("|".join(rep["hotfixes"]) + f"|{rep['os'].get('build')}.{rep['os'].get('ubr')}").encode())
    return h.hexdigest()[:16]


# ---------------------------------------------------------------------------------------------------------- the system itself
def osv_ecosystem(os_: dict) -> str | None:
    """The name OSV uses for this release of Ubuntu or Debian, or None for a system whose packages we cannot match."""
    if os_.get("family") != "linux":
        return None
    ver = os_.get("version", "")
    if os_.get("id") == "ubuntu":
        m = re.match(r"^(\d{2})\.(\d{2})\Z", ver)
        if not m:
            return None
        return f"Ubuntu:{ver}:LTS" if m.group(2) == "04" and int(m.group(1)) % 2 == 0 else f"Ubuntu:{ver}"
    if os_.get("id") == "debian":
        m = re.match(r"^(\d{1,2})", ver)
        return f"Debian:{m.group(1)}" if m else None
    return None


def os_label(os_: dict) -> str:
    return os_.get("name") or ("Windows" if os_.get("family") == "windows" else "Linux")


def os_item(os_: dict) -> dict:
    """The operating system as one more thing that can be vulnerable (used for Windows builds)."""
    ver = f"10.0.{os_.get('build', 0)}.{os_.get('ubr', 0)}" if os_.get("family") == "windows" else os_.get("version", "")
    return {"k": "os", "n": os_label(os_), "v": ver}


def item_key(it: dict) -> str:
    return f"{it['k']}|{it['n']}|{it['v']}"


def summary(rep: dict | None) -> dict:
    if not rep:
        return {"scanned": False}
    n = {}
    for i in rep["items"]:
        n[i["k"]] = n.get(i["k"], 0) + 1
    return {"scanned": True, "at": rep["at"], "os": os_label(rep["os"]), "family": rep["os"]["family"], "items": len(rep["items"]), "kinds": n, "reboot_required": rep["reboot_required"],
            "pending": len(rep["pending"]), "dropped": rep["dropped"], "agent_v": rep["agent"]["v"], "source": rep.get("source", "helper")}
