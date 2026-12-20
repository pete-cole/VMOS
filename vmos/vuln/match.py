"""Which vulnerabilities touch what is installed on a machine.

Four kinds of rule are stored by the feeds (see sources/):
  pkg     Debian/Ubuntu source package, from OSV: affected from/until a fixed version, compared the way dpkg does.
  cpe     "vendor:product" of ordinary software (NVD): version ranges, compared as plain version numbers.
  win     a Windows build (Microsoft): vulnerable while the build's update number is below the fixed one.
  dotnet  a .NET release line (Microsoft): vulnerable below the fixed runtime version.
The machine itself can also say what is missing (Windows Update's own list of waiting security updates), which is the most direct evidence there is.
"""
from __future__ import annotations

import re

from . import aliases as A, inventory as I, versions as V

IIS_RE = re.compile(r"\bIIS\b|Internet Information Services|\bW3SVC\b", re.I)


def pkg_hit(spec: dict, ver: str):
    """The version that fixes it ('' when none is known yet) if this installed version is affected, else None."""
    for v in spec.get("v") or []:
        if V.dpkg(ver, v) == 0:
            return spec.get("fixed", "")
    for r in spec.get("r") or []:
        rr = dict(r)
        if rr.get("si") == "0":
            rr["si"] = ""
        if V.in_range("dpkg", ver, rr):
            return rr.get("ee") or ""
    return None


def cpe_hit(spec: dict, ver: str):
    if spec.get("any"):
        return ""
    if "v" in spec:
        return "" if V.generic(ver, spec["v"]) == 0 else None
    if V.in_range("generic", ver, spec):
        return spec.get("ee") or ""
    return None


CACHE_MAX = 200000                                                 # how many (package, version) results are kept


def _add(out, cve, item, src, fixed="", kb="", how="manual", pkgs=None):
    key = (cve, I.item_key(item))
    f = out.get(key)
    if f is None:
        f = out[key] = {"cve": cve, "item": item, "ikey": I.item_key(item), "fixed": "", "kb": "", "how": how, "srcs": [], "pkgs": []}
    if src not in f["srcs"]:
        f["srcs"].append(src)
    kind = item["k"]
    if fixed and (not f["fixed"] or V.compare("dpkg" if kind == "deb" else "build" if kind == "os" else "generic", fixed, f["fixed"]) > 0):
        f["fixed"] = fixed                                            # when two sources disagree the later fix is the one that satisfies both
    if kb and not f["kb"]:
        f["kb"] = kb
    for p in pkgs or []:
        if p not in f["pkgs"]:
            f["pkgs"].append(p)
    if how == "apt" or (how == "windows-update" and f["how"] != "apt"):
        f["how"] = how


def findings_for(db, report: dict, extra=(), cache=None) -> list[dict]:
    """Raw findings for one machine: {cve, item, ikey, fixed, kb, how, srcs, pkgs}. Nothing here needs the machine to be awake.
    cache: where what was worked out for one package at one version is kept (with the revision of its rules), so that a machine read again is only matched for the packages that
    changed or that got new advisories, and two machines with the same package at the same version share the work."""
    os_, out = report["os"], {}
    eco = I.osv_ecosystem(os_)
    groups: dict[tuple, dict] = {}
    for it in report["items"]:
        if it.get("i"):
            continue                                                  # installed but not in use (an older kernel): cannot be exploited until someone boots it
        k = it["k"]
        if k == "deb" and eco:
            g = groups.setdefault((it["s"], it["sv"]), {"k": "deb", "n": it["s"], "v": it["sv"], "pkgs": []})
            g["pkgs"].append(it["n"])
        elif k in ("win", "dotnet"):
            pair = A.cpe_of(it, extra)
            if pair:
                for cve, src, spec in db.rules("cpe", f"{pair[0]}:{pair[1]}"):
                    hit = cpe_hit(spec, it["v"])
                    if hit is not None:
                        _add(out, cve, it, src, fixed=hit, how="manual")
            if k == "dotnet":
                mm = re.match(r"^(\d+\.\d+)", it["v"])
                if mm:
                    for cve, src, spec in db.rules("dotnet", mm.group(1)):
                        if spec.get("fixed") and V.generic(it["v"], spec["fixed"]) < 0:
                            _add(out, cve, it, src, fixed=spec["fixed"], how="manual")
    for (name, ver), g in groups.items():
        key = f"{eco}|{name}"
        rev = db.key_rev("pkg", key) if cache is not None else None
        hit = cache.get((key, ver)) if cache is not None else None
        if hit is not None and hit[0] == rev:
            found = hit[1]
        else:
            found = []
            for cve, src, spec in db.rules("pkg", key):
                fixed = pkg_hit(spec, ver)
                if fixed is not None:
                    found.append((cve, src, fixed))
            if cache is not None:
                if len(cache) > CACHE_MAX:
                    cache.clear()
                cache[(key, ver)] = (rev, found)
        for cve, src, fixed in found:
            _add(out, cve, g, src, fixed=fixed, how="apt" if fixed else "none", pkgs=sorted(g["pkgs"]))
    if os_["family"] == "windows" and os_["build"]:
        osit = I.os_item(os_)
        for cve, src, spec in db.rules("win", f"{os_['build']}|{'server' if os_['server'] else 'client'}"):
            if os_["ubr"] < spec.get("fix", 0):
                _add(out, cve, osit, src, fixed=f"10.0.{os_['build']}.{spec['fix']}", kb=spec.get("kb", ""), how="windows-update")
        for u in report["pending"]:                                   # Windows' own list of what it has not installed yet
            for cve in u["cves"]:
                _add(out, cve, osit, "wu", kb=u["kb"], how="windows-update")
        if report["pending_known"]:                                   # Windows Update only installs what it is offering: use the update it really has, not only the number Microsoft's bulletin names
            for f in out.values():
                if f["item"]["k"] != "os" or f["how"] != "windows-update":
                    continue
                offered = sorted(u["kb"] for u in report["pending"] if u["kb"] == f["kb"] or f["cve"] in u["cves"])
                if offered:
                    f["kb"] = f["kb"] if f["kb"] in offered else offered[0]
                else:
                    f["how"] = "manual"
                    f["note"] = ("Windows Update is not offering " + (f"KB{f['kb']}" if f["kb"] else "the fix") + " to this machine yet. Open Windows Update and choose “Check for updates”, "
                                 "or install it from the Microsoft Update Catalog.")
    return sorted(out.values(), key=lambda f: (f["cve"], f["ikey"]))


def tag_components(findings: list[dict], cves, report: dict):
    """Say which part of Windows a finding is about when the advisory says so (IIS, for example) and the machine has that part installed.
    cves is the advisories' descriptions, or a function that fetches them: it is only called for a machine that has such a part."""
    has_iis = any(i["k"] == "feature" and IIS_RE.search(i["n"]) for i in report["items"])
    if callable(cves):
        cves = cves() if has_iis else {}
    for f in findings:
        f["component"] = ""
        c = cves.get(f["cve"]) or {}
        if has_iis and f["item"]["k"] == "os" and IIS_RE.search(c.get("title", "") + " " + c.get("summary", "")):
            f["component"] = "IIS"
    return findings
