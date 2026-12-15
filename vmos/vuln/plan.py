"""What a patch run would do on one machine, and how to tell afterwards whether it worked.

Nothing here touches a machine. A plan is built from the machine's own report and the findings matched against it; the check afterwards compares
the findings before and after (matched by CVE and by the name of the software, because the version is exactly what a patch changes).
"""
from __future__ import annotations

import re

from . import inventory as I

KERNEL_SRC = re.compile(r"^linux(?:-|\Z)")


def is_kernel(f: dict) -> bool:
    return f["item"]["k"] == "deb" and bool(KERNEL_SRC.match(f["item"]["n"]))


def can_automate(f: dict) -> bool:
    return (f["how"] == "apt" and bool(f["pkgs"])) or (f["how"] == "windows-update" and bool(f["kb"]))


def build(report: dict, findings: list[dict], cves=None, skip=lambda f: False, held=frozenset()) -> dict:
    """findings: the machine's open findings. cves: limit to these (None = everything that can be fixed). skip(f): True for what is being ignored. held: KB numbers the
    administrator rejected: a weakness whose fix is one of them is listed as held back, and is not installed."""
    want = set(cves) if cves is not None else None
    debs, kbs, items, manual, nofix, kept = set(), set(), [], [], [], []
    for f in findings:
        if (want is not None and f["cve"] not in want) or skip(f):
            continue
        row = {"cve": f["cve"], "name": f["item"]["n"], "have": f["item"]["v"], "fixed": f["fixed"], "how": f["how"], "kb": f["kb"], "pkgs": f["pkgs"]}
        if can_automate(f) and f["how"] == "windows-update" and f["kb"] in held:
            kept.append(row)                                          # the administrator rejected the update that fixes this
        elif can_automate(f):
            if f["how"] == "apt":
                debs.update(f["pkgs"])
            else:
                kbs.add(f["kb"])
            items.append(row)
        elif not f["fixed"]:
            nofix.append(row)                                         # nobody has published a fix yet
        else:
            manual.append(row)                                        # there is a fix, but it has to be installed by hand (a program, not an operating-system update)
    fam = report["os"]["family"]
    if fam == "windows":
        debs = set()
    else:
        kbs = set()
    kernel = any(is_kernel(f) for f in findings if (want is None or f["cve"] in want) and not skip(f) and can_automate(f))
    return {"debs": sorted(debs), "kbs": sorted(kbs), "items": items, "manual": manual, "nofix": nofix, "held": kept if fam == "windows" else [], "family": fam, "restart_advised": kernel or fam == "windows" or bool(report.get("reboot_required")),
            "empty": not (debs or kbs)}


def _after_version(name: str, after_report: dict, item_kind: str) -> str:
    if item_kind == "os":
        o = after_report["os"]
        return f"10.0.{o['build']}.{o['ubr']}"
    best = ""
    for it in after_report["items"]:
        if it["k"] == "deb" and it.get("s") == name and not it.get("i"):
            best = it.get("sv", it["v"])
        elif it["k"] != "deb" and it["n"] == name and not best:
            best = it["v"]
    return best


def verify(before: list[dict], after: list[dict], after_report: dict, plan: dict, patch_ok: bool = True, patch_error: str = "") -> list[dict]:
    """One row for every weakness the patch was meant to remove: fixed, fixed but waiting for a restart, or still there (and why)."""
    still = {(f["cve"], f["item"]["n"]): f for f in after}
    kernel = after_report.get("kernel") or {}
    owes_restart = bool(after_report.get("reboot_required")) or bool(kernel.get("newest") and kernel.get("running") and kernel["newest"] != kernel["running"])
    planned = {r["cve"] for r in plan.get("items", [])}
    out = []
    for f in before:
        if f["cve"] not in planned or not can_automate(f):
            continue
        k = (f["cve"], f["item"]["n"])
        v_after = _after_version(f["item"]["n"], after_report, f["item"]["k"])
        row = {"cve": f["cve"], "name": f["item"]["n"], "before": f["item"]["v"], "after": v_after, "fixed": f["fixed"]}
        if k not in still:
            row.update(status="fixed", why="")
        elif owes_restart and (is_kernel(f) or f["item"]["k"] == "os"):                # only a kernel or Windows itself waits for a restart; a program still below the fixed version was simply not fixed
            row.update(status="restart", why="The update is installed. It takes effect after the machine restarts.")
        elif v_after and v_after != f["item"]["v"]:
            row.update(status="partial", why="Updated, but the version now installed is still older than the fix.")
        else:
            row.update(status="still", why=patch_error or ("The update was not installed." if not patch_ok else "The update ran, but the software is still at the same version. The fix is probably not in this machine's software sources yet. Try again in a day, or check that its update sources are the usual ones."))
        out.append(row)
    return out


def tally(rows: list[dict]) -> dict:
    n = {"fixed": 0, "restart": 0, "partial": 0, "still": 0}
    for r in rows:
        n[r["status"]] = n.get(r["status"], 0) + 1
    return n


def label(f: dict) -> str:
    """How a piece of software is named to the person: the packages it was built into, or just its name."""
    pk = f.get("pkgs") or []
    return f["item"]["n"] if not pk or pk == [f["item"]["n"]] else f"{f['item']['n']} ({', '.join(pk[:3])}{'…' if len(pk) > 3 else ''})"


__all__ = ["build", "verify", "tally", "label", "can_automate", "is_kernel", "I"]
