"""Is this computer healthy enough to be let into VMOS? The rules, in one place, as plain functions.

Input: what the check-in agent on the computer said (already cleaned), what VMOS knows about the weaknesses in it (from the Security page's lists: which weaknesses are being used in attacks
right now), the settings, and when each lesser problem was first seen. Output: the problems found, each either

  severe   seclude at once: a weakness that is being used in attacks right now and has a fix the computer has not installed, or a virus or other malware that is still active
  warn     tell the administrator and the computer, and give it `grace_days` to fix it; seclude if it is still there then

A computer that fixes everything is let back in by itself (unless an administrator secluded it by hand). Nothing here touches the network: health.py does that with the result.
"""
from __future__ import annotations

DAY = 86400
DEFAULTS = {"auto": True, "grace_days": 7, "silent_days": 7, "require_av": True, "require_fw": False, "av_max_age_days": 7}
LIMITS = {"grace_days": (1, 30), "silent_days": (1, 60), "av_max_age_days": (1, 60)}
LEVELS = {"ok": 0, "warn": 1, "severe": 2}


def clean_settings(raw: dict | None, base: dict | None = None) -> dict:
    """The settings as they will be kept. Anything not given stays as it was; anything out of range is a plain-words error."""
    out = dict(DEFAULTS, **(base or {}))
    raw = raw or {}
    for k in ("auto", "require_av", "require_fw"):
        if k in raw:
            if not isinstance(raw[k], bool):
                raise ValueError("A switch must be on or off.")
            out[k] = raw[k]
    for k, (lo, hi) in LIMITS.items():
        if k in raw:
            v = raw[k]
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                raise ValueError(f"The number of days must be between {lo} and {hi}.")
            out[k] = v
    return out


def _f(fid, level, text, fix, escalates=True, cves=None):
    d = {"id": fid, "level": level, "text": text, "fix": fix, "escalates": escalates}
    if cves:
        d["cves"] = cves
    return d


def findings(health: dict, exposure: dict, pol: dict, now: float) -> list[dict]:
    """The problems with one computer. health: what the agent reported about protection ({av, fw, os_pending...}); exposure: what the Security page's lists say about its software
    ({exploited: [cve], exploited_pending: [cve], critical: n, important: n, security_pending: n, reboot_for_security: bool})."""
    out: list[dict] = []
    av = health.get("av") if isinstance(health.get("av"), dict) else {}
    ex = exposure or {}
    if ex.get("exploited"):
        c = sorted(ex["exploited"])
        out.append(_f("exploited", "severe", f"A weakness that is being used in attacks right now is not fixed here ({', '.join(c[:3])}{' and more' if len(c) > 3 else ''}).",
                      "Install the waiting updates.", cves=c[:20]))
    if av.get("threats"):
        names = [str(n) for n in (av.get("threat_names") or [])[:3] if n]
        out.append(_f("malware", "severe", "The antivirus found a virus or other malware that is still active" + (f" ({', '.join(names)})." if names else "."), "Remove it with a full scan."))
    if pol.get("require_av") and "present" in av and av["present"] is not None:          # None: not something this kind of computer has (a Linux server), so it is not asked for
        if not av.get("present") or av.get("realtime") is False:
            out.append(_f("av-off", "warn", "No antivirus is switched on." if not av.get("present") else "The antivirus's live protection is off.", "Switch the antivirus on."))
        else:
            age = av.get("sig_age_days")
            if isinstance(age, int) and age > int(pol.get("av_max_age_days", 7)):
                out.append(_f("av-old", "warn", f"The antivirus has not updated its virus list for {age} days.", "Update the antivirus."))
    if pol.get("require_fw") and (health.get("fw") or {}).get("enabled") is False:
        out.append(_f("fw-off", "warn", "The computer's own firewall is switched off.", "Switch the firewall on."))
    if ex.get("critical"):
        out.append(_f("updates-critical", "warn", f"{ex['critical']} critical security update{'s' if ex['critical'] != 1 else ''} not installed.", "Install the waiting updates."))
    elif ex.get("important"):
        out.append(_f("updates-important", "warn", f"{ex['important']} important security update{'s' if ex['important'] != 1 else ''} not installed.", "Install the waiting updates."))
    elif ex.get("security_pending"):
        out.append(_f("updates-security", "warn", f"{ex['security_pending']} security update{'s' if ex['security_pending'] != 1 else ''} not installed.", "Install the waiting updates."))
    if ex.get("reboot_for_security"):
        out.append(_f("restart", "warn", "A restart is needed to finish installing security updates.", "Restart the computer."))
    return out


def silent(last_seen: float, pol: dict, now: float) -> dict | None:
    """A computer that has not checked in for a while: its health is not known. It is shown, but not cut off for it (a computer that is switched off reaches nothing anyway)."""
    if last_seen and now - last_seen > int(pol.get("silent_days", 7)) * DAY:
        return _f("silent", "warn", f"Has not checked in for {int((now - last_seen) // DAY)} days, so its health is not known.", "Switch the computer on and connect it to the network.", escalates=False)
    return None


def decide(found: list[dict], warn_since: dict, pol: dict, now: float) -> dict:
    """Turns the problems into a verdict. warn_since is {problem id: when it was first seen}: kept, and added to, so that a lesser problem's time runs from when it was first seen.
    Returns {level, findings (each with `due` for a lesser problem), warn_since, due (the earliest deadline, 0 for none), secluded (should it be cut off now), why (the reasons it should be)}."""
    grace = int(pol.get("grace_days", 7)) * DAY
    ws = {k: v for k, v in (warn_since or {}).items() if k in {f["id"] for f in found if f["level"] == "warn"}}
    level, due, why = "ok", 0.0, []
    for f in found:
        if f["level"] == "severe":
            level = "severe"
            why.append(f["text"])
            continue
        ws.setdefault(f["id"], now)
        f["due"] = ws[f["id"]] + grace
        if f["escalates"]:
            due = f["due"] if not due else min(due, f["due"])
            if now >= f["due"]:
                why.append(f["text"].rstrip(".") + f", and it was not fixed within {pol.get('grace_days', 7)} days.")
        if level == "ok":
            level = "warn"
    return {"level": level, "findings": found, "warn_since": ws, "due": due, "secluded": bool(why), "why": why}
