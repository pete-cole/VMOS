"""The evaluator: one machine's agentless observations -> the alerts that should be raised.

Pure and side-effect free, so it is tested on made-up observations without a real machine. The collector (a later slice) fills an `obs` dict
from the live agentless sources and hands it here; the alert surface, the page and the auto-repair actions all build on what this returns.

The `obs` contract (every key optional; a condition is only judged when the data it needs is present, so a missing signal never raises a false
alert):
    os                 "linux" | "windows" | "" (unknown)
    state              "running" | "stopped" | "crashed" | "wontboot" | ...   (the hypervisor's view)
    recent_crashes     int   - unexpected exits in the recent window
    mem_used, mem_alloc  bytes - what the guest is using vs what it was given
    host_can_give      bool  - the host can currently give this machine its full memory
    disk_free_pct      0..100 - free space on the machine's disk (from the offline disk read), or absent
    patches            {"exploited": int, "critical": int}   - from the vulnerability scan
    security           {"flagged": bool, "quarantined": bool} - from SmartSecurity
    clock_skew_sec     number - how far the machine's clock is off (Windows; from Kerberos failures), or absent
    stopped_services   [str] - needed Windows services seen stopped, or absent
"""
from dataclasses import dataclass, asdict

from . import catalog

RANK = {"info": 0, "medium": 1, "high": 2, "critical": 3}

CRASH_LOOP = 3                 # unexpected exits in the window before "keeps crashing"
MEM_FULL = 0.95                # using this share of its memory -> out of memory
DISK_LOW = 8.0                 # free percent at or below this -> nearly full
DISK_CRITICAL = 3.0            # and this low -> raise to critical
SKEW_SEC = 300                 # clock this far off breaks Kerberos (5 minutes)


@dataclass(frozen=True)
class Alert:
    id: str
    title: str
    severity: str
    why: str
    detail: str          # the specifics of this case (numbers, names)
    fix: str             # the best-practice manual recommendation
    autofix: str         # the agentless auto-fix a later slice can run, or ""
    outside: bool        # whether that auto-fix needs nothing inside the guest
    osk: str

    def as_dict(self):
        return asdict(self)


def _worse(a, b):
    return a if RANK.get(a, 0) >= RANK.get(b, 0) else b


def evaluate(obs: dict) -> list:
    """Return the alerts for one machine, worst first. See the module docstring for the `obs` contract."""
    os_ = (obs.get("os") or "").lower()
    out = []

    def fire(cid, detail="", severity=None):
        c = catalog.CONDITIONS[cid]
        if c.osk != "both" and os_ and c.osk != os_:
            return                                                    # an OS-specific condition only when we know it is that OS
        if c.osk != "both" and not os_:
            return                                                    # never guess an OS-specific condition when the OS is unknown
        out.append(Alert(c.id, c.title, severity or c.severity, c.why, detail, c.fix, c.autofix, c.outside, c.osk))

    # --- liveness ---
    state = obs.get("state")
    crashes = int(obs.get("recent_crashes") or 0)
    if crashes >= CRASH_LOOP:
        fire("crash_loop", f"{crashes} unexpected stops in the recent window.")
    elif state == "crashed":
        fire("crashed", "The machine stopped without being asked to.")
    if state == "wontboot":
        fire("wont_boot", "The machine was started but did not reach a running state.")

    # --- memory ---
    used, alloc = obs.get("mem_used"), obs.get("mem_alloc")
    if used is not None and alloc:
        if used / alloc >= MEM_FULL:
            fire("low_memory", f"Using {used / 2**30:.1f} GB of its {alloc / 2**30:.1f} GB.")
    if obs.get("host_can_give") is False:
        fire("host_memory_pressure", "The host cannot currently spare this machine's full memory.")

    # --- disk ---
    free = obs.get("disk_free_pct")
    if free is not None:
        if free <= DISK_CRITICAL:
            fire("disk_nearly_full", f"{free:.0f}% free on the machine's disk.", severity="critical")
        elif free <= DISK_LOW:
            fire("disk_nearly_full", f"{free:.0f}% free on the machine's disk.")

    # --- patches ---
    p = obs.get("patches") or {}
    exploited, crit = int(p.get("exploited") or 0), int(p.get("critical") or 0)
    if exploited:
        fire("missing_critical_patches", f"{exploited} weakness(es) being actively exploited are unpatched.", severity="critical")
    elif crit:
        fire("missing_critical_patches", f"{crit} critical fix(es) are missing.")

    # --- security ---
    sec = obs.get("security") or {}
    if sec.get("quarantined"):
        fire("security_behaviour", "SmartSecurity has cut this machine off from the network.", severity="critical")
    elif sec.get("flagged"):
        fire("security_behaviour", "SmartSecurity flagged this machine's behaviour.", severity="high")   # a flag that has not cut the machine off yet is below a quarantine

    # --- Windows-specific ---
    skew = obs.get("clock_skew_sec")
    if skew is not None and abs(skew) >= SKEW_SEC:
        fire("clock_drift", f"The clock is about {abs(int(skew)) // 60} minute(s) off.")
    stopped = obs.get("stopped_services") or []
    if stopped:
        fire("services_stopped", "Stopped: " + ", ".join(sorted(stopped)[:6]) + ".")

    out.sort(key=lambda a: RANK.get(a.severity, 0), reverse=True)
    return out


def worst_severity(alerts) -> str:
    w = "info"
    for a in alerts:
        w = _worse(w, a.severity)
    return w
