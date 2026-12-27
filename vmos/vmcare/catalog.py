"""The catalogue of VM health conditions.

Each condition is something that can be seen from OUTSIDE the machine and that an administrator would want to know about, with a plain-language
recommended fix. `autofix` names the agentless action a later slice may take on its own (always after a restore point, in a maintenance window,
and only when it cannot harm the machine); "" means alert-and-recommend only. `osk` limits a condition to one OS where it is OS-specific.

Severity ranks: "critical" (acting now avoids data loss or a machine staying down), "high" (should be handled soon), "medium" (worth knowing),
"info". The engine may raise a condition's base severity for how bad the particular case is (e.g. a crash loop over a single crash).
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Condition:
    id: str
    osk: str          # "both", "linux" or "windows"
    severity: str
    title: str        # what the administrator sees
    why: str          # one line: what it means / why it matters
    fix: str          # the best-practice manual fix, in plain words
    autofix: str      # the agentless auto-repair action a later slice can run on its own, or "" for recommend-only
    outside: bool     # True if that auto-fix needs nothing inside the guest (host / hypervisor / offline-disk / firewall); False if it needs an in-guest step


_C = [
    Condition("crashed", "both", "high",
              "The machine shut down on its own",
              "It stopped without being asked to - a crash, a kernel panic, or the host running out of memory for it.",
              "Open the machine and look at what it was doing before it stopped. If a recent change caused it, roll back to a restore point from before the change, then start it again.",
              "restart", True),
    Condition("crash_loop", "both", "critical",
              "The machine keeps crashing",
              "It has stopped on its own several times in a short while, so simply starting it again is unlikely to hold.",
              "Do not keep restarting it. Roll back to the last restore point from before the crashes began; if that does not hold, check the machine's disk and the amount of memory it is given.",
              "rollback", True),
    Condition("wont_boot", "both", "high",
              "The machine will not start",
              "It was asked to start but did not reach a running state - often a boot-order or boot-device problem after a disk change.",
              "Check the machine's boot order and that its disk is attached. If it followed a disk-type change, the boot device may need putting back; a restore point from before the change is the safe way back.",
              "fix-boot", True),
    Condition("low_memory", "both", "medium",
              "The machine is out of memory",
              "It is using virtually all the memory it was given, so it will be slow and programs inside it may be killed.",
              "Give the machine more memory in its settings, or find the program inside it that is using it all.",
              "raise-memory", True),
    Condition("host_memory_pressure", "both", "medium",
              "The server is low on memory for this machine",
              "The host cannot comfortably give this machine all the memory it is set to use while other machines are awake.",
              "Lower this machine's memory, or shut down a machine that is awake and not in use. Several large machines awake at once is the usual cause.",
              "", True),
    Condition("disk_nearly_full", "both", "high",
              "The machine's disk is nearly full",
              "Little free space is left on the machine's disk. A full disk stops Windows updating and can corrupt files or stop the machine booting.",
              "Clear space inside the machine (temporary files, old logs, the recycle bin), or grow the machine's disk.",
              "grow-disk", True),
    Condition("missing_critical_patches", "both", "high",
              "The machine is missing security patches that are being exploited",
              "The vulnerability check found fixes the machine does not have for weaknesses that attackers are actively using.",
              "Patch this machine from the SmartSecurity page. For Windows, open it and let Windows Update run.",
              "patch", True),
    Condition("security_behaviour", "both", "critical",
              "SmartSecurity has flagged this machine",
              "The behaviour engine saw something on this machine that looks like a compromise (and may already have cut it off).",
              "Open SmartSecurity and look at the alert for this machine before letting it back on the network.",
              "", True),
    Condition("clock_drift", "windows", "high",
              "The machine's clock is wrong",
              "The machine's time is far enough off that domain sign-in (Kerberos) and Group Policy will fail.",
              "On a domain machine, re-register the time service and point it at the domain controller, then restart to clear any cached failure. (This is the W32Time fix.)",
              "fix-time", False),
    Condition("services_stopped", "windows", "high",
              "A service the machine needs has stopped",
              "A Windows service that domain membership or health depends on (such as the time service, Netlogon or the Group Policy client) is not running.",
              "Start the service inside Windows and set it to start automatically. If it was removed by over-tight hardening, re-register it.",
              "restart-service", False),
]

CONDITIONS = {c.id: c for c in _C}


def condition(cid: str) -> Condition:
    return CONDITIONS[cid]
