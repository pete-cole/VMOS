"""Room for another machine: how many machines may be awake at once.

Several machines can be awake together, as long as the server keeps enough for itself. Before a machine is turned on VMOS works out what is left, from what the
server really has right now (not from a fixed number):

  memory   what the server could still give (MemAvailable, which already counts the directory and database servers and everything else on it), minus the memory the
           machines that are awake have promised but not yet used (a machine asks for its memory little by little, so what it uses today is less than what it will),
           minus a reserve that the server always keeps for itself.
  CPU      the virtual processors of the awake machines may add up to at most two for every real core; and a server that is already busy (load per core, or the
           kernel's own memory-pressure reading) is not given more work until it has calmed down.

The first machine is never refused here (that is how VMOS has always worked); the rules begin with the second. Nothing is frozen or stopped behind anyone's back: when there
is no room, the person is told what to turn off. The numbers come from /proc and can be replaced (tests give their own).

mCores: every number above is kept in real virtual-processor units ("vCPUs"), which is what actually competes for the server's hardware threads and is what every
test and every other caller of this module already expects. Alongside that, this module also reports the same two numbers in a finer unit, "mCores" (see cpuquota.py
for what a machine does with them): MCORES_PER_VCPU of them make one vCPU, so a server that hands out two vCPUs per real core hands out MCORES_PER_VCPU times that
many mCores per core -- a 16-core server reports 64 of them. This is pure arithmetic on the vCPU numbers (nothing about admission is decided in mCores), so it
changes no behaviour: it only gives the Performance page, and a machine's own CPU share, a finer unit to speak in.
"""
import os

MIB = 1 << 20
GIB = 1 << 30
OVERHEAD_FIXED = 256 * MIB          # what QEMU itself holds beyond the guest's memory: video, device buffers, the disk server's cache
OVERHEAD_PCT = 0.05
MIN_RESERVE = int(1.5 * GIB)        # always left for the server itself (the web page, the vault, the firewall, the directory)
RESERVE_PCT = 0.12                  # or this share of its memory, if that is more
CPU_FACTOR = 2.0                    # virtual processors handed out per real core, at most
LOAD_LIMIT = 1.5                    # a busy server (one-minute load per core above this) gets no more machines until it calms down
PRESSURE_LIMIT = 20.0               # the kernel's memory-pressure reading (percent of the last 10 s that tasks waited for memory): above this the server is struggling
MCORES_PER_VCPU = 2                 # the finer unit mCores are reported in: half a vCPU each (a 16-core server's 32 vCPUs become 64 mCores)


def need_bytes(mem_mb) -> int:
    """What a machine given `mem_mb` of memory takes from the server once it has been running for a while."""
    m = int(mem_mb) * MIB
    return int(m * (1 + OVERHEAD_PCT)) + OVERHEAD_FIXED


def reserve_bytes(total) -> int:
    return max(MIN_RESERVE, int(total * RESERVE_PCT))


def _meminfo():
    try:
        m = {l.split(":")[0]: int(l.split()[1]) * 1024 for l in open("/proc/meminfo")}
        return m.get("MemTotal", 0), m.get("MemAvailable", 0)
    except (OSError, ValueError, IndexError):
        return 0, 0


def _load1():
    try:
        return os.getloadavg()[0]
    except (OSError, AttributeError):
        return 0.0


def _pressure():
    """The kernel's "some" memory pressure, average over 10 s (percent), or 0 where the kernel does not say."""
    try:
        for line in open("/proc/pressure/memory"):
            if line.startswith("some"):
                return float(dict(kv.split("=") for kv in line.split()[1:]).get("avg10", 0))
    except (OSError, ValueError):
        pass
    return 0.0


def rss_bytes(pid) -> int:
    """What a process holds in memory right now (0 when it cannot be read)."""
    if not pid:
        return 0
    try:
        for line in open(f"/proc/{int(pid)}/status"):
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def _gb(n) -> str:
    return f"{n / GIB:.1f} GB"


def measure(awake, probe=None) -> dict:
    """The numbers: what the server has, what the awake machines have taken and promised, what is left.
    awake: [{vid, name, mem (MB), cpus, pid}]. probe: replacements for what is read from the server ({"meminfo": (total, available), "load": x, "cores": n, "pressure": x, "rss": {pid: bytes}})."""
    probe = probe or {}
    total, avail = probe.get("meminfo") or _meminfo()
    cores = int(probe.get("cores") or os.cpu_count() or 1)
    load = float(probe["load"]) if "load" in probe else _load1()
    pressure = float(probe["pressure"]) if "pressure" in probe else _pressure()
    rss = probe.get("rss")
    reserve = reserve_bytes(total)
    rows, promised, vcpus = [], 0, 0
    for m in awake:
        need = need_bytes(m["mem"])
        have = rss.get(m.get("pid"), 0) if rss is not None else rss_bytes(m.get("pid"))
        left = max(0, need - have)                                  # still to be asked for: it is not in MemAvailable's loss yet
        promised += left
        vcpus += int(m["cpus"])
        rows.append({"vid": m["vid"], "name": m["name"], "mem": int(m["mem"]), "cpus": int(m["cpus"]), "need": need, "used": min(have, need)})
    free = max(0, avail - promised - reserve)
    limit = int(cores * CPU_FACTOR)
    mcore_limit = limit * MCORES_PER_VCPU
    mcores = vcpus * MCORES_PER_VCPU
    return {"mem_total": total, "mem_available": avail, "reserve": reserve, "promised": promised, "mem_free": free,
            "cores": cores, "vcpus": vcpus, "vcpu_limit": limit, "vcpu_free": max(0, limit - vcpus),
            "mcore_limit": mcore_limit, "mcores": mcores, "mcore_free": max(0, mcore_limit - mcores),
            "load": round(load, 2), "load_per_core": round(load / cores, 2), "pressure": round(pressure, 1), "machines": rows}


def check(awake, mem_mb, cpus, name="the machine", probe=None) -> dict:
    """Is there room to turn on one more machine? {"ok": bool, "why": plain words when not, "numbers": measure()}."""
    n = measure(awake, probe)
    if not awake:
        return {"ok": True, "why": "", "numbers": n}                # the first machine: as it always was
    need = need_bytes(mem_mb)
    names = ", ".join(f"“{m['name']}” ({m['mem'] / 1024:.1f} GB)" for m in awake)
    turn_off = f" Turn one of the machines that are on off first: {names}."
    if n["pressure"] >= PRESSURE_LIMIT:
        return {"ok": False, "numbers": n, "why": f"The server is short of memory right now (it is waiting for memory {n['pressure']:.0f}% of the time), so “{name}” was not turned on." + turn_off}
    if need > n["mem_free"]:
        return {"ok": False, "numbers": n, "why": (f"There is not enough memory to turn on “{name}” as well: it needs about {_gb(need)} and the server has {_gb(n['mem_free'])} to spare "
                                                  f"after keeping {_gb(n['reserve'])} for itself and for what the machines that are on will still ask for.") + turn_off}
    if n["vcpus"] + int(cpus) > n["vcpu_limit"]:
        return {"ok": False, "numbers": n, "why": (f"There are not enough processors to turn on “{name}” as well: it has {int(cpus)}, the machines that are on have {n['vcpus']}, "
                                                  f"and this server ({n['cores']} cores) gives out at most {n['vcpu_limit']}.") + turn_off}
    if n["load_per_core"] > LOAD_LIMIT:
        return {"ok": False, "numbers": n, "why": f"The server is very busy right now (load {n['load']:.1f} on {n['cores']} cores), so “{name}” was not turned on. Try again in a minute, or turn off a machine that is on."}
    return {"ok": True, "why": "", "numbers": n}


def status(awake, enabled, available=True, probe=None) -> dict:
    """What the System page shows: the numbers, and how big a machine would still fit."""
    n = measure(awake, probe)
    room_mb = max(0, int((n["mem_free"] - OVERHEAD_FIXED) / (1 + OVERHEAD_PCT)) // MIB)
    committed = sum(m["need"] for m in n["machines"])
    small = check(awake, 256, 1, "another machine", probe)                    # would even a very small machine be turned on right now?
    return {"enabled": bool(enabled), "available": bool(available), **n, "room_mb": room_mb, "room_cpus": n["vcpu_free"], "room_mcores": n["mcore_free"], "awake": len(awake),
            "committed": committed, "blocked": "" if small["ok"] else small["why"]}
