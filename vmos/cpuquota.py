"""Turns a machine's mCore assignment (see capacity.py for what an mCore is) into a real, enforced CPU share, through a cgroup v2 child of this
service's own cgroup.

A machine's mCore number is a GUARANTEED FLOOR, never a hard ceiling: it sets the machine's own cgroup's cpu.weight (its share of CPU time
whenever something else on the server is also asking for it right now), and nothing here ever puts a cpu.max on a machine's own cgroup. A quiet
machine's slack goes straight to whoever else can use it, the same as an ordinary process's would, and a machine with real room to grow -- because
the rest of the server is quiet -- can burst past its own floor to use all of it. What stops that from starving the server itself under genuine
load is a single cpu.max on the shared parent cgroup every machine's own cgroup lives under (see reserve_host()), normally "max" (no cap at all)
and tightened only once the server is genuinely busy -- one write, not one per machine, and it never touches how the awake machines divide what
is left between themselves.

Needs cgroup v2, and this service's own cgroup delegated to it (systemd's Delegate=yes on vmos.service). Without that -- an older install not yet
updated, a non-systemd host, cgroup v1 -- every function here is a quiet no-op that returns a plain-words note instead of raising, the same way a
missing /dev/kvm leaves a machine in slow software emulation rather than refusing to start it at all (see runtime.kvm_problem). Nothing here is
exercised against a real, delegated cgroup v2 hierarchy outside a live server with the updated service file: tests/test_cpuquota.py checks the
arithmetic and the file-writing against a stand-in directory tree standing in for /sys/fs/cgroup, not a real kernel cgroup.
"""
from pathlib import Path

from .capacity import CPU_FACTOR, MCORES_PER_VCPU

MCORES_PER_CORE = int(CPU_FACTOR * MCORES_PER_VCPU)   # one real core's worth, in mCores (4, at the usual two vCPUs per core and two mCores per vCPU) -- always a whole number: cgroup weights and mCore counts are both whole units, even though CPU_FACTOR (vCPU threads per core) is stored as a float
WEIGHT_PER_MCORE = 25                             # cpu.weight per mCore: 4 mCores (one core's worth) lands exactly on cgroup v2's own default weight, 100
DEFAULT_PERIOD_US = 100_000                       # cgroup v2's own usual accounting window for cpu.max
RESERVE_MCORES = 2                                # held back for the server itself once it is genuinely busy (see ReservePolicy)
RESERVE_ON_AT = 0.75                              # load per core at or above which the reserve is put in place
RESERVE_OFF_AT = 0.65                             # and below which it is lifted again -- a gap below the first number, so one noisy reading cannot flip it back and forth

CGROUP_ROOT = Path("/sys/fs/cgroup")
VMS_SLICE = "vmos-vms"                            # the shared parent every machine's own cgroup lives under; reserve_host() caps this one, never a machine's own


def effective_mcpus(vm) -> int:
    """A machine's guaranteed mCore floor right now: its own `mcpus` if that has ever been set, else the full amount its vCPU thread count
    (`cpus`) already implies -- which is "no throttling at all", today's behaviour, unchanged, for every machine nobody has dialled down."""
    return int(vm.get("mcpus") or 0) or int(vm["cpus"]) * MCORES_PER_VCPU


def weight_for(mcpus) -> int:
    """The cgroup v2 cpu.weight for a machine given `mcpus` as its guaranteed floor: its share of CPU time whenever the server is contended,
    never a ceiling of its own. 1 is the lowest cgroup v2 allows, 10000 the highest."""
    return max(1, min(10000, round(float(mcpus) * WEIGHT_PER_MCORE)))


def quota_us(mcores, period_us=DEFAULT_PERIOD_US) -> int:
    """How many of `period_us` microseconds `mcores` worth of real CPU time comes to, for a cpu.max line. Used only for the shared parent's
    reserve cap (see reserve_host()) -- never for a machine's own cgroup, which never gets a hard ceiling."""
    return max(0, round(period_us * float(mcores) / MCORES_PER_CORE))


def _own_cgroup():
    """This process's own cgroup v2 path (e.g. "/system.slice/vmos.service"), read from /proc/self/cgroup, or None where cgroup v2 is not the
    hierarchy in use (an older kernel, or one still in cgroup v1 mode)."""
    try:
        for line in Path("/proc/self/cgroup").read_text().splitlines():
            parts = line.split(":", 2)
            if len(parts) == 3 and parts[0] == "0" and parts[1] == "":       # the unified (v2) hierarchy's own line always has an empty controller list
                return parts[2]
    except OSError:
        pass
    return None


def _enable_cpu(d: Path) -> None:
    """Make sure cgroup `d`'s children may use the cpu controller (cgroup v2 asks for that explicitly on the parent, not the child). Silently
    does nothing where `d` has no cgroup.subtree_control of its own to write -- a real cgroup always has one; a stand-in test directory may not,
    and there is nothing to enable on it either way."""
    sc = d / "cgroup.subtree_control"
    try:
        if "cpu" not in sc.read_text().split():
            sc.write_text("+cpu")
    except FileNotFoundError:
        pass


def _ensure_child(parent: Path, name: str):
    """Make sure `parent/name` exists as a cgroup `parent` can hand the cpu controller down into, and return its Path -- or a plain-words note
    (a str) if it could not be made."""
    try:
        _enable_cpu(parent)
        child = parent / name
        child.mkdir(exist_ok=True)
        return child
    except OSError as e:
        return f"Yado One could not use cgroups here ({e})."


def _own_cgroup_dir(root: Path, own):
    own = _own_cgroup() if own is None else own
    return (root / own.lstrip("/")) if own else None


def apply(vid, mcpus, pid, root: Path = CGROUP_ROOT, own=None):
    """Give the machine `vid` (QEMU's own pid `pid`) a CPU share worth `mcpus`: its own cgroup, with a weight set from it and no ceiling of its
    own. Best-effort -- never raises -- and returns a plain-words note instead of None where it could not (no cgroup v2, no delegation, the
    machine's cgroup went away under it). `own`: this service's own cgroup path, read fresh unless a test passes one in."""
    base = _own_cgroup_dir(root, own)
    if base is None or not base.is_dir():
        return "Yado One could not find its own cgroup (cgroup v2 may not be in use here), so this machine runs without a CPU share of its own."
    d = _ensure_child(base, VMS_SLICE)
    if isinstance(d, str):
        return d
    d = _ensure_child(d, vid)
    if isinstance(d, str):
        return d
    try:
        (d / "cpu.weight").write_text(str(weight_for(mcpus)))
        (d / "cgroup.procs").write_text(str(int(pid)))
        return None
    except OSError as e:
        return f"Yado One could not give this machine its own CPU share ({e}); it runs at its ordinary priority instead."


def release(vid, root: Path = CGROUP_ROOT, own=None):
    """Forget a machine's own cgroup once it is no longer awake. cgroup v2 only ever removes an empty, unpopulated one, so this is safe to call
    whether or not the machine's QEMU has actually exited yet."""
    base = _own_cgroup_dir(root, own)
    if base is None:
        return
    try:
        (base / VMS_SLICE / vid).rmdir()
    except OSError:
        pass                                      # still holds a (by-then-dead) pid, or was never made -- nothing to clean up either way


def reserve_host(on: bool, cores, root: Path = CGROUP_ROOT, own=None):
    """Cap what the awake machines may draw on together, to leave RESERVE_MCORES worth of `cores` real cores for the server itself, or lift that
    cap -- one write, on the shared parent, never on a machine's own cgroup (so how the awake machines divide what is left between themselves is
    untouched either way). Returns a plain-words note on failure, or None."""
    base = _own_cgroup_dir(root, own)
    if base is None:
        return "Yado One could not find its own cgroup, so it cannot reserve processor time for itself under heavy load."
    d = _ensure_child(base, VMS_SLICE)
    if isinstance(d, str):
        return d
    try:
        if on:
            mcores = max(1, int(cores) * MCORES_PER_CORE - RESERVE_MCORES)
            (d / "cpu.max").write_text(f"{quota_us(mcores)} {DEFAULT_PERIOD_US}")
        else:
            (d / "cpu.max").write_text(f"max {DEFAULT_PERIOD_US}")
        return None
    except OSError as e:
        return f"Yado One could not reserve processor time for itself under heavy load ({e})."


class ReservePolicy:
    """Whether the heavy-load reserve (reserve_host, above) should be in place right now, from a stream of load_per_core readings -- with a gap
    between the two thresholds (RESERVE_ON_AT, RESERVE_OFF_AT) so one noisy reading cannot flip it on and off again. Pure apart from its own `on`
    flag, so this is checked on its own, without a real cgroup, a real clock, or a real server behind it."""
    def __init__(self):
        self.on = False

    def update(self, load_per_core) -> bool:
        """Feed it one more reading. Returns whether `on` CHANGED just now, which is the caller's cue that reserve_host() needs calling again."""
        was = self.on
        if not self.on and load_per_core >= RESERVE_ON_AT:
            self.on = True
        elif self.on and load_per_core < RESERVE_OFF_AT:
            self.on = False
        return self.on != was
