"""What can be done with a server's drives, in the form both the root helper (which runs it) and the Storage page (which shows it first) need.

Standard library only, and no import from the rest of VMOS: the helper is installed on its own, with this file next to it as /usr/local/lib/vmos/storcmds.py.
Nothing here runs anything. A *step* is {"msg": plain words, "argv": [...]} for a command, or {"msg": ..., "do": name, ...} for something the helper does itself
(editing /etc/fstab, say); `show(step)` is what the page prints for it, so the person sees exactly what the helper will do."""
from __future__ import annotations

import re
import shlex

POOLS = "/var/lib/vmos/pools"                    # every pool is mounted at POOLS/<id>; the web program may write in here (it is inside its own folder)
HELPER = "/var/lib/vmos-storage"                 # the helper's folder: request/ (written by the web program), status/ (written by the helper, readable by everyone)
OWNER = "vmos"                                   # who owns the folder Yado One keeps its volumes in
SUB = "yado"                                     # that folder, inside the mounted pool: <mount>/yado
HEADROOM = 100 << 20                             # left unused at the end of every RAID member, so a drive a little smaller than the others can still replace one that fails
OVERHEAD = 2 << 20                               # partition table and alignment
FS_OK = ("ext4", "xfs")                          # what a new pool is formatted as
ADOPT_FS = ("ext4", "xfs", "btrfs")              # what an existing pool may already be (it is never formatted)

LEVELS = {
    "single": dict(md=None, min=1, max=1, name="Single drive", short="Single", speed="same as the drive",
                   plain="One drive, used as it is. Nothing protects the data: if the drive fails, what is on it is gone."),
    "linear": dict(md="linear", min=2, max=24, name="Span (JBOD)", short="Span", speed="same as one drive",
                   plain="Drives of any size joined end to end into one big space. No protection: if one drive fails, you lose part of the data and the rest is hard to get back."),
    "raid0": dict(md="raid0", min=2, max=24, name="Stripe (RAID 0)", short="RAID 0", speed="fastest",
                  plain="Data is spread over all the drives for speed and the most space. No protection: if any one drive fails, everything is lost."),
    "raid1": dict(md="raid1", min=2, max=8, name="Mirror (RAID 1)", short="RAID 1", speed="fast to read",
                  plain="Every drive holds a full copy. The pool keeps working until the last copy is gone. Space of one drive."),
    "raid5": dict(md="raid5", min=3, max=24, name="RAID 5", short="RAID 5", speed="fast to read, slower to write",
                  plain="One drive's worth of space is used for safety. Any one drive can fail without losing data."),
    "raid6": dict(md="raid6", min=4, max=24, name="RAID 6", short="RAID 6", speed="fast to read, slower to write",
                  plain="Two drives' worth of space is used for safety. Any two drives can fail at once without losing data."),
    "raid10": dict(md="raid10", min=4, max=24, name="Mirrored stripes (RAID 10)", short="RAID 10", speed="fast",
                   plain="Drives are paired as mirrors and the pairs are striped. Half the space; fast, and one drive can fail (often more)."),
}
GOALS = ("safe", "balanced", "space", "fast")


def member_size(size, md):
    """What a drive of this size really gives a pool (the partition table, and for RAID the spare room at the end, are taken off)."""
    return max(0, int(size) - OVERHEAD - (HEADROOM if md else 0))


def usable(level, members):
    """Space the array offers, before the filesystem's own overhead. `members` are the sizes the drives give (member_size)."""
    n, lo = len(members), (min(members) if members else 0)
    return {"single": lambda: members[0], "linear": lambda: sum(members), "raid0": lambda: n * lo, "raid1": lambda: lo,
            "raid5": lambda: (n - 1) * lo, "raid6": lambda: (n - 2) * lo, "raid10": lambda: n * lo // 2}[level]()


def tolerance(level, n):
    """How many drives can fail with nothing lost."""
    return {"single": 0, "linear": 0, "raid0": 0, "raid1": n - 1, "raid5": 1, "raid6": 2, "raid10": 1}[level]


def fs_overhead(usable_bytes):
    return int(usable_bytes * 0.98)               # the filesystem's own tables and journal take about 2 %


def valid_id(s):
    return bool(re.fullmatch(r"[a-z0-9]{6}", str(s or "")))


def mount_of(pid):
    return f"{POOLS}/{pid}"


def label_of(pid):
    return f"yado-{pid}"


def array_of(pid):
    return f"/dev/md/yado-{pid}"


def part_path(dev, n=1):
    """/dev/sdb -> /dev/sdb1, /dev/nvme0n1 -> /dev/nvme0n1p1."""
    return f"{dev}p{n}" if dev[-1].isdigit() else f"{dev}{n}"


def short(dev):
    return str(dev).rsplit("/", 1)[-1]


# ---- reading what lsblk says ---------------------------------------------------------------------------------------------------------------------
def walk(node, parents=()):
    """Every node of an lsblk tree, with the chain of nodes above it."""
    yield node, parents
    for ch in node.get("children") or ():
        yield from walk(ch, (*parents, node))


def mounts_of(node):
    m = node.get("mountpoints")
    if m is None:
        m = [node.get("mountpoint")]
    return [x for x in m if x]


def protects(mount, protect):
    """Does something mounted here hold the server itself (the system, swap, boot files) or a folder VMOS needs to keep?"""
    if mount in ("/", "[SWAP]", "/boot") or mount.startswith("/boot/"):
        return True
    m = mount.rstrip("/")
    return any(p.rstrip("/") == m or p.startswith(m + "/") for p in protect)


def check_devices(devs, blockdevices, protect=(), allow_under=None, allow_arrays=()):
    """Why these drives must not be touched: [] when they may be. `devs` = [{"path", "size", "serial", "wwn"}] as the page saw them; every one is looked up again, and a drive that
    is not the one the page meant (it was renamed when another drive was added, say) is refused. `allow_under`: a folder whose mounts are expected (the pool being taken out),
    `allow_arrays`: names of the RAID arrays that are expected to be running on them."""
    bad, top = [], {f"/dev/{b['name']}": b for b in blockdevices}
    for d in devs:
        b = top.get(d["path"])
        if not b or b.get("type") != "disk":
            bad.append(f"{d['path']} is not a drive on this server any more.")
            continue
        if int(b.get("size") or 0) != int(d["size"]):
            bad.append(f"{d['path']} is not the drive that was chosen (its size is different).")
        for k in ("serial", "wwn"):
            if d.get(k) and (b.get(k) or "").strip() != str(d[k]).strip():
                bad.append(f"{d['path']} is not the drive that was chosen (its {k} is different).")
        if b.get("ro") in (True, 1, "1"):
            bad.append(f"{d['path']} is read-only.")
        for n, _ in walk(b):
            for m in mounts_of(n):
                if protects(m, protect):
                    bad.append(f"{d['path']} holds {'swap' if m == '[SWAP]' else m}, which the server needs.")
                elif not (allow_under and (m == allow_under or m.startswith(allow_under + "/"))):
                    bad.append(f"{d['path']} is in use: {n['name']} is mounted at {m}.")
            if str(n.get("type", "")).startswith(("raid", "linear")) and n["name"] not in allow_arrays:
                bad.append(f"{d['path']} is part of the running RAID array {n['name']}.")
    return list(dict.fromkeys(bad))


# ---- steps ---------------------------------------------------------------------------------------------------------------------------------------
def show(step):
    if step.get("argv"):
        return shlex.join(step["argv"])
    return "# " + step.get("show", step["msg"])


def create_steps(spec):
    """Make a pool. spec: pool_id, level, fs, devices [{path, ...}]. Everything on these drives is destroyed."""
    pid, level, fs, devs = spec["pool_id"], spec["level"], spec["fs"], spec["devices"]
    L = LEVELS[level]
    raid = L["md"] is not None
    if not valid_id(pid) or level not in LEVELS or fs not in FS_OK or not (L["min"] <= len(devs) <= L["max"]):
        raise ValueError("That is not a layout this server can make.")
    steps, parts = [], []
    for d in devs:
        p, name = d["path"], short(d["path"])
        end = f"-{HEADROOM >> 20}M" if raid else "0"
        steps += [
            {"msg": f"Erase what is on {name}", "argv": ["sgdisk", "--zap-all", p], "tolerate": True},
            {"msg": f"Erase the old signatures on {name}", "argv": ["wipefs", "-a", p]},
            {"msg": f"Make one partition on {name}" + (" (leaving a little room at the end for a replacement drive)" if raid else ""),
             "argv": ["sgdisk", "-n", f"1:0:{end}", "-t", "1:fd00" if raid else "1:8300", "-c", f"1:{label_of(pid)}", p]},
            {"msg": f"Let the system see the new partition on {name}", "argv": ["partprobe", p], "tolerate": True},
            {"msg": "Wait for the system to catch up", "argv": ["udevadm", "settle", "--timeout=30"], "tolerate": True},
            {"msg": f"Clear the new partition on {name}", "argv": ["wipefs", "-a", part_path(p)]},
        ]
        parts.append(part_path(p))
    if raid:
        dev = array_of(pid)
        steps.append({"msg": f"Build the {L['name']} array from {len(parts)} drives",
                      "argv": ["mdadm", "--create", dev, "--run", f"--level={L['md']}", f"--raid-devices={len(parts)}", f"--name={label_of(pid)}", "--metadata=1.2", *parts]})
        steps.append({"msg": "Wait for the array to appear", "argv": ["udevadm", "settle", "--timeout=30"], "tolerate": True})
        steps.append({"msg": "Remember the array, so it is put together again at every start", "do": "mdadm_conf", "array": dev, "show": "add the array to /etc/mdadm/mdadm.conf"})
    else:
        dev = parts[0]
    steps.append(mkfs_step(dev, fs, pid))
    steps += mount_steps(pid, dev, fs)
    return steps, dev


def mkfs_step(dev, fs, pid):
    argv = (["mkfs.ext4", "-F", "-m", "0", "-L", label_of(pid), "-E", "lazy_itable_init=1,lazy_journal_init=1", dev] if fs == "ext4"
            else ["mkfs.xfs", "-f", "-L", label_of(pid), dev])
    return {"msg": f"Format it as {fs} (the disk format Linux uses)", "argv": argv}


def mount_steps(pid, dev, fs):
    mp = mount_of(pid)
    return [
        {"msg": "Make the folder it is mounted at", "do": "mkdir_mount", "path": mp, "show": f"mkdir -p {mp}   (and make it unwritable while nothing is mounted there)"},
        {"msg": "Add it to /etc/fstab, so it is mounted at every start", "do": "fstab_add", "dev": dev, "path": mp, "fs": fs,
         "show": f"add to /etc/fstab:  UUID=<its id> {mp} {fs} noatime,nofail,x-systemd.device-timeout=30 0 2"},
        {"msg": "Mount it", "argv": ["mount", mp], "after": "fstab"},
        {"msg": "Make the folder Yado One keeps its volumes in", "do": "own_dir", "path": f"{mp}/{SUB}", "show": f"install -d -o {OWNER} -g {OWNER} -m 0700 {mp}/{SUB}"},
    ]


def adopt_steps(spec):
    """Use a filesystem that is already there (a drive, a partition or a RAID array someone else made), as it is: nothing is erased."""
    pid, dev, fs = spec["pool_id"], spec["dev"], spec["fs"]
    if not valid_id(pid) or fs not in ADOPT_FS or not dev.startswith("/dev/"):
        raise ValueError("That is not something this server can use as it is.")
    return mount_steps(pid, dev, fs)


def release_steps(spec):
    """Take a pool out of use. wipe=False leaves the drives (and the array) as they are; wipe=True stops the array and blanks the drives."""
    pid = spec["pool_id"]
    if not valid_id(pid):
        raise ValueError("That is not a pool.")
    mp = mount_of(pid)
    steps = [{"msg": "Unmount it", "argv": ["umount", mp], "tolerate": True},
             {"msg": "Take it out of /etc/fstab", "do": "fstab_del", "path": mp, "show": f"remove the {mp} line from /etc/fstab"},
             {"msg": "Take the folder away", "do": "rmdir_mount", "path": mp, "show": f"rmdir {mp}"}]
    if spec.get("wipe"):
        if spec.get("array"):
            steps += [{"msg": "Stop the array", "argv": ["mdadm", "--stop", spec["array"]]},
                      {"msg": "Forget the array", "do": "mdadm_conf_del", "array": spec["array"], "label": label_of(pid), "show": "remove the array from /etc/mdadm/mdadm.conf"}]
        for p in spec.get("members", []):
            steps += [{"msg": f"Blank {short(p)}", "argv": ["mdadm", "--zero-superblock", p], "tolerate": True},
                      {"msg": f"Erase the signatures on {short(p)}", "argv": ["wipefs", "-a", p], "tolerate": True}]
        for d in spec.get("disks", []):
            steps += [{"msg": f"Erase the partition table on {short(d)}", "argv": ["sgdisk", "--zap-all", d], "tolerate": True},
                      {"msg": f"Erase the signatures on {short(d)}", "argv": ["wipefs", "-a", d], "tolerate": True}]
    return steps


def wipe_steps(spec):
    steps = []
    for d in spec["devices"]:
        steps += [{"msg": f"Erase the partition table on {short(d['path'])}", "argv": ["sgdisk", "--zap-all", d["path"]], "tolerate": True},
                  {"msg": f"Erase the signatures on {short(d['path'])}", "argv": ["wipefs", "-a", d["path"]]},
                  {"msg": "Let the system see it is blank", "argv": ["partprobe", d["path"]], "tolerate": True}]
    return steps


def mdstat_progress(sync_completed):
    """'123 / 456' -> 0.27 ; 'none' or '' -> None."""
    m = re.match(r"\s*(\d+)\s*/\s*(\d+)", sync_completed or "")
    return (int(m[1]) / int(m[2])) if m and int(m[2]) else None
