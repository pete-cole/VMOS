"""The Storage page's brain: what the server's drives are, what can be done with them, and what to type inside a machine to use a volume.

Pure functions on plain data (a *snapshot* of the server, see host.py), so the same code answers for the real server and for the made-up one in the preview, and is easy to test.
Sizes are bytes everywhere; words are for people who are not storage experts."""
from __future__ import annotations

import re

from . import cmds as C

SKIP = ("loop", "ram", "zram", "nbd", "sr", "fd", "dm-")
SPECIAL = {"linux_raid_member": "a RAID array member", "LVM2_member": "an LVM volume group", "zfs_member": "a ZFS pool", "crypto_LUKS": "an encrypted (LUKS) volume",
           "BitLocker": "a BitLocker volume", "swap": "swap space", "ceph_bluestore": "a Ceph disk", "isw_raid_member": "a firmware RAID member"}


def truthy(v):
    return v in (True, 1, "1", "true", "True")


def num(v):
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def lvl(level):
    return C.LEVELS.get(level, {}).get("short") or str(level).upper()


def human(n):
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB", "PB"):
        if n < 1024 or u == "PB":
            return f"{n:.0f} {u}" if u in ("B", "KB") or n >= 100 else f"{n:.1f} {u}"
        n /= 1024


def kind_of(b):
    tran, rota = (b.get("tran") or "").lower(), b.get("rota")
    if tran == "usb":
        return "USB drive"
    if tran == "nvme" or b["name"].startswith("nvme"):
        return "NVMe SSD"
    if tran == "virtio" or b["name"].startswith("vd"):
        return "Virtual disk"
    if rota is not None and not truthy(rota):
        return "SSD"
    return "Hard disk" if truthy(rota) else "Drive"


def key_of(b):
    """A name for the drive that survives a restart and the drives being renamed (sdb becomes sdc when another drive is added)."""
    if b.get("wwn"):
        return "wwn:" + str(b["wwn"]).strip()
    if b.get("serial"):
        return "sn:" + str(b["serial"]).strip()
    return "dev:" + b["name"]


def found_on(b):
    """What is on a drive, in words: a filesystem, a partition table, a RAID member."""
    out = []
    for n, _ in C.walk(b):
        fs, typ = n.get("fstype"), n.get("type")
        if n is b and not fs and n.get("pttype"):
            out.append(f"a {str(n['pttype']).upper()} partition table")
        if not fs:
            continue
        what = SPECIAL.get(fs, f"{fs} filesystem")
        lab = f" “{n['label']}”" if n.get("label") else ""
        used = f", {human(num(n['fsused']))} used" if num(n.get("fsused")) else ""
        out.append(f"{what}{lab}{used}" + ("" if n is b else f" on {n['name']}"))
        if typ in ("part", "disk") and fs == "swap":
            out.append("swap space")
    return list(dict.fromkeys(out))


def special_of(b):
    for n, _ in C.walk(b):
        if n.get("fstype") in SPECIAL and n["fstype"] not in ("swap",):
            return n["fstype"]
    return ""


def arrays(snap):
    """The RAID arrays the system is running, with the drives under them and how they are doing."""
    out, info = {}, snap.get("md") or {}
    for b in snap["lsblk"]["blockdevices"]:
        for n, parents in C.walk(b):
            typ = str(n.get("type", ""))
            if not (typ.startswith("raid") or typ == "linear" or n["name"].startswith("md")):
                continue
            a = out.setdefault(n["name"], {"name": n["name"], "path": "/dev/" + n["name"], "level": typ if typ != "md" else info.get(n["name"], {}).get("level", ""), "size": num(n.get("size")),
                                            "fstype": n.get("fstype") or "", "label": n.get("label") or "", "uuid": n.get("uuid") or "", "mounts": mounts(n), "members": []})
            disk = next((p for p in parents if p.get("type") == "disk"), b)
            a["members"].append({"name": parents[-1]["name"] if parents else b["name"], "disk": disk["name"]})
    for name, a in out.items():
        m = info.get(name, {})
        st = m.get("array_state") or ""
        act = m.get("sync_action") or "idle"
        prog = C.mdstat_progress(m.get("sync_completed", ""))
        deg = num(m.get("degraded"))
        a["ours"] = a["label"].startswith("yado-") or str(m.get("name", "")).split(":")[-1].startswith("yado-")
        a["degraded"] = bool(deg)
        a["action"] = act
        a["progress"] = prog
        a["raid_disks"] = num(m.get("raid_disks")) or len(a["members"])
        a["failed"] = [x["dev"] for x in m.get("members", []) if x.get("state") == "faulty"]
        a["status"] = ("inactive" if st == "inactive" else "degraded" if deg else "rebuilding" if act in ("resync", "recover", "reshape") else "checking" if act in ("check", "repair") else "healthy")
        a["text"] = {"inactive": "Not running", "degraded": "Degraded: a drive has failed or is missing", "healthy": "Healthy",
                     "rebuilding": "Rebuilding" + (f" ({prog * 100:.0f} %)" if prog is not None else ""), "checking": "Checking the data"}[a["status"]]
    return list(out.values())


def mounts(n):
    return C.mounts_of(n)


def disks(snap, pools=()):
    """Every drive on the server, with what it is for: the system's, in a pool, part of someone else's RAID, in use, holding old data, or free."""
    protect = snap.get("protect") or []
    arr = {a["name"]: a for a in arrays(snap)}
    pool_of = {}
    for p in pools:
        for d in p.get("disks", []):
            pool_of[d["key"]] = p
    out = []
    for b in snap["lsblk"]["blockdevices"]:
        if b.get("type") != "disk" or b["name"].startswith(SKIP) or not num(b.get("size")):
            continue
        key = key_of(b)
        mnt = [m for n, _ in C.walk(b) for m in mounts(n)]
        mine = [a for a in arr.values() if any(m["disk"] == b["name"] for m in a["members"])]
        found = found_on(b)
        health = (snap.get("health") or {}).get(b["name"])
        d = {"key": key, "name": b["name"], "path": "/dev/" + b["name"], "size": num(b["size"]), "model": (b.get("model") or "").strip(), "vendor": (b.get("vendor") or "").strip(),
             "serial": (b.get("serial") or "").strip(), "wwn": (b.get("wwn") or "").strip(), "kind": kind_of(b), "tran": b.get("tran") or "", "removable": truthy(b.get("rm")),
             "found": found, "mounts": mnt, "array": mine[0]["name"] if mine else "", "special": special_of(b), "health": health,
             "stable": bool(b.get("wwn") or b.get("serial"))}
        d["title"] = (d["model"] or d["vendor"] or d["kind"]) + (f" ({d['serial'][-6:]})" if d["serial"] else "")
        if any(C.protects(m, protect) for m in mnt):
            d.update(state="system", usable=False, why="This drive holds the server's own system, or the folder Yado One keeps its machines in. It can't be used for anything else.")
        elif key in pool_of:
            p = pool_of[key]
            d.update(state="pool", usable=False, pool=p["id"], why=f"Part of the storage pool “{p['name']}”.")
        elif mine and any(a["ours"] for a in mine):
            d.update(state="pool", usable=False, orphan=True, why="Part of a Yado One pool that this vault has no record of (a restored backup, or another server). The array can be used again from “Use what is already there”.")
        elif mine:
            a = mine[0]
            d.update(state="raid", usable=False, why=f"Part of the RAID array {a['name']} ({lvl(a['level'])}, {a['text'].lower()}). Use the array as it is, or erase its drives to start over.")
        elif mnt:
            d.update(state="busy", usable=False, why=f"In use by this server: mounted at {mnt[0]}. Unmount it first if you want it for Yado One.")
        elif d["special"] in ("LVM2_member", "zfs_member", "crypto_LUKS", "BitLocker", "ceph_bluestore", "isw_raid_member"):
            d.update(state="data", usable=True, why=f"Part of {SPECIAL[d['special']]}. Using it here erases that.")
        elif any("filesystem" in f or "RAID" in f for f in found):
            d.update(state="data", usable=True, why="Holds older data: " + "; ".join(found[:3]) + ". Using it here erases all of it.")
        elif found:
            d.update(state="free", usable=True, why="Empty apart from " + found[0] + ".")
        else:
            d.update(state="free", usable=True, why="Blank and ready to use.")
        if d["usable"] and d["tran"] == "usb":
            d["warn"] = "A USB drive can disconnect by itself, which would stop the pool. Fine for backups, not for anything you depend on."
        out.append(d)
    return out


# ---- layouts -------------------------------------------------------------------------------------------------------------------------------------
def pick(n, goal, sizes_alike=True):
    """The layout that fits a goal best for n drives."""
    if n <= 1:
        return "single"
    if goal == "safe":
        return "raid1" if n == 2 else "raid5" if n == 3 else "raid6"
    if goal == "space":
        return "raid0" if sizes_alike else "linear"
    if goal == "fast":
        return "raid10" if n >= 4 else "raid0"
    return "raid1" if n == 2 else "raid5" if n <= 5 else "raid6"


def options(sel):
    """Every layout these drives can be made into, with what it gives and costs. `sel` are drive dicts from disks()."""
    n = len(sel)
    if not n:
        return []
    sizes = [d["size"] for d in sel]
    alike = (max(sizes) - min(sizes)) <= 0.05 * max(sizes)
    kinds = {d["kind"] for d in sel}
    msz = [C.member_size(s, n > 1) for s in sizes]
    best = {g: pick(n, g, alike) for g in C.GOALS}
    out = []
    for level, L in C.LEVELS.items():
        if not (L["min"] <= n <= L["max"]):
            continue
        use = C.fs_overhead(C.usable(level, msz)) if max(msz) > 0 else 0
        tol = C.tolerance(level, n)
        w = []
        if n > 1 and tol == 0:
            w.append("No protection: " + ("if any one drive fails, everything is lost." if level == "raid0" else "if a drive fails, data is lost."))
        if not alike and level not in ("linear",):
            w.append(f"The drives are different sizes: every drive is only used up to the size of the smallest, so about {human(sum(sizes) - n * min(sizes))} is left unused.")
        if len(kinds) > 1 and n > 1:
            w.append("Mixing " + " and ".join(sorted(kinds)) + " makes the whole pool only as fast as its slowest drive.")
        if any(d["tran"] == "usb" for d in sel) and n > 1:
            w.append("A USB drive can disconnect by itself, which would take the whole array down.")
        if level in ("raid5", "raid6") and any(d["kind"] == "Hard disk" and d["size"] > 8 << 40 for d in sel):
            w.append("Rebuilding after a failure takes a long time on drives this big. RAID 6 or a mirror is safer.")
        out.append({"level": level, "name": L["name"], "short": L["short"], "plain": L["plain"], "speed": L["speed"], "usable": use, "raw": sum(sizes), "tolerance": tol, "drives": n,
                    "protection": ("No protection" if tol == 0 else f"Survives {tol} failed drive{'s' if tol > 1 else ''}"), "warnings": w, "best_for": [g for g, v in best.items() if v == level]})
    return out


GOAL_TEXT = {"safe": "Keep my data safe", "balanced": "A good mix of both", "space": "As much space as possible", "fast": "As fast as possible"}


# ---- plan a pool ---------------------------------------------------------------------------------------------------------------------------------
def plan_create(view, pools, spec):
    """Check a request to make a pool and say what it would do, without doing it. view = {"disks": [...]}. Returns {"ok", "errors", "warnings", "erase", "steps", "commands", ...}."""
    errors, warns = [], []
    name = (spec.get("name") or "").strip()
    level, fs, pid = spec.get("level") or "", spec.get("fs") or "ext4", spec.get("pool_id") or ""
    keys = list(dict.fromkeys(spec.get("disks") or []))
    byk = {d["key"]: d for d in view["disks"]}
    sel = [byk[k] for k in keys if k in byk]
    if not name or len(name) > 40:
        errors.append("Give the pool a name (up to 40 letters).")
    elif any(p["name"].lower() == name.lower() for p in pools):
        errors.append(f"There is already a pool called “{name}”.")
    if len(sel) != len(keys) or not sel:
        errors.append("Choose the drives to use." if not keys else "One of the chosen drives is not on this server any more. Search for drives again.")
    for d in sel:
        if not d["usable"]:
            errors.append(f"{d['title']} ({d['name']}) can't be used: {d['why']}")
        if not d["stable"]:
            warns.append(f"{d['name']} has no serial number, so it can only be recognised by its name ({d['name']}), which can change when drives are added.")
    if fs not in C.FS_OK:
        errors.append("Choose ext4 or XFS.")
    opts = {o["level"]: o for o in options(sel)} if sel else {}
    if level not in opts and sel:
        errors.append("That layout needs " + (f"at least {C.LEVELS[level]['min']} drives." if level in C.LEVELS else "a different number of drives."))
    if not C.valid_id(pid):
        errors.append("The pool has no id yet.")
    o = opts.get(level)
    erase = [{"key": d["key"], "name": d["name"], "title": d["title"], "size": d["size"], "found": d["found"] or ["nothing"], "has_data": d["state"] == "data"} for d in sel]
    out = {"ok": not errors, "errors": errors, "warnings": warns + (o["warnings"] if o else []), "erase": erase, "layout": o, "fs": fs, "pool_id": pid, "name": name,
           "mount": C.mount_of(pid) if C.valid_id(pid) else "", "needs_confirm": any(e["has_data"] for e in erase)}
    if not errors:
        steps, dev = C.create_steps({"pool_id": pid, "level": level, "fs": fs, "devices": [{"path": d["path"]} for d in sel]})
        out["steps"] = [s["msg"] for s in steps]
        out["commands"] = [C.show(s) for s in steps]
        out["device"] = dev
    return out


def pool_fs_ok(fs):
    return fs in C.ADOPT_FS


# ---- using a volume inside a machine -------------------------------------------------------------------------------------------------------------
def label_for(name):
    s = re.sub(r"[^a-z0-9]+", "-", (name or "data").lower()).strip("-")
    return (s or "data")[:16]


def guide(os_name, vol, ro=False):
    """What to type inside a machine to find, prepare and use a volume. Returns {"os", "title", "intro", "blocks": [{"title", "note", "code"}]}."""
    ser, lab, size = vol["serial"], label_for(vol["name"]), int(vol["size"])
    a = os_name
    if a == "windows":
        find = f"$disk = Get-Disk | Where-Object {{ $_.SerialNumber -like '*{ser}*' }}\n$disk | Format-List Number, FriendlyName, SerialNumber, Size, OperationalStatus"
        blocks = [
            {"title": "1. Find the volume", "note": "Open PowerShell as Administrator (right-click Start, “Terminal (Admin)”). The volume's name inside the machine is its serial number.", "code": find},
            {"title": "If that finds nothing", "note": "Some drivers hide the serial number. Find it by its size instead:", "code": f"$disk = Get-Disk | Where-Object {{ $_.Size -eq {size} }}\n$disk | Format-List Number, FriendlyName, Size, OperationalStatus"},
            {"title": "2. First time only: prepare it" + ("" if not ro else " (not for a read-only volume)"), "note": "This erases the volume, which is empty right now. It becomes drive D:, E: or the next free letter.",
             "code": f"$disk | Set-Disk -IsOffline $false\n$disk | Initialize-Disk -PartitionStyle GPT -PassThru | New-Partition -UseMaximumSize -AssignDriveLetter | Format-Volume -FileSystem NTFS -NewFileSystemLabel '{lab}' -Confirm:$false"},
            {"title": "3. Next time (it is already prepared)", "note": "If the volume shows up as Offline, or has no drive letter:", "code": "$disk | Set-Disk -IsOffline $false" + (" -IsReadOnly $true" if ro else "") + "\n$disk | Get-Partition | Where-Object Type -eq Basic | Add-PartitionAccessPath -AssignDriveLetter"},
            {"title": "Prefer clicking?", "note": "Press Win+R, type diskmgmt.msc and Enter. Find the disk marked “Not initialized” or “Offline” with the right size, right-click it and follow the wizard."}]
        title, intro = "Windows", "These steps run inside the Windows machine."
    elif a == "macos":
        blocks = [{"title": "1. Find the volume", "note": "Open Terminal. Look for the disk with the right size (" + human(size) + ").", "code": "diskutil list"},
                  {"title": "2. First time only: prepare it", "note": "Replace diskN with the disk you found. This erases the volume, which is empty right now.", "code": f"diskutil eraseDisk APFS {lab} GPT /dev/diskN"},
                  {"title": "3. Next time", "note": "It is mounted by itself and shows up in Finder.", "code": "diskutil list\ndiskutil mountDisk /dev/diskN"}]
        title, intro = "macOS", "These steps run inside the macOS machine."
    elif a == "freebsd":
        blocks = [{"title": "1. Find the volume", "note": "The volume's name inside the machine is its serial number.", "code": f"geom disk list | grep -B3 -A8 {ser}\n# note its name, e.g. vtbd1 or ada1"},
                  {"title": "2. First time only: prepare it", "note": "Replace vtbd1 with the name you found. This erases the volume, which is empty right now.",
                   "code": "gpart create -s gpt vtbd1\ngpart add -t freebsd-ufs -a 1m vtbd1\nnewfs -U /dev/vtbd1p1"},
                  {"title": "3. Mount it", "code": "mkdir -p /mnt/data\nmount /dev/vtbd1p1 /mnt/data"},
                  {"title": "4. Mount it at every start", "code": "echo '/dev/vtbd1p1 /mnt/data ufs rw 2 2' >> /etc/fstab"}]
        title, intro = "FreeBSD", "These steps run inside the FreeBSD machine, as root."
    else:
        mo = "ro,nofail" if ro else "defaults,nofail"
        blocks = [{"title": "1. Find the volume", "note": "The volume's name inside the machine is its serial number. This prints the disk it is, for example /dev/vdb.",
                   "code": f"DISK=/dev/$(lsblk -dno NAME,SERIAL | awk '$2==\"{ser}\"{{print $1}}')\necho \"$DISK\""}]
        if not ro:
            blocks.append({"title": "2. First time only: prepare it", "note": "This erases the volume, which is empty right now.",
                           "code": f"sudo parted -s \"$DISK\" mklabel gpt mkpart {lab} ext4 1MiB 100%\nsudo mkfs.ext4 -L {lab} \"${{DISK}}1\""})
        blocks += [{"title": ("2. " if ro else "3. ") + "Mount it", "code": f"sudo mkdir -p /mnt/{lab}\nsudo mount {'-o ro ' if ro else ''}\"${{DISK}}1\" /mnt/{lab}" + ("" if ro else f"\nsudo chown \"$USER\": /mnt/{lab}")},
                   {"title": ("3. " if ro else "4. ") + "Mount it at every start", "note": "Uses the filesystem's own id, so it still works if the disk gets another name.",
                    "code": f"echo \"UUID=$(sudo blkid -s UUID -o value ${{DISK}}1) /mnt/{lab} ext4 {mo} 0 2\" | sudo tee -a /etc/fstab\nsudo mount -a"},
                   {"title": "Prefer clicking?", "note": "On a desktop Linux, open “Disks” (GNOME Disks), choose the disk with the right size, and use Format, then Mount."}]
        title, intro = "Linux", "These steps run inside the Linux machine."
    if ro:
        intro += " This volume is attached read-only: the machine can read it but not change it."
    return {"os": a, "title": title, "intro": intro, "blocks": blocks, "serial": ser, "size": size}


def os_of(vm):
    """Which instructions to show first for a machine."""
    if vm.get("profile") == "compat":
        return "windows"
    return "linux"


# ---- what is already there -----------------------------------------------------------------------------------------------------------------------
def adoptable(snap, dview):
    """Filesystems and RAID arrays that are already on the server's drives and could be used as a pool without erasing anything."""
    byname = {d["name"]: d for d in dview}
    out, seen = [], set()

    def free_of(names):
        return all(byname.get(n) and byname[n]["state"] not in ("system", "busy") and (byname[n]["state"] != "pool" or byname[n].get("orphan")) for n in names)
    for a in arrays(snap):
        if a["fstype"] in C.ADOPT_FS and not a["mounts"] and free_of([m["disk"] for m in a["members"]]):
            disks_ = sorted({m["disk"] for m in a["members"]})
            out.append({"id": "array:" + a["name"], "kind": "array", "dev": a["path"], "fs": a["fstype"], "uuid": a["uuid"], "label": a["label"], "size": a["size"], "array": a["name"],
                        "disks": disks_, "level": a["level"], "status": a["status"],
                        "what": f"RAID array {a['name']} ({lvl(a['level'])}, {a['text'].lower()}): {a['fstype']}" + (f" “{a['label']}”" if a["label"] else "") + f", {human(a['size'])}"})
            seen.update(disks_)
    for b in snap["lsblk"]["blockdevices"]:
        if b.get("type") != "disk" or b["name"] in seen or b["name"].startswith(SKIP) or not free_of([b["name"]]):
            continue
        for n, parents in C.walk(b):
            if n.get("type") in ("part", "disk") and n.get("fstype") in C.ADOPT_FS and not any(C.mounts_of(x) for x, _ in C.walk(n)) and not any(p.get("fstype") == "linux_raid_member" for p in parents):
                out.append({"id": "dev:" + n["name"], "kind": "device", "dev": "/dev/" + n["name"], "fs": n["fstype"], "uuid": n.get("uuid") or "", "label": n.get("label") or "", "size": num(n.get("size")),
                            "array": "", "disks": [b["name"]], "level": "", "status": "healthy",
                            "what": f"{n['fstype']} filesystem" + (f" “{n['label']}”" if n.get("label") else "") + f" on {n['name']}, {human(num(n['size']))}" + (f", {human(num(n['fsused']))} used" if num(n.get("fsused")) else "")})
    return out
