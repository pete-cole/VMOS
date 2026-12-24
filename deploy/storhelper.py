#!/usr/bin/python3
"""Yado One storage helper: does the parts of storage that need root (partitioning drives, building RAID arrays, formatting, mounting).

It is started as root by vmos-storage.path when the Storage page leaves a request in /var/lib/vmos-storage/request/req.json, does that one thing, and writes how it went to
/var/lib/vmos-storage/status/job.json, which the page reads. Standard library only. It never trusts the page: it looks every drive up again itself and refuses a drive that is not the one
the page meant, a drive that is in use, and a drive that holds the system or Yado One's own folder. What it runs is built by storcmds.py (the same code the page uses to show the
commands first), so what the person approved is what happens.

    storhelper.py run        do the request that is waiting (what systemd runs)
"""
from __future__ import annotations

import fcntl
import glob
import grp
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path

try:
    import storcmds as C
    import stornet as N
except ImportError:                                         # run from the source tree (tests)
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vmos" / "stor"))
    import cmds as C
    import netcmds as N

BASE = Path(os.environ.get("VMOS_STORAGE", C.HELPER))
FSTAB = Path(os.environ.get("VMOS_FSTAB", "/etc/fstab"))
MDCONF = Path(os.environ.get("VMOS_MDCONF", "/etc/mdadm/mdadm.conf"))
PROTECT = [p for p in os.environ.get("VMOS_STORAGE_PROTECT", "/var/lib/vmos/vault:/var/lib/vmos/backups:/var/lib/vmos").split(":") if p]
POOLS = os.environ.get("VMOS_POOLS", C.POOLS)
OWNER = os.environ.get("VMOS_STORAGE_OWNER", C.OWNER)
OPS = {}
SKIP = ("loop", "ram", "zram", "nbd", "sr", "fd", "dm-")


class Refused(Exception):
    """Something that must not be done, or could not be: the message is shown to the person as it is."""


# ---- running things ------------------------------------------------------------------------------------------------------------------------------
def run(argv, timeout=6 * 3600, input_=None):
    """(return code, stdout, stderr). Replaced by the tests. `input_` is text for the program's standard input (how a password is given without it showing in the list of processes)."""
    env = {**os.environ, "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env, input=input_)
    except FileNotFoundError:
        return 127, "", f"{argv[0]}: not installed"
    except subprocess.TimeoutExpired:
        return 124, "", f"{argv[0]}: took too long"
    return p.returncode, p.stdout, p.stderr


def lsblk():
    rc, out, err = run(["lsblk", "-J", "-b", "-o", "NAME,KNAME,PATH,TYPE,SIZE,MODEL,SERIAL,ROTA,TRAN,FSTYPE,FSUSED,LABEL,UUID,MOUNTPOINTS,RO,RM,WWN,PTTYPE,VENDOR"], 60)
    if rc != 0:
        raise Refused("The list of drives could not be read: " + (err.strip() or "lsblk failed"))
    return json.loads(out)["blockdevices"]


# ---- the job record the page reads -------------------------------------------------------------------------------------------------------------
class Job:
    def __init__(self, jid, op, title=""):
        self.d = {"id": jid, "op": op, "title": title, "state": "running", "started": time.time(), "ended": 0, "steps": [], "error": "", "result": {}}
        self.save()

    def save(self):
        BASE.joinpath("status").mkdir(parents=True, exist_ok=True)
        os.chmod(BASE / "status", 0o755)
        tmp = BASE / "status" / "job.tmp"
        tmp.write_text(json.dumps(self.d))
        os.chmod(tmp, 0o644)
        os.replace(tmp, BASE / "status" / "job.json")

    def plan(self, steps):
        self.d["steps"] = [{"msg": s["msg"], "state": "pending"} for s in steps]
        self.save()

    def mark(self, i, state):
        if 0 <= i < len(self.d["steps"]):
            self.d["steps"][i]["state"] = state
            self.save()

    def finish(self, error="", result=None):
        self.d.update(state="failed" if error else "done", ended=time.time(), error=error, result=result or self.d["result"])
        self.save()


def run_steps(job, steps, ctx):
    """Do the steps one after the other. A command that fails ends the job, unless its step says `tolerate`."""
    job.plan(steps)
    for i, s in enumerate(steps):
        job.mark(i, "running")
        if s.get("argv"):
            rc, out, err = run(s["argv"])
            if rc != 0 and not s.get("tolerate"):
                job.mark(i, "failed")
                raise Refused(f"{s['msg']} did not work: {(err or out).strip()[-400:] or 'no reason given'}")
            if s.get("tolerate") and rc != 0:
                job.mark(i, "skipped")
                continue
        else:
            DO[s["do"]](s, ctx)
        job.mark(i, "done")


# ---- the things the helper does itself -----------------------------------------------------------------------------------------------------------
def _lines(p):
    try:
        return p.read_text().splitlines()
    except FileNotFoundError:
        return []


def _write(p, lines):
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".yado-tmp")
    tmp.write_text("\n".join(lines).rstrip("\n") + "\n")
    os.replace(tmp, p)


def do_mkdir_mount(s, ctx):
    os.makedirs(s["path"], exist_ok=True)
    run(["chattr", "+i", s["path"]])                       # while nothing is mounted here nothing can be written here: a pool that did not come up must never fill the system drive
    ctx["made_dir"] = s["path"]


def do_fstab_add(s, ctx):
    rc, out, err = run(["blkid", "-s", "UUID", "-o", "value", s["dev"]], 60)
    uid = out.strip()
    if rc != 0 or not uid:
        raise Refused(f"The new filesystem has no id yet: {err.strip() or 'blkid found nothing'}")
    ctx["uuid"] = uid
    lines = _lines(FSTAB)
    bak = FSTAB.with_name(FSTAB.name + ".yado-bak")
    if lines and not bak.exists():
        bak.write_text("\n".join(lines) + "\n")
    keep = [x for x in lines if len(x.split()) < 2 or x.split()[1] != s["path"] or x.lstrip().startswith("#")]
    keep.append(f"UUID={uid} {s['path']} {s['fs']} noatime,nofail,x-systemd.device-timeout=30 0 2    # Yado One storage pool")
    _write(FSTAB, keep)
    ctx["fstab"] = s["path"]
    run(["systemctl", "daemon-reload"], 60)


def do_fstab_del(s, ctx):
    lines = _lines(FSTAB)
    keep = [x for x in lines if len(x.split()) < 2 or x.split()[1] != s["path"] or x.lstrip().startswith("#")]
    if len(keep) != len(lines):
        _write(FSTAB, keep)
        run(["systemctl", "daemon-reload"], 60)


def do_own_dir(s, ctx):
    try:
        pw = pwd.getpwnam(OWNER)
    except KeyError:
        raise Refused(f"The user “{OWNER}” does not exist on this server.")
    os.makedirs(s["path"], exist_ok=True)
    os.chown(s["path"], pw.pw_uid, pw.pw_gid)
    os.chmod(s["path"], 0o700)


def do_rmdir_mount(s, ctx):
    run(["chattr", "-i", s["path"]])
    try:
        os.rmdir(s["path"])
    except OSError:
        pass                                                # not empty or not there: leave it, it is harmless


def do_mdadm_conf(s, ctx):
    rc, out, err = run(["mdadm", "--detail", "--brief", s["array"]], 60)
    line = next((x for x in out.splitlines() if x.startswith("ARRAY")), "")
    m = re.search(r"UUID=(\S+)", line)
    if rc != 0 or not m:
        raise Refused(f"The array could not be described: {err.strip() or 'no UUID'}")
    lines = _lines(MDCONF)
    if not any(m[1] in x for x in lines):
        _write(MDCONF, lines + [line + "    # Yado One storage pool"])
    ctx["conf"] = m[1]


def do_mdadm_conf_del(s, ctx):
    lines = _lines(MDCONF)
    keep = [x for x in lines if not (x.startswith("ARRAY") and "# Yado One storage pool" in x and s["label"] in x)]
    if len(keep) != len(lines):
        _write(MDCONF, keep)


DO = {"mkdir_mount": do_mkdir_mount, "fstab_add": do_fstab_add, "fstab_del": do_fstab_del, "own_dir": do_own_dir, "rmdir_mount": do_rmdir_mount,
      "mdadm_conf": do_mdadm_conf, "mdadm_conf_del": do_mdadm_conf_del}


# ---- requests ------------------------------------------------------------------------------------------------------------------------------------
def devices(args):
    out = []
    for d in args.get("devices") or []:
        if not isinstance(d, dict) or not re.fullmatch(r"/dev/[a-z0-9]+", str(d.get("path", ""))) or str(d["path"])[5:].startswith(SKIP):
            raise Refused("A drive in the request is not valid.")
        out.append({"path": d["path"], "size": int(d.get("size") or 0), "serial": str(d.get("serial") or ""), "wwn": str(d.get("wwn") or "")})
    if not out:
        raise Refused("No drives were named.")
    return out


def has_data(bds, devs):
    paths = {d["path"] for d in devs}
    return [f"/dev/{b['name']}" for b in bds if f"/dev/{b['name']}" in paths and any(n.get("fstype") for n, _ in C.walk(b))]


def op_create(job, args):
    pid, level, fs = args.get("pool_id"), args.get("level"), args.get("fs")
    devs = devices(args)
    if not C.valid_id(pid) or level not in C.LEVELS or fs not in C.FS_OK:
        raise Refused("That is not a pool this server can make.")
    L = C.LEVELS[level]
    if not (L["min"] <= len(devs) <= L["max"]):
        raise Refused(f"{L['name']} needs {L['min']} to {L['max']} drives.")
    mp = C.mount_of(pid)
    if os.path.ismount(mp) or os.path.exists(C.array_of(pid)) or (os.path.isdir(mp) and os.listdir(mp)):
        raise Refused("A pool with that id already exists here.")
    bds = lsblk()
    bad = C.check_devices(devs, bds, PROTECT)
    if bad:
        raise Refused(" ".join(bad))
    old = has_data(bds, devs)
    if old and not args.get("erase_ok"):
        raise Refused(f"{', '.join(old)} hold data. They are only erased when that is confirmed.")
    steps, dev = C.create_steps({"pool_id": pid, "level": level, "fs": fs, "devices": devs})
    ctx = {"pool_label": C.label_of(pid)}
    try:
        run_steps(job, steps, ctx)
    except Exception:
        undo_create(pid, level, devs, ctx)
        raise
    array = os.path.basename(os.path.realpath(C.array_of(pid))) if L["md"] else ""
    job.d["result"] = {"pool_id": pid, "mount": mp, "device": dev, "uuid": ctx.get("uuid", ""), "array": array, "fs": fs, "level": level,
                       "members": [C.part_path(d["path"]) for d in devs]}


def undo_create(pid, level, devs, ctx):
    """A pool that could not be finished is taken apart again, so the drives are left blank and nothing is left in /etc."""
    mp = C.mount_of(pid)
    try:
        run(["umount", mp], 120)
        if ctx.get("fstab"):
            do_fstab_del({"path": mp}, ctx)
        if ctx.get("made_dir"):
            do_rmdir_mount({"path": mp}, ctx)
        parts = [C.part_path(d["path"]) for d in devs]
        if C.LEVELS[level]["md"]:
            run(["mdadm", "--stop", C.array_of(pid)], 120)
            if ctx.get("conf"):
                do_mdadm_conf_del({"array": C.array_of(pid), "label": C.label_of(pid)}, ctx)
        for p in parts:
            run(["mdadm", "--zero-superblock", p], 60)
            run(["wipefs", "-a", p], 60)
    except Exception:
        pass


def op_adopt(job, args):
    pid, fs, dev = args.get("pool_id"), args.get("fs"), str(args.get("dev") or "")
    if not C.valid_id(pid) or fs not in C.ADOPT_FS or not re.fullmatch(r"/dev/[a-z0-9]+", dev):
        raise Refused("That is not something this server can use as it is.")
    mp = C.mount_of(pid)
    if os.path.ismount(mp):
        raise Refused("A pool with that id already exists here.")
    bds = lsblk()
    node = next((n for b in bds for n, _ in C.walk(b) if f"/dev/{n['name']}" == dev), None)
    if not node:
        raise Refused(f"{dev} is not on this server any more.")
    if node.get("fstype") != fs or (args.get("uuid") and node.get("uuid") != args["uuid"]):
        raise Refused(f"{dev} is not the filesystem that was chosen.")
    top = next(b for b in bds for n, _ in C.walk(b) if n is node)
    if any(C.mounts_of(n) for n, _ in C.walk(node)):
        raise Refused(f"{dev} is already mounted somewhere. Unmount it first.")
    bad = C.check_devices([{"path": f"/dev/{top['name']}", "size": top["size"]}], bds, PROTECT, allow_arrays=[n["name"] for n, _ in C.walk(top) if str(n.get("type", "")).startswith("raid")])
    if bad:
        raise Refused(" ".join(bad))
    ctx = {}
    try:
        run_steps(job, C.adopt_steps({"pool_id": pid, "dev": dev, "fs": fs}), ctx)
    except Exception:
        undo_create(pid, "single", [], {**ctx})
        raise
    job.d["result"] = {"pool_id": pid, "mount": mp, "device": dev, "uuid": ctx.get("uuid", ""), "fs": fs}


def op_release(job, args):
    pid = args.get("pool_id")
    if not C.valid_id(pid):
        raise Refused("That is not a pool.")
    mp = C.mount_of(pid)
    sub = Path(mp) / C.SUB
    if os.path.ismount(mp) and sub.is_dir() and any(sub.iterdir()):
        raise Refused("Yado One still keeps volumes on this pool. Delete them first.")
    spec = {"pool_id": pid, "wipe": bool(args.get("wipe"))}
    if spec["wipe"]:
        devs = devices(args)
        arr = str(args.get("array") or "")
        bds = lsblk()
        bad = C.check_devices(devs, bds, PROTECT, allow_under=mp, allow_arrays=[arr] if arr else [])
        if bad:
            raise Refused(" ".join(bad))
        spec.update(array=f"/dev/{arr}" if arr else "", members=[p for p in args.get("members") or [] if re.fullmatch(r"/dev/[a-z0-9]+", str(p))], disks=[d["path"] for d in devs])
    run_steps(job, C.release_steps(spec), {"pool_label": C.label_of(pid)})
    job.d["result"] = {"pool_id": pid, "wiped": spec["wipe"]}


def op_wipe(job, args):
    devs = devices(args)
    bds = lsblk()
    bad = C.check_devices(devs, bds, PROTECT)
    if bad:
        raise Refused(" ".join(bad))
    run_steps(job, C.wipe_steps({"devices": devs}), {})
    job.d["result"] = {"wiped": [d["path"] for d in devs]}


def op_rescan(job, args):
    steps = [{"msg": "Ask the controllers to look for new drives"}, {"msg": "Wait for the system to catch up"}]
    job.plan(steps)
    job.mark(0, "running")
    for p in glob.glob("/sys/class/scsi_host/host*/scan"):
        try:
            Path(p).write_text("- - -")
        except OSError:
            pass
    run(["udevadm", "trigger", "--subsystem-match=block", "--action=change"], 60)
    job.mark(0, "done")
    job.mark(1, "running")
    run(["udevadm", "settle", "--timeout=30"], 60)
    job.mark(1, "done")


def smart_one(path):
    rc, out, err = run(["smartctl", "-a", "-j", path], 60)
    if rc == 127:
        return {"ok": None, "note": "smartmontools is not installed (sudo apt install smartmontools)."}
    try:
        j = json.loads(out)
    except ValueError:
        return {"ok": None, "note": "This drive gives no health data (a virtual disk, or a controller that hides it)."}
    st = (j.get("smart_status") or {}).get("passed")
    attrs = {a.get("id"): (a.get("raw") or {}).get("value") for a in (j.get("ata_smart_attributes") or {}).get("table", [])}
    nv = j.get("nvme_smart_health_information_log") or {}
    h = {"ok": st, "temp": (j.get("temperature") or {}).get("current"), "hours": (j.get("power_on_time") or {}).get("hours"), "realloc": attrs.get(5), "pending": attrs.get(197),
         "used_pct": nv.get("percentage_used"), "media_errors": nv.get("media_errors"), "model": j.get("model_name") or "", "note": ""}
    if st is None:
        h["note"] = "This drive gives no health verdict."
    return h


def op_smart(job, args):
    bds = [b for b in lsblk() if b.get("type") == "disk" and not b["name"].startswith(SKIP)]
    job.plan([{"msg": f"Check {b['name']}"} for b in bds])
    out = {}
    for i, b in enumerate(bds):
        job.mark(i, "running")
        out[b["name"]] = {**smart_one(f"/dev/{b['name']}"), "at": time.time()}
        job.mark(i, "done")
    tmp = BASE / "status" / "health.tmp"
    tmp.write_text(json.dumps(out))
    os.chmod(tmp, 0o644)
    os.replace(tmp, BASE / "status" / "health.json")


# ---- sharing, NAS and cloud ---------------------------------------------------------------------------------------------------------------------------
def have(tool):
    return bool(shutil.which(tool, path="/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin"))


def need(*tools):
    miss = [t for t in tools if not have(t)]
    if miss:
        pk = {"smbd": "samba", "testparm": "samba", "smbpasswd": "samba", "exportfs": "nfs-kernel-server", "mount.cifs": "cifs-utils", "mount.nfs": "nfs-common", "rclone": "rclone",
              "fusermount3": "fuse3", "iscsiadm": "open-iscsi"}
        raise Refused("This needs " + ", ".join(sorted({pk.get(t, t) for t in miss})) + " on the server. Press “Install what is missing” on the Storage page, or run: sudo apt install " + " ".join(sorted({pk.get(t, t) for t in miss})))


def is_mounted(path):
    return os.path.ismount(path)


def _chown(path, uid, gid):
    os.chown(path, uid, gid)


def _write_file(path, content, mode=0o644):
    p = Path(path)
    secret = mode & 0o077 == 0
    p.parent.mkdir(parents=True, exist_ok=True)
    if secret:
        os.chmod(p.parent, 0o700)
    tmp = p.with_name(p.name + ".yado-tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(content.rstrip("\n") + "\n")
    os.chmod(tmp, mode)
    os.replace(tmp, p)


def do_ensure_group(s, ctx):
    rc, out, err = run(["groupadd", "-f", s["name"]], 60)
    if rc != 0:
        raise Refused(f"The group {s['name']} could not be made: {err.strip()[-200:]}")


def _ours(name):
    """True when the account is one Yado One made for sharing (in the sharing group, no login)."""
    try:
        u = pwd.getpwnam(name)
        g = grp.getgrnam(N.GROUP)
    except KeyError:
        return False
    return u.pw_gid == g.gr_gid and u.pw_shell in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false")


def do_ensure_user(s, ctx):
    name = s["name"]
    try:
        pwd.getpwnam(name)
        exists = True
    except KeyError:
        exists = False
    if exists and not _ours(name):
        raise Refused(f"“{name}” is already an account on this server that Yado One did not make. Choose another name.")
    if not exists:
        rc, out, err = run(["useradd", "-M", "-N", "-g", N.GROUP, "-s", "/usr/sbin/nologin", "-c", "Yado One sharing account", name], 60)
        if rc != 0:
            raise Refused(f"The account “{name}” could not be made: {err.strip()[-200:]}")
    if s.get("password"):
        pw = N.password(s["password"])
        rc, out, err = run(["smbpasswd", "-a", "-s", name], 60, input_=f"{pw}\n{pw}\n")
        if rc != 0:
            raise Refused(f"The password for “{name}” could not be set: {err.strip()[-200:]}")


def do_drop_user(s, ctx):
    if not _ours(s["name"]):
        return                                                  # not one of ours (or already gone): leave it alone
    run(["smbpasswd", "-x", s["name"]], 60)
    run(["userdel", s["name"]], 60)


def do_ensure_share_dir(s, ctx):
    path = s["path"]
    if os.path.isdir(path):
        return
    gid = grp.getgrnam(N.GROUP).gr_gid
    os.makedirs(path, exist_ok=True)
    _chown(path, 0, gid)
    os.chmod(path, 0o2770)


def do_fix_perms(s, ctx):
    if N.under(s["path"], N.NETDIR):
        raise Refused("Permissions are not changed on a connected NAS or cloud folder.")
    rc, out, err = run(["chgrp", "-R", N.GROUP, s["path"]], 3600)
    rc2, out2, err2 = run(["chmod", "-R", "g+rwX", s["path"]], 3600)
    if rc or rc2:
        raise Refused(f"The permissions could not be changed: {(err or err2).strip()[-200:]}")


def do_write(s, ctx):
    if not (N.under(s["path"], N.UNITDIR) or s["path"] in (N.SMBYADO, N.EXPORTS) or N.under(s["path"], N.SECRETS) or N.under(s["path"], N.RCLONE_DIR)):
        raise Refused("That file is not one this helper writes.")
    _write_file(s["path"], s["content"], int(s.get("mode", 0o644)))


def do_write_exports(s, ctx):
    try:
        uid = pwd.getpwnam(N.NFSUSER).pw_uid
        gid = grp.getgrnam(N.GROUP).gr_gid
    except KeyError:
        raise Refused("The NFS account is missing.")
    _write_file(N.EXPORTS, N.exports_conf(s["shares"], uid, gid), 0o644)


def do_write_unit(s, ctx):
    try:
        gid = grp.getgrnam(N.GROUP).gr_gid
    except KeyError:
        raise Refused("The sharing group is missing.")
    try:
        uid = pwd.getpwnam(OWNER).pw_uid          # the mount's files must be owned by the user Yado One runs as, so it can write backups/archives there (see cloud_unit)
    except KeyError:
        raise Refused(f"The user “{OWNER}” does not exist on this server.")
    _write_file(s["path"], N.cloud_unit(s["conf"], gid, uid), 0o644)


def do_write_rclone(s, ctx):
    c = s["conf"]
    ob = {}
    for k in c["obscure"]:
        rc, out, err = run(["rclone", "obscure", "-"], 30, input_=c["options"][k])
        if rc != 0 or not out.strip():
            raise Refused("A password could not be prepared for rclone: " + (err.strip()[-200:] or "no answer"))
        ob[k] = out.strip()
    _write_file(s["path"], N.rclone_conf(c, ob), 0o600)


def do_smb_include(s, ctx):
    lines = _lines(Path(N.SMBCONF))
    if not lines:
        raise Refused(f"{N.SMBCONF} is missing: Samba is not installed. Install it first (sudo apt install samba).")
    if any(N.SMBYADO in x and not x.lstrip().startswith(("#", ";")) for x in lines):
        return
    bak = Path(N.SMBCONF + ".yado-bak")
    if not bak.exists():
        bak.write_text("\n".join(lines) + "\n")
    _write(Path(N.SMBCONF), lines + ["", N.smb_include_line()])


def do_fstab_line(s, ctx):
    lines = _lines(FSTAB)
    bak = FSTAB.with_name(FSTAB.name + ".yado-bak")
    if lines and not bak.exists():
        bak.write_text("\n".join(lines) + "\n")
    keep = [x for x in lines if len(x.split()) < 2 or x.split()[1] != s["path"] or x.lstrip().startswith("#")]
    keep.append(s["line"])
    _write(FSTAB, keep)
    ctx["fstab"] = s["path"]
    run(["systemctl", "daemon-reload"], 60)


def do_rm(s, ctx):
    Path(s["path"]).unlink(missing_ok=True)


def do_rm_many(s, ctx):
    for p in s["paths"]:
        Path(p).unlink(missing_ok=True)


def do_rm_tree(s, ctx):
    if N.under(s["path"], N.CACHE) and s["path"] != N.CACHE:
        shutil.rmtree(s["path"], ignore_errors=True)


def do_wait_mount(s, ctx):
    end = time.time() + int(s.get("seconds", 30))
    while time.time() < end:
        if is_mounted(s["path"]):
            return
        time.sleep(1)
    rc, out, err = run(["journalctl", "-u", s["unit"], "-n", "8", "--no-pager", "-o", "cat"], 30)
    raise Refused("It did not connect. " + (out.strip()[-500:] or "The service gave no reason; check the keys, the name and that this server can reach the Internet."))


DO.update({"ensure_group": do_ensure_group, "ensure_user": do_ensure_user, "drop_user": do_drop_user, "ensure_share_dir": do_ensure_share_dir, "fix_perms": do_fix_perms, "write": do_write,
           "write_exports": do_write_exports, "write_unit": do_write_unit, "write_rclone": do_write_rclone, "smb_include": do_smb_include, "fstab_line": do_fstab_line, "rm": do_rm,
           "rm_many": do_rm_many, "rm_tree": do_rm_tree, "wait_mount": do_wait_mount})


def _checked_shares(args):
    shares, names, ids = [], set(), set()
    for raw in args.get("shares") or []:
        try:
            sh = N.share_check(raw)
        except N.NetError as e:
            raise Refused(str(e))
        if sh["name"].lower() in names or sh["id"] in ids:
            raise Refused(f"There are two shares called “{sh['name']}”.")
        names.add(sh["name"].lower())
        ids.add(sh["id"])
        if not N.allowed_share_path(sh["path"], C.POOLS, N.NETDIR):
            raise Refused(f"“{sh['name']}” is in a place that cannot be shared.")
        if sh["nfs"] and N.under(sh["path"], N.NETDIR):
            raise Refused(f"“{sh['name']}” is on a connected NAS or cloud folder, which can be shared over SMB but not NFS.")
        m = re.match(re.escape(C.POOLS) + r"/([a-z0-9]{6})/", sh["path"])
        if m and not is_mounted(C.mount_of(m[1])):
            raise Refused(f"The storage pool for “{sh['name']}” is not connected right now.")
        c = re.match(re.escape(N.NETDIR) + r"/([a-z0-9]{6})(/|$)", sh["path"])
        if c and not is_mounted(N.mount_for(c[1])):
            raise Refused(f"The connection for “{sh['name']}” is not connected right now.")
        shares.append(sh)
    return shares


def op_share_sync(job, args):
    shares = _checked_shares(args)
    users, seen = [], set()
    for u in args.get("users") or []:
        try:
            n = N.user_name(u.get("name"))
            pw = N.password(u["password"]) if u.get("password") else ""
        except N.NetError as e:
            raise Refused(str(e))
        if n not in seen:
            seen.add(n)
            users.append({"name": n, "password": pw})
    drop = []
    for n in args.get("drop_users") or []:
        try:
            drop.append(N.user_name(n))
        except N.NetError:
            pass
    if any(x["smb"] for x in shares):
        need("smbd", "testparm", "smbpasswd")
    if any(x["nfs"] for x in shares):
        need("exportfs")
    run_steps(job, N.sync_steps({"shares": shares, "users": users, "drop_users": drop}), {})
    job.d["result"] = {"shares": [x["id"] for x in shares], "users": [u["name"] for u in users]}


def _conn(args, key="conn"):
    try:
        return N.net_check(args.get(key) or {})
    except N.NetError as e:
        raise Refused(str(e))


def _undo(steps, ctx):
    """Take a connection away again as far as possible; one step failing never stops the rest (this runs after something already went wrong, or before a connection is made again)."""
    for st in steps:
        try:
            if st.get("argv"):
                run(st["argv"], 120)
            elif st.get("do"):
                DO[st["do"]](st, ctx)
        except Exception:
            pass


def op_net_connect(job, args):
    c = _conn(args)
    if c["kind"] == "smb":
        need("mount.cifs")
    elif c["kind"] == "nfs":
        need("mount.nfs")
    else:
        need("iscsiadm")
    ctx = {}
    if args.get("replace"):
        _undo(N.net_off_steps(c), ctx)                                # the same connection with new details: take the old one away first
    elif c["mount"] and (is_mounted(c["mount"]) or (os.path.isdir(c["mount"]) and os.listdir(c["mount"]))):
        raise Refused("A connection with that id already exists here.")
    try:
        run_steps(job, N.net_steps(c), ctx)
        if c["mount"] and not is_mounted(c["mount"]):
            raise Refused("The folder did not connect.")
    except Exception:
        _undo(N.net_off_steps(c), ctx)
        raise
    job.d["result"] = {"conn_id": c["id"], "mount": c["mount"], "kind": c["kind"]}


def op_net_disconnect(job, args):
    c = _conn(args)
    run_steps(job, N.net_off_steps(c), {})
    job.d["result"] = {"conn_id": c["id"]}


def _cloud(args):
    try:
        return N.cloud_check({**(args.get("conn") or {})})
    except (N.NetError, ValueError, TypeError) as e:
        raise Refused(str(e))


def op_cloud_connect(job, args):
    c = _cloud(args)
    need("rclone", "fusermount3")
    ctx = {}
    if args.get("replace"):
        _undo(N.cloud_off_steps(c), ctx)
    elif is_mounted(c["mount"]):
        raise Refused("A connection with that id already exists here.")
    try:
        run_steps(job, N.cloud_steps(c), ctx)
    except Exception:
        _undo(N.cloud_off_steps(c), ctx)
        raise
    job.d["result"] = {"conn_id": c["id"], "mount": c["mount"]}


def op_cloud_disconnect(job, args):
    c = _cloud(args)
    run_steps(job, N.cloud_off_steps(c), {})
    job.d["result"] = {"conn_id": c["id"]}


def op_cloud_test(job, args):
    c = _cloud(args)
    need("rclone")
    job.plan([{"msg": "Prepare the login"}, {"msg": "Try to open it and list what is there"}])
    job.mark(0, "running")
    tmp = BASE / "work" / f"test-{c['id']}.conf"
    ctx = {}
    try:
        do_write_rclone({"path": str(tmp), "conf": c}, ctx)
        job.mark(0, "done")
        job.mark(1, "running")
        rc, out, err = run(N.test_argv(c["path"], str(tmp)), 60)
    finally:
        tmp.unlink(missing_ok=True)
    listing = [x for x in out.splitlines() if x.strip()][:30]
    if rc == 0:
        job.mark(1, "done")
        job.d["result"] = {"ok": True, "listing": listing, "error": ""}
    else:
        job.mark(1, "failed")
        job.d["result"] = {"ok": False, "listing": [], "error": (err.strip()[-600:] or "It did not answer.")}


def op_pkg_install(job, args):
    pk = [p for p in (args.get("packages") or []) if p in N.PACKAGES]
    if not pk or len(pk) != len(args.get("packages") or []):
        raise Refused("Those are not packages this helper installs.")
    run_steps(job, [{"msg": "Refresh the list of available software", "argv": ["apt-get", "update", "-qq"], "tolerate": True},
                    {"msg": "Install " + ", ".join(pk), "argv": ["apt-get", "install", "-y", "-qq", *pk]}], {})
    job.d["result"] = {"packages": pk}


HANDLERS = {"pool.create": (op_create, "Making a storage pool"), "pool.adopt": (op_adopt, "Using an existing pool"), "pool.release": (op_release, "Taking a pool out of use"),
            "disk.wipe": (op_wipe, "Erasing drives"), "rescan": (op_rescan, "Searching for new drives"), "smart": (op_smart, "Checking drive health"),
            "share.sync": (op_share_sync, "Updating the shared folders"), "net.connect": (op_net_connect, "Connecting network storage"), "net.disconnect": (op_net_disconnect, "Disconnecting network storage"),
            "cloud.connect": (op_cloud_connect, "Connecting cloud storage"), "cloud.disconnect": (op_cloud_disconnect, "Disconnecting cloud storage"), "cloud.test": (op_cloud_test, "Testing the cloud login"),
            "pkg.install": (op_pkg_install, "Installing what is missing")}


def take_request():
    req = BASE / "request" / "req.json"
    work = BASE / "request" / "req.work"
    try:
        os.replace(req, work)
    except FileNotFoundError:
        return None
    try:
        r = json.loads(work.read_text())
    finally:
        work.unlink(missing_ok=True)
    return r


def main_run():
    BASE.joinpath("status").mkdir(parents=True, exist_ok=True)
    lock = open(BASE / "lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        r = take_request()
    except Exception:
        Job("bad", "none").finish("The request could not be read.")
        return 1
    if r is None:
        return 0
    jid, op = str(r.get("id", ""))[:40], r.get("op")
    if not re.fullmatch(r"[a-f0-9]{8,40}", jid) or op not in HANDLERS:
        Job(jid or "bad", str(op)[:30]).finish("That request is not one this helper does.")
        return 1
    fn, title = HANDLERS[op]
    job = Job(jid, op, title)
    try:
        fn(job, r.get("args") or {})
        job.finish()
    except Refused as e:
        job.finish(str(e))
    except Exception as e:
        traceback.print_exc()
        job.finish(f"Something unexpected went wrong: {e}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "run":
        sys.exit(main_run())
    print(__doc__)
