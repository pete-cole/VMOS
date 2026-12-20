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
import json
import os
import pwd
import re
import subprocess
import sys
import time
import traceback
from pathlib import Path

try:
    import storcmds as C
except ImportError:                                         # run from the source tree (tests)
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vmos" / "stor"))
    import cmds as C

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
def run(argv, timeout=6 * 3600):
    """(return code, stdout, stderr). Replaced by the tests."""
    env = {**os.environ, "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)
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


HANDLERS = {"pool.create": (op_create, "Making a storage pool"), "pool.adopt": (op_adopt, "Using an existing pool"), "pool.release": (op_release, "Taking a pool out of use"),
            "disk.wipe": (op_wipe, "Erasing drives"), "rescan": (op_rescan, "Searching for new drives"), "smart": (op_smart, "Checking drive health")}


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
