"""Where the drives are. `RealHost` is this server (it reads the drives itself and asks the root helper to change them); `DemoHost` is a made-up server with made-up drives, used by the Hot Staging
Zone and the preview pictures so that every button can be tried without touching a real drive. Both answer the same few questions, so the manager does not know which one it has."""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
import shutil
import subprocess
import time
import secrets
import socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import cmds as C
from . import netcmds as NC

LSBLK = "NAME,KNAME,PATH,TYPE,SIZE,MODEL,SERIAL,ROTA,TRAN,FSTYPE,FSUSED,LABEL,UUID,MOUNTPOINTS,RO,RM,WWN,PTTYPE,VENDOR"
TOOLS = {"mdadm": "mdadm", "sgdisk": "gdisk", "wipefs": "util-linux", "mkfs.ext4": "e2fsprogs", "mkfs.xfs": "xfsprogs", "smartctl": "smartmontools", "partprobe": "parted"}
PATHS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")
# what each part of file sharing needs: {package: program that shows it is installed}
NET_TOOLS = {"samba": "smbd", "nfs-kernel-server": "exportfs", "cifs-utils": "mount.cifs", "nfs-common": "mount.nfs", "open-iscsi": "iscsiadm", "rclone": "rclone", "fuse3": "fusermount3"}
SCAN_PORTS = {"smb": 445, "nfs": 2049, "iscsi": 3260}
GB, TB = 1 << 30, 1 << 40


class HostError(Exception):
    pass


def which(name):
    for d in PATHS:
        p = Path(d) / name
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return ""


def read(p, default=""):
    try:
        return Path(p).read_text().strip()
    except OSError:
        return default


class RealHost:
    demo = False

    def __init__(self, cfg, base=C.HELPER):
        self.cfg, self.base = cfg, Path(base)

    # ---- reading the server (as the ordinary web user: nothing here needs root) ----------------------------------------------------------------
    def snapshot(self):
        try:
            p = subprocess.run(["lsblk", "-J", "-b", "-o", LSBLK], capture_output=True, text=True, timeout=30)
            bds = json.loads(p.stdout)["blockdevices"] if p.returncode == 0 else []
        except (OSError, ValueError, subprocess.TimeoutExpired):
            bds = []
        md = {}
        for d in sorted(Path("/sys/block").glob("md*")):
            m = d / "md"
            if not m.is_dir():
                continue
            members = []
            for dev in sorted(m.glob("dev-*")):
                blk = (dev / "block")
                members.append({"dev": os.path.basename(os.path.realpath(blk)) if blk.exists() else dev.name[4:], "state": read(dev / "state")})
            md[d.name] = {"level": read(m / "level"), "array_state": read(m / "array_state"), "degraded": read(m / "degraded") or "0", "raid_disks": read(m / "raid_disks"),
                          "sync_action": read(m / "sync_action"), "sync_completed": read(m / "sync_completed"), "members": members}
        health = {}
        try:
            health = json.loads((self.base / "status" / "health.json").read_text())
        except (OSError, ValueError):
            pass
        v = Path(self.cfg.vault_dir)
        return {"lsblk": {"blockdevices": bds}, "md": md, "health": health, "protect": [str(v), str(self.cfg.backup_dir), str(v.parent)], "at": time.time()}

    def tools(self):
        return {n: bool(which(n)) for n in TOOLS}

    def tool_packages(self):
        return sorted({TOOLS[n] for n, ok in self.tools().items() if not ok})


    # ---- file sharing, NAS and cloud ---------------------------------------------------------------------------------------------------------
    def packages(self):
        """{package: installed?} for everything the sharing, NAS and cloud features use."""
        return {pkg: bool(which(prog)) for pkg, prog in NET_TOOLS.items()}

    def rclone_version(self):
        exe = which("rclone")
        if not exe:
            return ""
        try:
            out = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=10).stdout
            return out.split()[1].lstrip("v") if out.startswith("rclone") else ""
        except (OSError, IndexError, subprocess.TimeoutExpired):
            return ""

    def services(self):
        out = {}
        for key, unit in (("smb", "smbd"), ("nfs", "nfs-server")):
            try:
                r = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=5)
                out[key] = r.stdout.strip() or "unknown"
            except (OSError, subprocess.TimeoutExpired):
                out[key] = "unknown"
        return out

    def addresses(self):
        """The server's name and its addresses on real networks (not the machines' private ones): [{"ip", "network", "iface"}]."""
        ips = []
        try:
            p = subprocess.run(["ip", "-j", "-4", "addr", "show"], capture_output=True, text=True, timeout=10)
            for ifc in json.loads(p.stdout or "[]"):
                name = ifc.get("ifname", "")
                if name == "lo" or name.startswith(("docker", "veth", "tap", "virbr", "vmos", "br-", "wg", "tailscale")):
                    continue
                for a in ifc.get("addr_info", []):
                    if a.get("scope") == "global" and a.get("local"):
                        net = ipaddress.ip_network(f"{a['local']}/{a.get('prefixlen', 24)}", strict=False)
                        ips.append({"ip": a["local"], "network": str(net), "iface": name})
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
        return {"hostname": socket.gethostname(), "ips": ips}

    def probe(self, host, port, timeout=4.0):
        """Can this server open a connection to host:port? (Is the NAS there, and is the way not blocked?)"""
        try:
            with socket.create_connection((host, int(port)), timeout=timeout):
                return True, ""
        except socket.gaierror:
            return False, "The name does not resolve to an address. Check the spelling, or use the numeric address."
        except socket.timeout:
            return False, "No answer (timed out). The address may be wrong, the device off, or a firewall in the way (some Internet providers block port 445)."
        except OSError as e:
            return False, f"It refused or could not be reached ({e.strerror or e})."

    def net_state(self, conn):
        """(is it connected now, why not) for a NAS or cloud connection."""
        if conn["kind"] == "iscsi":
            return True, ""
        m = conn.get("mount") or NC.mount_for(conn["id"])
        if not os.path.ismount(m):
            return False, "It is not connected right now (the NAS may be off, the network down, or the login refused). Press Reconnect."
        return True, ""

    def discover(self, networks):
        """Look for file servers on the given networks (each at most 1,024 addresses): who answers on SMB (445), NFS (2049) or iSCSI (3260)."""
        targets = []
        for n in networks:
            try:
                net = ipaddress.ip_network(n, strict=False)
            except ValueError:
                continue
            if net.num_addresses > 1024 or not net.is_private:
                continue
            targets += [str(h) for h in net.hosts()]

        def one(ip):
            found = {}
            for k, port in SCAN_PORTS.items():
                try:
                    with socket.create_connection((ip, port), timeout=0.5):
                        found[k] = True
                except OSError:
                    pass
            return ip, found
        out = []
        with ThreadPoolExecutor(max_workers=64) as ex:
            for ip, found in ex.map(one, targets[:2048]):
                if found:
                    out.append({"host": ip, "name": "", "ports": found})
        for d in out:
            try:
                d["name"] = socket.gethostbyaddr(d["host"])[0]
            except OSError:
                pass
        return out

    def exports_of(self, host):
        """The folders an NFS server offers (showmount -e), as a list of paths; [] when it cannot be asked."""
        exe = which("showmount")
        if not exe:
            return []
        try:
            r = subprocess.run([exe, "-e", "--no-headers", host], capture_output=True, text=True, timeout=8)
        except (OSError, subprocess.TimeoutExpired):
            return []
        return [ln.split()[0] for ln in r.stdout.splitlines() if ln.strip().startswith("/")][:50]

    def subfolders(self, base):
        """Folders directly inside a pool or connection (for 'share a folder that is already there'), without the folders Yado One keeps for itself."""
        try:
            return sorted(e.name for e in os.scandir(base) if e.is_dir(follow_symlinks=False) and not e.name.startswith(".") and e.name not in (C.SUB, "lost+found"))[:200]
        except OSError:
            return []

    # ---- the helper -------------------------------------------------------------------------------------------------------------------------------
    def ready(self):
        req = self.base / "request"
        if not req.is_dir():
            return False, "The storage helper is not installed on this server yet."
        if not os.access(req, os.W_OK):
            return False, "Yado One is not allowed to leave requests for the storage helper (restart it after the update: sudo systemctl restart vmos)."
        return True, ""

    def job(self):
        try:
            return json.loads((self.base / "status" / "job.json").read_text())
        except (OSError, ValueError):
            return None

    def submit(self, op, args):
        ok, why = self.ready()
        if not ok:
            raise HostError(why)
        j = self.job()
        if j and j.get("state") == "running" and time.time() - j.get("started", 0) < 6 * 3600:
            raise HostError("Another storage job is running. Wait for it to finish.")
        if (self.base / "request" / "req.json").exists():
            raise HostError("A request is already waiting for the storage helper.")
        jid = secrets.token_hex(8)
        tmp = self.base / "request" / "req.tmp"
        tmp.write_text(json.dumps({"id": jid, "op": op, "args": args}))
        os.replace(tmp, self.base / "request" / "req.json")
        return jid

    # ---- pools --------------------------------------------------------------------------------------------------------------------------------------
    def pool_dir(self, pool):
        if pool["id"] == "system":
            return Path(self.cfg.vault_dir) / "volumes"
        if pool.get("kind") == "network":
            return Path(pool["mount"]) / C.SUB
        return Path(C.mount_of(pool["id"])) / C.SUB

    def available(self, pool):
        d = self.pool_dir(pool)
        if pool.get("kind") == "network":
            if not os.path.ismount(pool["mount"]):
                return False, "The network storage is not connected right now."
            try:
                d.mkdir(exist_ok=True)
            except OSError as e:
                return False, f"Yado One cannot make its folder on that storage ({e.strerror or e}). Let the user “{C.OWNER}” write there on the NAS."
            return (True, "") if os.access(d, os.W_OK) else (False, "Yado One is not allowed to write there.")
        if pool["id"] != "system" and not os.path.ismount(C.mount_of(pool["id"])):
            return False, "It is not mounted (a drive is missing, or it did not start). Check the drives, then restart the server."
        if pool["id"] == "system":
            try:
                d.mkdir(parents=True, exist_ok=True)                 # Yado One's own folder on the server's drive: made the first time it is needed (nothing else ever makes it)
            except OSError as e:
                return False, f"Its folder could not be made ({e.strerror or e})."
        if not d.is_dir():
            return False, "Its folder is missing."
        if not os.access(d, os.W_OK):
            return False, "Yado One is not allowed to write to it."
        return True, ""

    def usage(self, pool):
        d = self.pool_dir(pool)
        try:
            u = shutil.disk_usage(d if d.exists() else d.parent)
            return {"total": u.total, "free": u.free, "used": u.used}
        except OSError:
            return {"total": pool.get("size", 0), "free": 0, "used": 0}


# ---- a made-up server --------------------------------------------------------------------------------------------------------------------------
def _wwn(serial):
    return "0x5000c500" + hashlib.sha1(serial.encode()).hexdigest()[:8]


def _disk(name, size, model, serial, rota, tran, vendor="", children=(), **kw):
    return {"name": name, "kname": name, "path": "/dev/" + name, "type": "disk", "size": size, "model": model, "serial": serial, "rota": rota, "tran": tran, "vendor": vendor, "wwn": _wwn(serial),
            "ro": False, "rm": False, "fstype": None, "label": None, "uuid": None, "mountpoints": [None], "pttype": kw.pop("pttype", None), "children": list(children), **kw}


def _part(name, size, fstype=None, label=None, mounts=(), used=0, children=(), uuid=None):
    return {"name": name, "kname": name, "path": "/dev/" + name, "type": "part", "size": size, "fstype": fstype, "label": label, "uuid": uuid or hashlib.md5(name.encode()).hexdigest()[:8],
            "fsused": used or None, "mountpoints": list(mounts) or [None], "children": list(children)}


class DemoHost:
    """Made-up drives: the system drive, three empty hard disks, an SSD with old Windows data, a fast pair of NVMe drives, an existing RAID 1 mirror, and one more drive that shows up when
    you search for new ones. Making pools, erasing and the rest change this made-up server only (and take a few seconds, like the real thing)."""
    demo = True

    def __init__(self, cfg, root, step_s=0.0, now=time.time):
        self.cfg, self.root, self.step_s, self.now = cfg, Path(root), step_s, now
        self.nodes = [
            _disk("sda", 500 * GB, "Samsung SSD 870", "S5Y1NX0T123456A", False, "sata", "ATA", children=[
                _part("sda1", 1 << 30, "vfat", None, ["/boot/efi"]), _part("sda2", 498 * GB, "ext4", None, ["/", "/var/lib/vmos"], used=64 * GB)], pttype="gpt"),
            _disk("sdb", 4 * TB, "WDC WD40EFZX", "WD-WX12D90ABCD1", True, "sata", "ATA"),
            _disk("sdc", 4 * TB, "WDC WD40EFZX", "WD-WX12D90ABCD2", True, "sata", "ATA"),
            _disk("sdd", 4 * TB, "WDC WD40EFZX", "WD-WX12D90ABCD3", True, "sata", "ATA"),
            _disk("sde", 1 * TB, "Crucial MX500", "2145E4F8A1B2", False, "sata", "ATA", pttype="gpt", children=[_part("sde1", 16 * 1024 * 1024, None), _part("sde2", 1 * TB - 20 * GB, "ntfs", "Old PC Backup", used=412 * GB)]),
            _disk("nvme0n1", 1 * TB // 2, "WD Black SN770", "23044H800111", False, "nvme"),
            _disk("nvme1n1", 1 * TB // 2, "WD Black SN770", "23044H800112", False, "nvme"),
            _disk("sdf", 2 * TB, "Seagate IronWolf", "ZR5A1BCD", True, "sata", "ATA", pttype="gpt", children=[_part("sdf1", 2 * TB - 1 * GB, "linux_raid_member", "yado:archive", children=[
                {"name": "md0", "kname": "md0", "path": "/dev/md0", "type": "raid1", "size": 2 * TB - 2 * GB, "fstype": "ext4", "label": "archive", "uuid": "8c1f0a77", "fsused": 612 * GB, "mountpoints": [None], "children": []}])]),
            _disk("sdg", 2 * TB, "Seagate IronWolf", "ZR5A1BCE", True, "sata", "ATA", pttype="gpt", children=[_part("sdg1", 2 * TB - 1 * GB, "linux_raid_member", "yado:archive", children=[
                {"name": "md0", "kname": "md0", "path": "/dev/md0", "type": "raid1", "size": 2 * TB - 2 * GB, "fstype": "ext4", "label": "archive", "uuid": "8c1f0a77", "fsused": 612 * GB, "mountpoints": [None], "children": []}])]),
        ]
        self.hidden = [_disk("sdh", 8 * TB, "Seagate Exos X18", "ZL2ABCDE", True, "sas", "SEAGATE")]
        self.md = {"md0": {"level": "raid1", "array_state": "clean", "degraded": "0", "raid_disks": "2", "sync_action": "idle", "sync_completed": "none", "members": [{"dev": "sdf1", "state": "in_sync"}, {"dev": "sdg1", "state": "in_sync"}]}}
        self.syncs, self.job_, self.pending, self.health = {}, None, None, {}
        self.down = set()                              # ids of made-up connections that are "not connected" (for tests and the preview pictures)
        self._n = 126

    # ---- file sharing, NAS and cloud (made up) ----------------------------------------------------------------------------------------------
    def packages(self):
        return {pkg: True for pkg in NET_TOOLS}

    def rclone_version(self):
        return "1.68.2"

    def services(self):
        return {"smb": "active", "nfs": "active"}

    def addresses(self):
        return {"hostname": "yado-demo", "ips": [{"ip": "192.168.1.10", "network": "192.168.1.0/24", "iface": "eno1"}]}

    def probe(self, host, port, timeout=4.0):
        if "blocked" in str(host):
            return False, "No answer (timed out). The address may be wrong, the device off, or a firewall in the way (some Internet providers block port 445)."
        return True, ""

    def net_state(self, conn):
        return (False, "It is not connected right now (the NAS may be off, the network down, or the login refused). Press Reconnect.") if conn["id"] in self.down else (True, "")

    def discover(self, networks):
        return [{"host": "192.168.1.20", "name": "ds220.local", "ports": {"smb": True, "nfs": True}}, {"host": "192.168.1.31", "name": "truenas.local", "ports": {"smb": True, "nfs": True, "iscsi": True}},
                {"host": "192.168.1.45", "name": "", "ports": {"smb": True}}]

    def exports_of(self, host):
        return ["/volume1/shared", "/volume1/backups", "/volume1/media"] if host in ("192.168.1.20", "ds220.local") else ["/mnt/tank/data", "/mnt/tank/vm"]

    def subfolders(self, base):
        try:
            return sorted(e.name for e in os.scandir(base) if e.is_dir() and e.name != C.SUB)[:200]
        except OSError:
            return []

    # ---- reading -----------------------------------------------------------------------------------------------------------------------------------
    def snapshot(self):
        self._advance()
        md = copy.deepcopy(self.md)
        for name, t0 in self.syncs.items():
            frac = min(1.0, (self.now() - t0) / 120.0)
            total = 1_000_000
            if frac < 1:
                md[name].update(sync_action="resync", sync_completed=f"{int(total * frac)} / {total}")
            else:
                md[name].update(sync_action="idle", sync_completed="none")
        return {"lsblk": {"blockdevices": copy.deepcopy(self.nodes)}, "md": md, "health": copy.deepcopy(self.health), "protect": ["/var/lib/vmos/vault", "/var/lib/vmos"], "at": self.now()}

    def tools(self):
        return {n: True for n in TOOLS}

    def tool_packages(self):
        return []

    def ready(self):
        return True, ""

    def job(self):
        self._advance()
        return copy.deepcopy(self.job_)

    # ---- changing it (the helper's work, pretended) -----------------------------------------------------------------------------------------
    def submit(self, op, args):
        self._advance()
        if self.job_ and self.job_["state"] == "running":
            raise HostError("Another storage job is running. Wait for it to finish.")
        jid = secrets.token_hex(8)
        steps = self._steps(op, args)
        self.job_ = {"id": jid, "op": op, "title": {"pool.create": "Making a storage pool", "pool.adopt": "Using an existing pool", "pool.release": "Taking a pool out of use", "disk.wipe": "Erasing drives",
                                                  "rescan": "Searching for new drives", "smart": "Checking drive health", "share.sync": "Updating file sharing", "net.connect": "Connecting network storage",
                                                  "net.disconnect": "Disconnecting network storage", "cloud.connect": "Connecting cloud storage", "cloud.disconnect": "Disconnecting cloud storage",
                                                  "cloud.test": "Trying the cloud login", "pkg.install": "Installing what is missing"}[op],
                     "state": "running", "started": self.now(), "ended": 0, "steps": [{"msg": m, "state": "pending"} for m in steps], "error": "", "result": {}}
        self.pending = (op, args, self.now())
        self._advance()
        return jid

    def _steps(self, op, args):
        devs = args.get("devices") or []
        if op == "pool.create":
            return [s["msg"] for s in C.create_steps({"pool_id": args["pool_id"], "level": args["level"], "fs": args["fs"], "devices": devs})[0]]
        if op == "pool.adopt":
            return [s["msg"] for s in C.adopt_steps({"pool_id": args["pool_id"], "dev": args["dev"], "fs": args["fs"]})]
        if op == "pool.release":
            return [s["msg"] for s in C.release_steps({"pool_id": args["pool_id"], "wipe": args.get("wipe"), "array": args.get("array") and "/dev/" + args["array"], "members": args.get("members", []), "disks": [d["path"] for d in devs]})]
        if op == "disk.wipe":
            return [s["msg"] for s in C.wipe_steps({"devices": devs})]
        if op == "rescan":
            return ["Ask the controllers to look for new drives", "Wait for the system to catch up"]
        if op in ("share.sync", "net.connect", "net.disconnect", "cloud.connect", "cloud.disconnect", "cloud.test", "pkg.install"):
            return self._net_steps(op, args)
        return [f"Check {d['name']}" for d in self.nodes if d["type"] == "disk"]

    def _net_steps(self, op, args):
        """The step names the real helper would show, taken from the same builders it uses, so the preview reads like the real thing."""
        try:
            if op == "share.sync":
                shares = [NC.share_check(x) for x in args.get("shares") or []]
                users = [{"name": u["name"], "password": u.get("password") or ""} for u in args.get("users") or []]
                return [x["msg"] for x in NC.sync_steps({"shares": shares, "users": users, "drop_users": args.get("drop_users") or []})]
            if op in ("net.connect", "net.disconnect"):
                c = NC.net_check(args.get("conn") or {})
                return [x["msg"] for x in (NC.net_steps(c) if op == "net.connect" else NC.net_off_steps(c))]
            if op in ("cloud.connect", "cloud.disconnect"):
                c = NC.cloud_check(args.get("conn") or {})
                return [x["msg"] for x in (NC.cloud_steps(c) if op == "cloud.connect" else NC.cloud_off_steps(c))]
        except NC.NetError as e:
            raise HostError(str(e))
        if op == "cloud.test":
            return ["Prepare the login", "Try to open it and list what is there"]
        return ["Update the package list"] + [f"Install {p}" for p in args.get("packages") or []]

    def _advance(self):
        j = self.job_
        if not j or j["state"] != "running":
            return
        el = self.now() - j["started"]
        n = len(j["steps"])
        done = n if self.step_s <= 0 else min(n, int(el / self.step_s))
        for i, s in enumerate(j["steps"]):
            s["state"] = "done" if i < done else "running" if i == done else "pending"
        if done >= n:
            op, args, _ = self.pending
            self.pending = None
            try:
                j["result"] = self._apply(op, args)
                j.update(state="done", ended=self.now())
            except HostError as e:
                j.update(state="failed", ended=self.now(), error=str(e))

    def _find(self, path):
        for d in self.nodes:
            if d["path"] == path:
                return d
        raise HostError(f"{path} is not a drive on this server any more.")

    def _apply(self, op, args):
        if op == "rescan":
            self.nodes += self.hidden
            self.hidden = []
        elif op == "smart":
            for d in self.nodes:
                self.health[d["name"]] = {"ok": True, "temp": 31 + (len(d["name"]) * 3) % 12, "hours": 800 + int(hashlib.md5(d["serial"].encode()).hexdigest(), 16) % 4000, "realloc": 0, "pending": 0, "used_pct": 4 if d["tran"] == "nvme" else None, "note": "", "at": self.now()}
            if "sdc" in self.health:
                self.health["sdc"].update(realloc=24, pending=2)
        elif op == "disk.wipe":
            for dev in args["devices"]:
                d = self._find(dev["path"])
                if any(C.mounts_of(n) for n, _ in C.walk(d)):
                    raise HostError(f"{dev['path']} is in use.")
                d.update(children=[], pttype=None)
        elif op == "pool.create":
            return self._create(args)
        elif op == "pool.adopt":
            mp, uuid = C.mount_of(args["pool_id"]), ""
            for b in self.nodes:
                for n, _ in C.walk(b):
                    if n["path"] == args["dev"] and n.get("fstype") == args["fs"]:
                        n["mountpoints"], uuid = [mp], n.get("uuid") or ""
            if not uuid:
                raise HostError("That filesystem is not here any more.")
            return {"pool_id": args["pool_id"], "mount": mp, "device": args["dev"], "uuid": uuid, "fs": args["fs"]}
        elif op == "pool.release":
            self._release(args)
            return {"pool_id": args["pool_id"], "wiped": bool(args.get("wipe"))}
        elif op == "share.sync":
            return {"shares": [x.get("id") for x in args.get("shares") or []], "users": [u.get("name") for u in args.get("users") or []]}
        elif op in ("net.connect", "cloud.connect"):
            c = (NC.net_check if op == "net.connect" else NC.cloud_check)(args.get("conn") or {})
            self.down.discard(c["id"])
            return {"conn_id": c["id"], "mount": c.get("mount", ""), "kind": c["kind"]}
        elif op in ("net.disconnect", "cloud.disconnect"):
            return {"conn_id": (args.get("conn") or {}).get("id", "")}
        elif op == "cloud.test":
            return {"ok": True, "listing": ["Documents/", "Photos/", "Backups/", "notes.txt", "report-2026.pdf"], "error": ""}
        elif op == "pkg.install":
            return {"installed": list(args.get("packages") or [])}
        return {}

    def _create(self, a):
        pid, level, devs = a["pool_id"], a["level"], a["devices"]
        md = C.LEVELS[level]["md"]
        mp, name = C.mount_of(pid), f"md{self._n}"
        members = []
        for dev in devs:
            d = self._find(dev["path"])
            if any(C.mounts_of(n) for n, _ in C.walk(d)):
                raise HostError(f"{dev['path']} is in use.")
            pn = C.short(C.part_path(dev["path"]))
            part = _part(pn, d["size"] - (C.OVERHEAD + (C.HEADROOM if md else 0)), "linux_raid_member" if md else a["fs"], C.label_of(pid), [] if md else [mp])
            d.update(children=[part], pttype="gpt")
            members.append(part)
        if md:
            self._n += 1
            size = C.usable(level, [p["size"] for p in members])
            for p in members:
                p["children"] = [{"name": name, "kname": name, "path": "/dev/" + name, "type": level, "size": size, "fstype": a["fs"], "label": C.label_of(pid), "uuid": hashlib.md5(pid.encode()).hexdigest()[:8],
                                  "fsused": None, "mountpoints": [mp], "children": []}]
            self.md[name] = {"level": level, "array_state": "clean", "degraded": "0", "raid_disks": str(len(devs)), "sync_action": "idle", "sync_completed": "none",
                             "members": [{"dev": p["name"], "state": "in_sync"} for p in members]}
            if level in ("raid1", "raid5", "raid6", "raid10"):
                self.syncs[name] = self.now()
        return {"pool_id": pid, "mount": mp, "device": C.array_of(pid) if md else C.part_path(devs[0]["path"]), "uuid": hashlib.md5(pid.encode()).hexdigest()[:8], "array": name if md else "", "fs": a["fs"],
                "level": level, "members": [C.part_path(d["path"]) for d in devs]}

    def _release(self, a):
        mp = C.mount_of(a["pool_id"])
        for b in self.nodes:
            for n, _ in C.walk(b):
                if mp in C.mounts_of(n):
                    n["mountpoints"] = [None]
        if a.get("wipe"):
            for dev in a.get("devices") or []:
                self._find(dev["path"]).update(children=[], pttype=None)
            if a.get("array"):
                self.md.pop(a["array"], None)
                self.syncs.pop(a["array"], None)

    # ---- pools -------------------------------------------------------------------------------------------------------------------------------------
    def pool_dir(self, pool):
        if pool["id"] == "system":
            return Path(self.cfg.vault_dir) / "volumes"
        return self.root / pool["id"]

    def available(self, pool):
        if pool.get("kind") == "network":
            if pool.get("conn") in self.down:
                return False, "The network storage is not connected right now."
            self.pool_dir(pool).mkdir(parents=True, exist_ok=True)
            return True, ""
        if pool["id"] != "system" and not any(C.mount_of(pool["id"]) in C.mounts_of(n) for b in self.nodes for n, _ in C.walk(b)):
            return False, "It is not mounted."
        self.pool_dir(pool).mkdir(parents=True, exist_ok=True)
        return True, ""

    def usage(self, pool):
        if pool["id"] == "system":
            u = shutil.disk_usage(self.cfg.vault_dir)
            return {"total": u.total, "free": u.free, "used": u.used}
        total = int(pool.get("size") or (2 * TB if pool.get("kind") == "network" else 0))
        used = int(total * 0.031)
        return {"total": total, "free": total - used, "used": used}
