#!/usr/bin/env python3
"""Yado One SmartSecurity watcher for Linux.

Run it once as root:   sudo python3 vmos-sensor.py
It tells your Yado One server what this machine is doing: which programs run and who started them, which program owns which connection (looked at every 20 seconds, so the server can tell
how much each program sends and takes: the amounts themselves are counted at the server, not here), what is set to start by itself, and whether the decoy files are touched. It reports
every five minutes and at start-up (a systemd timer). It changes nothing but the two hidden decoy files it puts in each person's Documents folder, and never runs commands from the server.
It talks only to the Yado One server named below, over a connection checked against the server's own certificate.
Remove it with:  sudo python3 /usr/local/lib/yado-sensor/sensor.py uninstall
"""
import errno
import glob
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import time
import urllib.parse

VERSION = @@VERSION@@
URL = "@@URL@@"
PIN = "@@PIN_SHA256@@"
CODE = "@@CODE@@"
CONF_DIR = os.environ.get("YADO_SENSOR_CONF", "/etc/yado-sensor")
LIB_DIR = os.environ.get("YADO_SENSOR_DIR", "/usr/local/lib/yado-sensor")
CONF = os.path.join(CONF_DIR, "sensor.json")
STATE = os.path.join(CONF_DIR, "state.json")
HOMES = os.environ.get("YADO_SENSOR_HOMES", "/home")
DECOYS = {".Passwords - backup.txt": "Old passwords, DO NOT SHARE\nbank portal: fin-admin / Winter#2026!\n", ".Payroll 2026 (confidential).csv": "name,iban,salary\nJ. Smith,GB00DECOY00000000000000,52000\n"}
SYSTEM = ("/usr/", "/bin/", "/sbin/", "/lib", "/opt/", "/snap/", "/nix/", "/var/lib/snapd/", "/var/lib/flatpak/")        # where the system's own, packaged programs live
ROUNDS, EVERY = 12, 20             # looks at the connections in one run, and the seconds between them


class ServerSaid(RuntimeError):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status


def primary_mac():
    """A stable hardware fingerprint for this machine: the first real network card's address. It is unique per machine
    (Yado One gives every machine its own), so when a machine is built from a template the copy's fingerprint differs from
    the original's, which is how the watcher knows it has become a new machine and must enrol again as itself."""
    try:
        for name in sorted(os.listdir("/sys/class/net")):
            if name == "lo":
                continue
            try:
                mac = open(f"/sys/class/net/{name}/address").read().strip()
            except OSError:
                continue
            if mac and mac != "00:00:00:00:00:00":
                return mac
    except OSError:
        pass
    return ""


def reenrol(conf, mac=""):
    """Enrol with no one-time code: the server knows which machine this is from the address the request comes in on."""
    r = post(conf, "/smart/enrol/auto", {"host": os.uname().nodename, "os": "Linux"})
    conf["token"] = f"{r['id']}.{r['secret']}"
    conf["mac"] = mac or primary_mac()
    with open(CONF, "w") as f:                                       # the token file is kept writable by root (0600) so re-enrolment can rotate it; it is never made immutable
        json.dump(conf, f)
    os.chmod(CONF, 0o600)


UNITS = ("/etc/systemd/system/yado-sensor.service", "/etc/systemd/system/yado-sensor.timer")


def harden(dst):
    """Best-effort: stop a non-privileged user or ordinary malware from changing, stopping or removing the watcher. Files are
    owned by root with tight modes, and the program and its service files are made immutable (`chattr +i`) so even a careless
    root script cannot quietly rewrite them. It does NOT stop a determined root user — real protection against root needs a
    signed kernel module, which this watcher is not; a watcher that is silenced anyway is noticed by the server (it stops
    reporting), which isolates the machine. Only a repair re-run (which clears immutability first) may change these files."""
    for p, mode in ((CONF_DIR, 0o700), (LIB_DIR, 0o755), (dst, 0o700), (CONF, 0o600)):
        try:
            os.chown(p, 0, 0)
            os.chmod(p, mode)
        except OSError:
            pass
    for p in (dst,) + UNITS:
        sh(["chattr", "+i", p])                                      # best-effort; silently ignored on a filesystem that does not support it


def post(conf, path, body, token=None):
    u = urllib.parse.urlsplit(conf["url"])
    https = u.scheme == "https"
    port = u.port or (443 if https else 80)
    if https:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        c = http.client.HTTPSConnection(u.hostname, port, timeout=60, context=ctx)
    else:
        c = http.client.HTTPConnection(u.hostname, port, timeout=60)
    try:
        c.connect()
        if https and conf.get("pin") and hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest().upper() != conf["pin"].upper():
            raise RuntimeError("This is not the Yado One server (its certificate is not the one expected). Nothing was sent.")
        data = json.dumps(body).encode()
        h = {"Content-Type": "application/json", "X-VMOS": "1", "Content-Length": str(len(data))}
        if token:
            h["Authorization"] = "Bearer " + token
        c.request("POST", path, data, h)
        r = c.getresponse()
        raw = r.read(4 << 20)
        out = json.loads(raw or b"{}")
        if r.status >= 400:
            raise ServerSaid(r.status, out.get("error") or f"The server said {r.status}.")
        return out
    finally:
        c.close()


def sh(argv, timeout=30):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, env=dict(os.environ, LC_ALL="C"))
        return p.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"decoys": [], "last": 0}


# ---- the decoys ----------------------------------------------------------------------------------------------------------------------------------------
# This part runs as root inside folders that ordinary people (and whatever runs as them) can write to. So nothing here ever follows a link: a link planted under a decoy's name, or in
# place of the Documents folder, must not make root create, read, hand over or delete a file somewhere else. Every file is reached through the opened folder, never by its full name.
def _folder(d, owner=None):
    """An open handle on a folder that really is a folder (not a link to one), or None. owner: it must belong to this user id."""
    try:
        fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return None
    if owner is not None and os.fstat(fd).st_uid != owner:
        os.close(fd)
        return None
    return fd


def _sha(dfd, name):
    """The fingerprint of a decoy; "missing" when nothing is there; "other" when what is there is not an ordinary small file (a link, a pipe, something huge): never followed, never read."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    except OSError as e:
        return "missing" if e.errno == errno.ENOENT else "other"
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_size > 65536:
            return "other"
        return hashlib.sha256(os.read(fd, 65536)).hexdigest()
    finally:
        os.close(fd)


def _make(dfd, name, text):
    """Create a decoy that is not there: only as a new file (never through a link somebody put under that name), handed to the folder's owner by the open file, not by its name."""
    own = os.fstat(dfd)
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
    try:
        os.write(fd, text.encode())
        os.fchown(fd, own.st_uid, own.st_gid)                         # it looks like the person's own file, and a program running as that person can change it (which is the point)
    finally:
        os.close(fd)


def place_decoys(st):
    items = []
    for home in glob.glob(os.path.join(HOMES, "*")):
        try:
            h = os.lstat(home)
        except OSError:
            continue
        if not stat.S_ISDIR(h.st_mode):
            continue
        d = os.path.join(home, "Documents")
        dfd = _folder(d, h.st_uid)                                    # only where a person keeps documents (their own, real folder); no folder is made for it
        if dfd is None:
            continue
        try:
            for n, t in DECOYS.items():
                try:
                    got = _sha(dfd, n)
                    if got == "missing":
                        _make(dfd, n, t)
                        got = _sha(dfd, n)
                    if got not in ("missing", "other"):
                        items.append({"path": os.path.join(d, n), "sha": got})
                except OSError:
                    pass                                              # (something else sits under that name: left alone, and not watched)
        finally:
            os.close(dfd)
    st["decoys"] = items


def check_decoys(st):
    out, keep = [], []
    for d in st.get("decoys", []):
        folder, name = os.path.split(d["path"])
        if not os.path.lexists(folder):
            continue                                                  # the whole folder is gone (the person's home was removed): not a sign, and no longer watched
        dfd = _folder(folder)
        if dfd is None:
            out.append({"name": name, "what": "deleted"})             # the folder was swapped for a link to somewhere else: the decoy is out of reach, which is worth saying once
            continue
        try:
            keep.append(d)
            got = _sha(dfd, name)
            if got == "missing":
                out.append({"name": name, "what": "renamed" if any(x.startswith(name) for x in os.listdir(dfd)) else "deleted"})
            elif got != d["sha"]:
                out.append({"name": name, "what": "changed"})
        except OSError:
            pass
        finally:
            os.close(dfd)
    st["decoys"] = keep
    return out


def rearm(st, reported):
    """After the server has taken a report about a touched decoy, the tripwire is set again: a missing one is put back, a changed one is remembered as it is now (it is left as it is, for
    whoever examines the machine). The next change counts again."""
    names = {r["name"] for r in reported}
    for d in st.get("decoys", []):
        folder, name = os.path.split(d["path"])
        if name not in names:
            continue
        dfd = _folder(folder)
        if dfd is None:
            continue
        try:
            got = _sha(dfd, name)
            if got == "missing" and name in DECOYS:
                _make(dfd, name, DECOYS[name])
                got = _sha(dfd, name)
            if got not in ("missing", "other"):
                d["sha"] = got
        except OSError:
            pass
        finally:
            os.close(dfd)


def boot_time():
    """When this machine started (the same number at every run, so the server can tell a new start from the last one)."""
    try:
        with open("/proc/stat") as f:
            for ln in f:
                if ln.startswith("btime "):
                    return float(ln.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return float(int(time.time() - float(open("/proc/uptime").read().split()[0])) // 60 * 60)


def look(byp, socks, conns):
    """One look at the connections: which program holds which one (local port and kind are what the server matches against its own count)."""
    for proto, argv in (("tcp", ["ss", "-tnpH", "state", "established"]), ("udp", ["ss", "-unpH"])):
        for ln in sh(argv).splitlines():
            f = ln.split()
            m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', ln)
            if len(f) < 4 or not m:
                continue
            i = 3 if proto == "udp" else 2                            # (udp lines carry the state first)
            local, peer = (f[i], f[i + 1]) if len(f) > i + 1 else ("", "")
            lport = local.rpartition(":")[2]
            host, _, port = peer.rpartition(":")
            host = host.strip("[]")
            if not lport.isdigit() or host in ("127.0.0.1", "::1"):
                continue
            name, pid = m.group(1), m.group(2)
            path = byp.get(pid, {}).get("path", "")
            signed = path.startswith(SYSTEM)
            socks[(proto, int(lport), pid)] = {"t": proto, "l": int(lport), "n": name, "p": path, "s": signed}
            if proto == "tcp" and port.isdigit():
                conns[(pid, host, port)] = {"proc": name, "path": path, "dst": host, "port": int(port), "host": "", "signed": signed}


def gather(st, rounds=ROUNDS):
    procs, byp = [], {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{pid}/stat") as f:
                s = f.read()
            name = s[s.index("(") + 1:s.rindex(")")]
            ppid = s[s.rindex(")") + 2:].split()[1]
            exe = os.path.realpath(f"/proc/{pid}/exe") if os.access(f"/proc/{pid}/exe", os.R_OK) else ""
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
            byp[pid] = {"name": name, "path": exe, "ppid": ppid, "cmd": cmd}
        except (OSError, ValueError):
            continue
    for pid, p in byp.items():
        procs.append({"name": p["name"], "path": p["path"], "parent": byp.get(p["ppid"], {}).get("name", ""), "cmd": p["cmd"][:600], "signed": p["path"].startswith(SYSTEM)})
    socks, conns, looked = {}, {}, 0
    for i in range(max(1, rounds)):
        if i:
            time.sleep(EVERY)
        look(byp, socks, conns)
        looked += 1
    persist = []
    for pat in ("/etc/cron.d/*", "/var/spool/cron/*", "/var/spool/cron/crontabs/*", "/etc/systemd/system/*.service", "/etc/rc.local"):
        for p in glob.glob(pat):
            try:
                txt = open(p, errors="replace").read(400).replace("\n", " ")
            except OSError:
                continue
            if os.path.basename(p) == "yado-sensor.service":
                continue
            persist.append({"kind": "cron" if "cron" in pat else "service", "name": os.path.basename(p), "path": txt})
    up = float(open("/proc/uptime").read().split()[0])
    return {"v": 1, "sensor": str(VERSION), "host": os.uname().nodename, "os": "Linux", "boot": boot_time(), "uptime": int(up), "procs": procs[:600], "conns": list(conns.values())[:800], "socks": list(socks.values())[:3000], "names": {}, "sampled": looked, "dns": [], "persist": persist[:300], "cmds": [],
            "files": {"renamed_per_min": 0, "new_ext": []}, "rate": {"spawn_per_min": 0, "dns_per_min": 0, "files_per_min": 0}, "decoys": check_decoys(st)}


def install():
    if os.geteuid() != 0:
        sys.exit("Run this as root (sudo).")
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    os.makedirs(LIB_DIR, exist_ok=True)
    conf = {"url": URL, "pin": PIN}
    r = post(conf, "/smart/enrol", {"code": CODE, "host": os.uname().nodename})
    conf["token"] = f"{r['id']}.{r['secret']}"
    conf["mac"] = primary_mac()
    with open(CONF, "w") as f:
        json.dump(conf, f)
    os.chmod(CONF, 0o600)
    src = open(os.path.abspath(__file__)).read().replace(f'CODE = "{CODE}"', 'CODE = ""')
    dst = os.path.join(LIB_DIR, "sensor.py")
    sh(["chattr", "-i", dst])                                         # a repair re-run must be able to overwrite a program that an earlier install made immutable (no-op the first time)
    with open(dst, "w") as f:
        f.write(src)
    st = load_state()
    place_decoys(st)
    json.dump(st, open(STATE, "w"))
    if not os.environ.get("YADO_SENSOR_NOSERVICE"):
        open("/etc/systemd/system/yado-sensor.service", "w").write(f"[Unit]\nDescription=Yado One SmartSecurity sensor\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 {dst} run\n")
        open("/etc/systemd/system/yado-sensor.timer", "w").write("[Unit]\nDescription=Yado One SmartSecurity sensor\n\n[Timer]\nOnBootSec=45s\nOnUnitActiveSec=5min\n\n[Install]\nWantedBy=timers.target\n")
        sh(["systemctl", "daemon-reload"])
        sh(["systemctl", "enable", "--now", "yado-sensor.timer"])
        harden(dst)
    print("Yado One SmartSecurity is set up on this machine. It reports at start-up and every five minutes.")
    run(1)


def run(rounds=ROUNDS):
    with open(CONF) as f:
        conf = json.load(f)
    st = load_state()
    cur = primary_mac()
    if not conf.get("token") or (cur and conf.get("mac") and cur != conf["mac"]):
        reenrol(conf, cur)                                            # this machine's hardware identity is not the one we enrolled under (it was built from a template, or moved): become ourselves again BEFORE reporting, so our data is never recorded against the machine we were copied from
    body = gather(st, rounds)
    try:
        post(conf, "/smart/report", body, conf["token"])             # (anything but a yes from the server stops here: what was seen is kept and sent again next time)
    except ServerSaid as e:
        if e.status in (401, 403):                                   # not recognised, or the server does not believe this is the machine the token names: enrol again as whoever we are now, then report
            reenrol(conf, cur)
            post(conf, "/smart/report", body, conf["token"])
        else:
            raise
    rearm(st, body["decoys"])
    st["last"] = time.time()
    json.dump(st, open(STATE, "w"))


def uninstall():
    for p in UNITS + (os.path.join(LIB_DIR, "sensor.py"),):
        sh(["chattr", "-i", p])                                      # an administrator removing the watcher is allowed to: clear the immutable flag the hardening set, so the files can go
    sh(["systemctl", "disable", "--now", "yado-sensor.timer"])
    for p in UNITS:
        try:
            os.unlink(p)
        except OSError:
            pass
    for d in load_state().get("decoys", []):
        folder, name = os.path.split(d["path"])
        dfd = _folder(folder)
        if dfd is None:
            continue
        try:
            if name in DECOYS and _sha(dfd, name) != "other":
                os.unlink(name, dir_fd=dfd)                           # only the decoy itself, in the folder it was put in
        except OSError:
            pass
        finally:
            os.close(dfd)
    shutil.rmtree(CONF_DIR, ignore_errors=True)
    shutil.rmtree(LIB_DIR, ignore_errors=True)
    print("The SmartSecurity watcher and its decoy files were removed.")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ("install" if CODE else "run")
    {"install": install, "run": run, "quick": lambda: run(1), "uninstall": uninstall}.get(mode, run)()
