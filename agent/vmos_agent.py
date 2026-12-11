#!/usr/bin/env python3
"""VMOS guest agent. Runs INSIDE a guest VM and talks to the VMOS host over a virtio-serial port (org.vmos.agent).

What it does
  host -> guest   writes files you edited offline (or transferred from another VM) straight into the guest filesystem
  guest -> host   anything you drop into the outbox folder is offered to the host (an admin still approves any transfer)
  security        (version 2) lists the installed software so it can be checked against vulnerability databases, installs the
                  security updates the administrator picked, and restarts the machine when asked

What it deliberately does NOT do: run commands of the host's choosing, open shells, or read files the host did not ask it to write.
The channel has no "run this" message. The three security requests are fixed operations whose arguments are checked against strict
patterns (package names, update numbers) and never reach a shell, so a compromised host-side parser cannot become remote code
execution inside the guest.

Standard library only. Python 3.8+. Linux (tested) and Windows (written, untested).
"""
import base64
import collections
import gzip
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

VERSION = 3
MAX_FRAME = 512 * 1024
CHUNK = 96 * 1024
IS_WIN = os.name == "nt"
DEFAULT_PORT = r"\\.\Global\org.vmos.agent" if IS_WIN else "/dev/virtio-ports/org.vmos.agent"
DEFAULT_CONF = r"C:\ProgramData\VMOS\agent.json" if IS_WIN else "/etc/vmos-agent.json"
DEFAULT_INBOX = r"C:\ProgramData\VMOS\Inbox" if IS_WIN else "/var/lib/vmos-agent/inbox"
DEFAULT_OUTBOX = r"C:\ProgramData\VMOS\Outbox" if IS_WIN else "/var/spool/vmos/outbox"
MAX_PUT = 512 << 20


def log(*a):
    print("vmos-agent:", *a, file=sys.stderr, flush=True)


class ProtocolError(Exception):
    pass


# ---------------------------------------------------------------------------------------------------- transport
class Chan:
    """Length-prefixed JSON frames over a char device or a connected socket."""

    def __init__(self, port=None, sock=None):
        self.lock = threading.Lock()
        if sock is None and not IS_WIN and os.path.exists(port) and stat.S_ISSOCK(os.stat(port).st_mode):
            sock = socket.socket(socket.AF_UNIX)
            sock.connect(port)
        if sock is not None:
            self.sock, self.f = sock, None
        else:
            self.sock, self.f = None, open(port, "r+b", buffering=0)

    def _readn(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf)) if self.sock else self.f.read(n - len(buf))
            if not chunk:
                raise EOFError("channel closed")
            buf += chunk
        return bytes(buf)

    def recv(self):
        ln = struct.unpack(">I", self._readn(4))[0]
        if ln > MAX_FRAME:
            raise ProtocolError("frame too large")
        try:
            msg = json.loads(self._readn(ln))
        except ValueError:
            raise ProtocolError("bad json")
        if not isinstance(msg, dict) or not isinstance(msg.get("t"), str):
            raise ProtocolError("bad message")
        return msg

    def send(self, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        data = struct.pack(">I", len(data)) + data
        with self.lock:
            if self.sock:
                self.sock.sendall(data)
            else:
                mv = memoryview(data)
                while mv:
                    mv = mv[self.f.write(mv):]

    def close(self):
        try:
            (self.sock or self.f).close()
        except Exception:
            pass


# ------------------------------------------------------------------------------------------ filesystem mapping
def variants(h):
    """A filesystem id may be reported with either byte order by different tools; try both."""
    h = h.lower().replace("-", "")
    try:
        return {h, bytes(reversed(bytes.fromhex(h))).hex()}
    except ValueError:
        return {h}


def linux_roots(mountinfo="/proc/self/mountinfo", by_uuid="/dev/disk/by-uuid"):
    """{fsid_hex: mount point}. fsid is the filesystem UUID, the same value the host read from the disk."""
    uuid_of = {}
    try:
        for name in os.listdir(by_uuid):
            uuid_of[os.path.realpath(os.path.join(by_uuid, name))] = name
    except OSError:
        pass
    roots = {}
    try:
        lines = open(mountinfo).read().splitlines()
    except OSError:
        return roots
    for ln in lines:
        left, _, right = ln.partition(" - ")
        f, r = left.split(), right.split()
        if len(f) < 5 or len(r) < 2:
            continue
        mp, dev = f[4].replace("\\040", " "), os.path.realpath(r[1])
        u = uuid_of.get(dev)
        if u:
            for v in variants(u):
                if v not in roots or len(mp) < len(roots[v]):      # bind mounts: prefer the shallowest mount point
                    roots[v] = mp
    return roots


def windows_roots():  # pragma: no cover - untested: needs a Windows guest
    import ctypes
    roots = {}
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    for i in range(26):
        if mask >> i & 1:
            drive = f"{chr(65 + i)}:\\"
            serial = ctypes.c_uint32()
            if ctypes.windll.kernel32.GetVolumeInformationW(drive, None, 0, ctypes.byref(serial), None, None, None, 0):
                for v in variants(f"{serial.value:08x}"):
                    roots[v] = drive
    return roots


def safe_join(root, rel):
    rel = rel.replace("\\", "/").replace("\x00", "")
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        raise ValueError("unsafe path")
    return os.path.join(root, *parts)


def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def atomic_write(dest, data):
    d = os.path.dirname(dest)
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, "." + os.path.basename(dest) + ".vmos-tmp")
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.path.exists(dest):                                   # keep the permissions and owner of the file being replaced
            shutil.copystat(dest, tmp)
            if not IS_WIN and os.geteuid() == 0:
                st = os.stat(dest)
                os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


# ------------------------------------------------------------------------------------- files dropped on the machine's screen
# The host hands over a file the person dropped on the screen (or pasted there). It is saved where the person will see it: the Desktop of whoever is at
# the screen (a folder named "drop_folder" in the config file overrides that). It never replaces a file that is already there, and the name is cut down to a
# plain file name here too: nothing in the message chooses a folder.
DROP_BAD = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')
DROP_WIN_PS = r"""
$d = $null
try {
  $u = (Get-CimInstance Win32_ComputerSystem).UserName
  if ($u) {
    $sid = (New-Object System.Security.Principal.NTAccount($u)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    $p = (Get-ItemProperty -LiteralPath "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid").ProfileImagePath
    $c = Join-Path $p 'Desktop'
    if (Test-Path -LiteralPath $c) { $d = $c }
  }
} catch {}
if (-not $d) { $d = Join-Path $env:PUBLIC 'Desktop' }
Write-Output ('DESKTOP|' + $d)
"""


def drop_name(name):
    name = os.path.basename(str(name).replace("\\", "/"))
    name = DROP_BAD.sub("_", name).strip().rstrip(". ")
    return name[:200] if name else "file"


def free_name(folder, name):
    """`name`, or `name (2).ext`, `name (3).ext` ... when something by that name is already there: a drop never replaces a file."""
    base, ext = os.path.splitext(name)
    cand, n = name, 1
    while os.path.lexists(os.path.join(folder, cand)):
        n += 1
        if n > 999:
            raise OSError("too many files with that name")
        cand = f"{base} ({n}){ext}"
    return cand


def linux_screen_user(run_user="/run/user", lookup=None, everyone=None):
    """(uid, gid, home) of the person at the screen: a user with a login session (one with a graphical session first), else the first ordinary user."""
    import pwd
    lookup = lookup or pwd.getpwuid
    try:
        uids = sorted(int(n) for n in os.listdir(run_user) if n.isdigit())
    except OSError:
        uids = []
    found = []
    for uid in uids:
        try:
            pw = lookup(uid)
        except KeyError:
            continue
        if uid >= 1000 and os.path.isdir(pw.pw_dir):
            gui = any(os.path.exists(os.path.join(run_user, str(uid), n)) for n in ("wayland-0", "gdm"))
            found.append((not gui, uid, pw))
    if not found:
        for pw in (everyone or pwd.getpwall)():
            if pw.pw_uid >= 1000 and pw.pw_uid < 60000 and os.path.isdir(pw.pw_dir):
                found.append((True, pw.pw_uid, pw))
    if not found:
        return None
    pw = sorted(found, key=lambda f: (f[0], f[1]))[0][2]
    return pw.pw_uid, pw.pw_gid, pw.pw_dir


def drop_folder_linux(**kw):
    u = linux_screen_user(**kw)
    if not u:
        return "/var/lib/vmos-agent/drops", None
    uid, gid, home = u
    desk = os.path.join(home, "Desktop")
    return (desk if os.path.isdir(desk) else home), (uid, gid)


def drop_folder_windows(run=None):  # pragma: no cover - untested: needs a Windows guest
    public = os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public"), "Desktop")
    try:
        rc, out = (run or powershell)(DROP_WIN_PS, timeout=60)
        for ln in out.splitlines():
            if ln.startswith("DESKTOP|") and os.path.isdir(ln[8:].strip()):
                return ln[8:].strip(), None
    except Exception:
        pass
    return public, None


# ------------------------------------------------------------------------------------- software survey and patching
# The host may ask for exactly three things: a list of what is installed (scan), the installation of named security updates
# (patch) and a restart (restart). Every argument is checked against a strict pattern here (the host checks it too), nothing a
# request contains is ever handed to a shell, and the scripts that are run are fixed text in this file. There is still no message
# that runs a command of the host's choosing.
CAPS = ["scan", "patch", "restart", "drop"]
MAX_PLAN_ITEMS = 200
MAX_RPC = 4 << 20
DEB_NAME = re.compile(r"^[a-z0-9][a-z0-9+.\-]{0,99}\Z")
KB_RE = re.compile(r"^\d{6,8}\Z")
APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1", "APT_LISTCHANGES_FRONTEND": "none", "LC_ALL": "C"}


def run_cmd(argv, timeout=600, env=None, on_line=None, keep=400, limit=16 << 20):
    """Run a program (never through a shell). Returns (exit code, output). -1: could not start, -2: ran out of time.
    keep: number of last lines kept (None = all, up to `limit` bytes). Every line is also passed to on_line."""
    e = dict(os.environ)
    e.update(env or {})
    kw = {"creationflags": 0x08000000} if IS_WIN else {}                      # CREATE_NO_WINDOW
    try:
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=e, **kw)
    except OSError as ex:
        return -1, f"could not start {argv[0]}: {ex}"
    out, size, late = collections.deque(maxlen=keep), 0, []

    def kill():
        late.append(1)
        p.kill()
    timer = threading.Timer(timeout, kill)
    timer.start()
    try:
        for raw in iter(p.stdout.readline, b""):
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            size += len(raw)
            if size <= limit:
                out.append(line)
            if on_line:
                on_line(line)
        rc = p.wait()
    finally:
        timer.cancel()
        p.stdout.close()
    return (-2 if late else rc), "\n".join(out)


def read_text(path, n=1 << 16):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(n)
    except OSError:
        return ""


def tail_text(out, n=1500):
    return out[-n:] if len(out) > n else out


def plan_clean(plan):
    """The host's request for a patch, refused whole if anything in it is not exactly what it should be."""
    if not isinstance(plan, dict):
        raise ValueError("refused: the plan is not in the expected form")
    debs, kbs = plan.get("debs") or [], plan.get("kbs") or []
    if not isinstance(debs, list) or not isinstance(kbs, list) or len(debs) + len(kbs) > MAX_PLAN_ITEMS:
        raise ValueError("refused: too many items in the plan")
    for d in debs:
        if not isinstance(d, str) or not DEB_NAME.match(d):
            raise ValueError("refused: not a valid package name")
    for k in kbs:
        if not isinstance(k, str) or not KB_RE.match(k):
            raise ValueError("refused: not a valid update number")
    if not debs and not kbs:
        raise ValueError("refused: the plan names nothing to install")
    return {"debs": sorted(set(debs)), "kbs": sorted(set(kbs)), "restart": plan.get("restart") is True, "refresh": plan.get("refresh", True) is not False}


# -- Linux
DPKG_FMT = "${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n"
KERNEL_PKG = re.compile(r"^linux-(?:image|image-unsigned|modules|modules-extra|headers|tools|cloud-tools|buildinfo)-(\d+\.\d.*)\Z")


def parse_os_release(txt):
    d = {}
    for ln in txt.splitlines():
        k, eq, v = ln.partition("=")
        if eq and re.match(r"^[A-Z][A-Z0-9_]*$", k.strip()):
            d[k.strip()] = v.strip().strip('"').strip("'")
    return d


def parse_dpkg(out):
    items = []
    for ln in out.splitlines():
        f = ln.split("\t")
        if len(f) < 6 or not f[5].strip().startswith("ii"):                   # only what is fully installed
            continue
        name, ver, arch, src, sver = f[:5]
        if name and ver:
            items.append({"k": "deb", "n": name, "v": ver, "a": arch, "s": src or name, "sv": sver or ver})
    return items


def parse_rpm(out):
    items = []
    for ln in out.splitlines():
        f = ln.split("\t")
        if len(f) >= 3 and f[0] and f[1] and f[0] != "gpg-pubkey":
            src = re.sub(r"-\d[^-]*-[^-]*\.src\.rpm\Z", "", f[3]) if len(f) > 3 else ""
            items.append({"k": "rpm", "n": f[0], "v": f[1], "a": f[2], "s": src or f[0], "sv": f[1]})
    return items


def kernel_active(tail, running):
    return tail == running or running.startswith(tail + "-")


def kernel_key(tail):
    m = re.match(r"^(\d+(?:\.\d+)*)-(\d+)(?:-(.*))?\Z", tail)
    return (tuple(int(x) for x in m.group(1).split(".")), int(m.group(2)), m.group(3) or "") if m else None


def mark_kernels(items, running):
    """Older kernels stay installed but are not running: flag them so they are listed but never counted as a weakness. Returns the newest installed
    kernel of the flavour that is running."""
    best = None
    flavour = (kernel_key(running) or (0, 0, ""))[2]
    for it in items:
        tail = KERNEL_PKG.match(it["n"]).group(1) if KERNEL_PKG.match(it["n"]) else None
        if not tail or not running:
            continue
        if not kernel_active(tail, running):
            it["i"] = 1
        if it["n"].startswith("linux-image-"):
            k = kernel_key(tail)
            if k and k[2] == flavour and (best is None or k[:2] > best[0][:2]):
                best = (k, tail)
    return best[1] if best else ""


def linux_inventory(run=run_cmd, read=read_text, running=None, exists=os.path.exists):
    osr = parse_os_release(read("/etc/os-release") or read("/usr/lib/os-release"))
    running = running or platform.release()
    rc, out = run(["dpkg-query", "-W", "-f", DPKG_FMT], timeout=180, keep=None)
    items = parse_dpkg(out) if rc == 0 else []
    if not items:
        rc2, out2 = run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"], timeout=180, keep=None)
        items = parse_rpm(out2) if rc2 == 0 else []
    if not items:
        raise RuntimeError("Could not read the list of installed packages (neither dpkg nor rpm answered).")
    newest = mark_kernels(items, running)
    reasons = []
    if exists("/var/run/reboot-required"):
        reasons = [x.strip() for x in read("/var/run/reboot-required.pkgs", 8192).splitlines() if x.strip()][:10] or ["a package asked for a restart"]
    return {"os": {"family": "linux", "id": osr.get("ID", "").lower(), "name": osr.get("PRETTY_NAME") or osr.get("NAME", "Linux"), "version": osr.get("VERSION_ID", ""),
                   "codename": (osr.get("VERSION_CODENAME") or osr.get("UBUNTU_CODENAME") or "").lower(), "arch": platform.machine(), "kernel": running},
            "items": items, "kernel": {"running": running, "newest": newest}, "reboot_required": bool(reasons), "reboot_reasons": reasons,
            "hotfixes": [], "pending": [], "pending_known": False, "agent_v": VERSION}


def with_kernel_meta(debs, installed, running):
    """A kernel is not updated by upgrading the old package: the new one is a different package, pulled in by the package that follows the flavour."""
    if not any(KERNEL_PKG.match(d) for d in debs):
        return list(debs)
    k = kernel_key(running)
    names = {i["n"] for i in installed}
    extra = [m for m in ((f"linux-image-{k[2]}", f"linux-{k[2]}", f"linux-headers-{k[2]}", f"linux-modules-extra-{k[2]}") if k and k[2] else ()) if m in names and DEB_NAME.match(m)]
    return sorted(set(debs) | set(extra))


def linux_patch(plan, say, run=run_cmd, inventory=None, free=lambda p: shutil.disk_usage(p).free, euid=lambda: os.geteuid() if not IS_WIN else 0):
    if euid() != 0:
        raise RuntimeError("The helper is not running as root, so it cannot install updates.")
    if free("/var") < 300 << 20 or free("/") < 150 << 20:
        raise RuntimeError("There is not enough free disk space to install updates (about 300 MB is needed).")
    inv = inventory or (lambda: linux_inventory(run=run))
    steps = []
    lock = ["-o", "DPkg::Lock::Timeout=120"]
    if plan["refresh"]:
        say("Getting the list of available updates", 5)
        rc, out = run(["apt-get", "update", "-q"] + lock, timeout=900, env=APT_ENV, on_line=lambda s: say(s[:120]))
        steps.append({"name": "Get the list of available updates", "ok": rc == 0, "text": tail_text(out, 600)})
    before = inv()
    pkgs = with_kernel_meta(plan["debs"], before["items"], before["kernel"]["running"])
    say(f"Installing {len(pkgs)} package update(s)", 20)
    cmd = ["apt-get", "install", "-y", "-q", "--only-upgrade", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"] + lock + ["--"] + pkgs
    rc, out = run(cmd, timeout=3600, env=APT_ENV, on_line=lambda s: say(s[:120]), keep=600)
    done = [{"n": n, "v": v} for n, v in re.findall(r"^Setting up (\S+) \((\S+)\)", out, re.M)][:300]
    steps.append({"name": "Install the updates", "ok": rc == 0, "text": tail_text(out, 1500)})
    err = "" if rc == 0 else ("The updates could not be downloaded. Check that this machine can reach the Internet (a zone rule may be blocking it)." if re.search(r"Could not resolve|Failed to fetch|Temporary failure|Unable to connect|Connection (timed out|failed)", out)
                              else "The package manager reported a problem." if rc > 0 else "The package manager did not finish in time." if rc == -2 else "The package manager could not be started.")
    return {"ok": rc == 0, "error": err, "steps": steps, "installed": done, "requested": pkgs, "reboot_required": os.path.exists("/var/run/reboot-required")}


# -- Windows
NT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
WOW_UNINSTALL = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
CBS = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing"
NETFX = ((533320, "4.8.1"), (528040, "4.8"), (461808, "4.7.2"), (461308, "4.7.1"), (460798, "4.7"), (394802, "4.6.2"), (394254, "4.6.1"), (393295, "4.6"), (379893, "4.5.2"), (378675, "4.5.1"), (378389, "4.5"))
DOTNET_RT = {"Microsoft.NETCore.App": ".NET Runtime", "Microsoft.AspNetCore.App": "ASP.NET Core Runtime", "Microsoft.WindowsDesktop.App": ".NET Desktop Runtime"}
SKIP_APP = re.compile(r"^(?:KB\d{6,8}|(?:Security |Hotfix |Cumulative )?Update for |Microsoft Visual C\+\+ \d{4}.*Redistributable.*\bMinimum Runtime\b)", re.I)

PS_SCAN = r"""
$ErrorActionPreference = 'Stop'
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $o = @()
  foreach ($u in $r.Updates) {
    $kb = @(); foreach ($k in $u.KBArticleIDs) { $kb += [string]$k }
    $cv = @(); try { foreach ($c in $u.CveIDs) { $cv += [string]$c } } catch {}
    $rb = $false; try { $rb = ([int]$u.InstallationBehavior.RebootBehavior -ne 0) } catch {}
    $o += @{ kb = ($kb -join ','); title = [string]$u.Title; cves = $cv; sev = [string]$u.MsrcSeverity; reboot = $rb; size = [int64]$u.MaxDownloadSize }
  }
  Write-Output ('RESULT|' + (@{ ok = $true; updates = $o } | ConvertTo-Json -Compress -Depth 5))
} catch { Write-Output ('RESULT|' + (@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress)) }
"""
PS_HOTFIX = "Get-CimInstance Win32_QuickFixEngineering | ForEach-Object { $_.HotFixID }"
PS_PATCH = r"""
$ErrorActionPreference = 'Stop'
$want = @(__KBS__)
function Say($t) { Write-Output ('PROGRESS|' + $t) }
try {
  Say 'Looking for the updates'
  $s = New-Object -ComObject Microsoft.Update.Session
  $s.ClientApplicationID = 'VMOS'
  $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $pick = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $r.Updates) {
    $hit = $false
    foreach ($k in $u.KBArticleIDs) { if ($want -contains [string]$k) { $hit = $true } }
    if ($hit) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$pick.Add($u) }
  }
  if ($pick.Count -eq 0) { Write-Output ('RESULT|' + (@{ ok = $true; found = 0; results = @(); reboot = $false } | ConvertTo-Json -Compress -Depth 4)); exit 0 }
  Say ('Downloading ' + $pick.Count + ' update(s)')
  $d = $s.CreateUpdateDownloader(); $d.Updates = $pick; [void]$d.Download()
  Say 'Installing'
  $i = $s.CreateUpdateInstaller(); $i.Updates = $pick; $i.AllowSourcePrompts = $false; $i.ForceQuiet = $true
  $ir = $i.Install()
  $res = @()
  for ($n = 0; $n -lt $pick.Count; $n++) { $x = $ir.GetUpdateResult($n); $res += @{ title = [string]$pick.Item($n).Title; code = [int]$x.ResultCode; hresult = [int]$x.HResult } }
  $rc = [int]$ir.ResultCode
  Write-Output ('RESULT|' + (@{ ok = ($rc -eq 2 -or $rc -eq 3); code = $rc; found = $pick.Count; results = $res; reboot = [bool]$ir.RebootRequired } | ConvertTo-Json -Compress -Depth 4))
} catch { Write-Output ('RESULT|' + (@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress)); exit 1 }
"""


class WinReg:  # pragma: no cover - needs Windows
    """HKEY_LOCAL_MACHINE, read only. view: 64 or 32 selects the registry view whatever the bitness of this Python."""

    def __init__(self):
        import winreg
        self.w = winreg

    def _open(self, path, view):
        flag = {64: 0x100, 32: 0x200}.get(view, 0)
        return self.w.OpenKey(self.w.HKEY_LOCAL_MACHINE, path, 0, self.w.KEY_READ | flag)

    def subkeys(self, path, view=64):
        try:
            with self._open(path, view) as k:
                return [self.w.EnumKey(k, i) for i in range(self.w.QueryInfoKey(k)[0])]
        except OSError:
            return None

    def values(self, path, view=64):
        try:
            with self._open(path, view) as k:
                return {self.w.EnumValue(k, i)[0]: self.w.EnumValue(k, i)[1] for i in range(self.w.QueryInfoKey(k)[1])}
        except OSError:
            return None


def powershell(script, timeout=1800, on_line=None, run=run_cmd):
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    return run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc], timeout=timeout, on_line=on_line, keep=None)


def marked(out, tag="RESULT|"):
    for ln in reversed(out.splitlines()):
        if ln.startswith(tag):
            try:
                v = json.loads(ln[len(tag):])
                return v if isinstance(v, dict) else None
            except ValueError:
                return None
    return None


def as_list(x):
    return x if isinstance(x, list) else [] if x is None else [x]


def netfx_version(release):
    for floor, name in NETFX:
        if isinstance(release, int) and release >= floor:
            return name
    return ""


def windows_inventory(reg=None, ps=powershell, listdir=os.listdir, env=os.environ.get):
    reg = reg or WinReg()
    nt = reg.values(NT, 64) or {}
    build = int(str(nt.get("CurrentBuildNumber") or nt.get("CurrentBuild") or 0) or 0)
    name = str(nt.get("ProductName") or "Windows")
    if build >= 22000 and "Windows 10" in name:                                # Windows 11 still says "Windows 10" in this value
        name = name.replace("Windows 10", "Windows 11")
    inst = str(nt.get("InstallationType") or "")
    items = []
    for path, view in ((UNINSTALL, 64), (WOW_UNINSTALL, 64)):
        for sub in reg.subkeys(path, view) or []:
            v = reg.values(f"{path}\\{sub}", view) or {}
            n, ver = str(v.get("DisplayName") or "").strip(), str(v.get("DisplayVersion") or "").strip()
            if not n or not ver or v.get("SystemComponent") == 1 or v.get("ParentKeyName") or str(v.get("ReleaseType") or "") in ("Update", "Security Update", "Hotfix", "Service Pack") or SKIP_APP.match(n):
                continue
            it = {"k": "win", "n": n, "v": ver}
            if v.get("Publisher"):
                it["p"] = str(v["Publisher"])
            items.append(it)
    fx = reg.values(r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", 64) or {}
    if isinstance(fx.get("Release"), int) and netfx_version(fx["Release"]):
        items.append({"k": "dotnetfx", "n": ".NET Framework", "v": netfx_version(fx["Release"]), "r": fx["Release"]})
    for base in {env("ProgramFiles") or r"C:\Program Files", env("ProgramFiles(x86)") or r"C:\Program Files (x86)"}:
        for folder, label in DOTNET_RT.items():
            d = os.path.join(base, "dotnet", "shared", folder)
            try:
                for ver in listdir(d):
                    items.append({"k": "dotnet", "n": label, "v": ver})
            except OSError:
                pass
    iis = reg.values(r"SOFTWARE\Microsoft\InetStp", 64)
    if iis and iis.get("MajorVersion") is not None:
        items.append({"k": "feature", "n": "Internet Information Services (IIS)", "v": f"{iis.get('MajorVersion')}.{iis.get('MinorVersion', 0)}"})
    hot, notes = [], []
    rc, out = ps(PS_HOTFIX, timeout=120)
    hot = sorted(set(re.findall(r"KB(\d{6,8})", out))) if rc == 0 else []
    if not hot:                                                                  # fall back to the servicing stack's own list of packages
        hot = sorted({m.group(1) for s in (reg.subkeys(CBS + r"\Packages", 64) or []) for m in [re.search(r"KB(\d{6,8})", s)] if m})
    rc, out = ps(PS_SCAN, timeout=300)
    res = marked(out) if rc == 0 else None
    pending, known = [], False
    if res and res.get("ok"):
        known = True
        for u in as_list(res.get("updates"))[:300]:
            if isinstance(u, dict):
                kb = str(u.get("kb") or "").split(",")[0].strip().upper().removeprefix("KB")
                pending.append({"kb": kb, "title": u.get("title"), "cves": as_list(u.get("cves")), "sev": u.get("sev"), "reboot": u.get("reboot"), "size": u.get("size")})
    reasons = []
    for label, path in (("Windows Update asked for a restart", r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"), ("an installation is waiting for a restart", CBS + r"\RebootPending")):
        if reg.values(path, 64) is not None:
            reasons.append(label)
    arch = platform.machine().lower()
    return {"os": {"family": "windows", "id": "windows", "name": name, "version": "10.0", "build": build, "ubr": nt.get("UBR") if isinstance(nt.get("UBR"), int) else 0,
                   "arch": "x86_64" if arch in ("amd64", "x86_64") else arch, "edition": str(nt.get("EditionID") or ""), "server": inst.startswith("Server"), "core": inst == "Server Core"},
            "items": items, "hotfixes": hot, "pending": pending, "pending_known": known, "reboot_required": bool(reasons), "reboot_reasons": reasons, "agent_v": VERSION}


def windows_patch(plan, say, ps=powershell, free=None):
    if not plan["kbs"]:
        raise ValueError("refused: nothing to install on Windows")
    free = free or (lambda p: shutil.disk_usage(p).free)
    if free(os.environ.get("SystemDrive", "C:") + "\\") < 2 << 30:
        raise RuntimeError("There is not enough free disk space to install updates (about 2 GB is needed).")
    script = PS_PATCH.replace("__KBS__", ",".join(f"'{k}'" for k in plan["kbs"]))
    say("Starting Windows Update", 5)
    rc, out = ps(script, timeout=7200, on_line=lambda s: say(s[9:129]) if s.startswith("PROGRESS|") else None)
    res = marked(out)
    if res is None:
        return {"ok": False, "error": "Windows Update did not give an answer." if rc != -2 else "Windows Update did not finish in time.", "steps": [{"name": "Install the updates", "ok": False, "text": tail_text(out)}], "installed": [], "requested": plan["kbs"], "reboot_required": False}
    results = [{"title": str(r.get("title", ""))[:200], "code": r.get("code"), "ok": r.get("code") in (2, 3)} for r in as_list(res.get("results")) if isinstance(r, dict)]
    ok = bool(res.get("ok"))
    return {"ok": ok, "error": "" if ok else str(res.get("error") or "Windows Update reported a failure.")[:300], "steps": [{"name": "Install the updates", "ok": ok, "text": tail_text(out, 600)}],
            "installed": results, "requested": plan["kbs"], "reboot_required": bool(res.get("reboot")), "found": res.get("found", 0)}


class Survey:
    """What the host's three requests do on this machine. Replaceable so the logic can be tried without changing a real machine."""

    def __init__(self, run=run_cmd):
        self.run = run

    def scan(self, say):
        say("Reading what is installed", 10)
        return windows_inventory() if IS_WIN else linux_inventory(run=self.run)

    def patch(self, plan, say):
        return windows_patch(plan, say) if IS_WIN else linux_patch(plan, say, run=self.run)

    def reboot(self):
        if IS_WIN:
            self.run(["shutdown", "/r", "/t", "5", "/c", "Restart requested from VMOS", "/d", "p:2:17"], timeout=30)
        else:
            self.run(["shutdown", "-r", "now"], timeout=30)


# ------------------------------------------------------------------------------------------------------ agent
class Agent:
    def __init__(self, chan, conf_path=DEFAULT_CONF, inbox=DEFAULT_INBOX, outbox=DEFAULT_OUTBOX, roots_fn=None, survey=None):
        self.ch, self.inbox, self.outbox, self.conf_path = chan, inbox, outbox, conf_path
        self.roots_fn = roots_fn or (windows_roots if IS_WIN else linux_roots)
        self.puts, self.sending, self.xid, self.stop = {}, {}, 0, False
        self.session = os.urandom(8).hex()                       # lets the host tell "same agent said hello again" from "agent restarted"
        self.survey, self.job_lock, self._said, self.reboot_delay = survey or Survey(), threading.Lock(), 0.0, 3
        self._drop_seen = None                                   # (when, (folder, owner)): the person at the screen does not change from one second to the next

    # -- discovery
    def conf(self):
        try:                                                      # re-read every time: fixing the config needs no restart
            return json.load(open(self.conf_path))
        except (OSError, ValueError):
            return {}

    def root_for(self, fsid):
        manual = {k.lower().replace("-", ""): v for k, v in self.conf().get("roots", {}).items()}
        for v in variants(fsid):
            if v in manual:
                return manual[v]
        auto = self.roots_fn()
        for v in variants(fsid):
            if v in auto:
                return auto[v]
        if len(fsid) > 8:                                         # NTFS/FAT: the OS may report only part of the serial
            for k, root in auto.items():
                if len(k) == 8 and any(v.startswith(k) or v.endswith(k) for v in variants(fsid)):
                    return root
        return None

    def hello(self):
        self.ch.send({"t": "hello", "v": VERSION, "os": "windows" if IS_WIN else "linux", "host": socket.gethostname(), "session": self.session, "caps": CAPS})

    # -- main loop
    def run(self):
        self.hello()
        threading.Thread(target=self._watch_outbox, daemon=True).start()
        while not self.stop:
            m = self.ch.recv()
            t = m["t"]
            if t == "hello_req":
                self.hello()
            elif t == "put_begin":
                self._put_begin(m)
            elif t == "put_chunk":
                self._put_chunk(m)
            elif t == "put_end":
                self._put_end(m)
            elif t == "send_ack":
                self._send_ack(m)
            elif t in ("scan_req", "patch_req", "restart_req"):
                self._job(m)
            # hello_ack and unknown types are ignored

    # -- security requests (one at a time; the answer travels back as a compressed, checksummed message)
    def _job(self, m):
        rid = m.get("id")
        if not isinstance(rid, int) or isinstance(rid, bool):
            return
        if not self.job_lock.acquire(blocking=False):
            return self.ch.send({"t": "rpc_err", "id": rid, "error": "busy: the helper is already doing something else"})
        threading.Thread(target=self._run_job, args=(m,), daemon=True).start()

    def _progress(self, rid, text="", pct=None, force=False):
        now = time.time()
        if not force and text and now - self._said < 0.3:
            return
        self._said = now
        try:
            self.ch.send({"t": "progress", "id": rid, "text": str(text)[:200], "pct": pct if isinstance(pct, int) else None})
        except (OSError, EOFError):
            pass

    def _run_job(self, m):
        rid, t, after = m["id"], m["t"], False
        beat = threading.Event()

        def heartbeat():                                         # long installs are quiet: tell the host we are still here
            while not beat.wait(15):
                self._progress(rid, "", force=True)
        threading.Thread(target=heartbeat, daemon=True).start()
        say = lambda text, pct=None: self._progress(rid, text, pct)
        freed = []

        def release():                                           # once only; the host may ask again the moment it has the last message, so this must come before that message
            if not freed:
                freed.append(1)
                self.job_lock.release()
        try:
            if t == "scan_req":
                kind, res = "scan", self.survey.scan(say)
            elif t == "patch_req":
                plan = plan_clean(m.get("plan"))
                kind, res = "patch", self.survey.patch(plan, say)
                after = plan["restart"] and bool(res.get("ok"))
            else:
                kind, res, after = "restart", {"ok": True, "note": "Restarting now"}, True
            self._reply(rid, kind, res, release)
        except Exception as e:
            release()
            try:
                self.ch.send({"t": "rpc_err", "id": rid, "error": f"{type(e).__name__}: {e}"[:300]})
            except (OSError, EOFError):
                pass
        finally:
            beat.set()
            release()
        if after:
            time.sleep(self.reboot_delay)                        # let the answer reach the host first
            self.survey.reboot()

    def _reply(self, rid, kind, res, before_last=None):
        data = gzip.compress(json.dumps(res, separators=(",", ":")).encode(), 6)
        if len(data) > MAX_RPC:
            raise ValueError("the answer is too large to send")
        self.ch.send({"t": "rpc_begin", "id": rid, "kind": kind, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        for off in range(0, len(data), CHUNK):
            self.ch.send({"t": "rpc_chunk", "id": rid, "off": off, "b64": base64.b64encode(data[off:off + CHUNK]).decode()})
        if before_last:
            before_last()
        self.ch.send({"t": "rpc_end", "id": rid})

    # -- host -> guest
    def _ack(self, pid, status, detail="", sha=""):
        self.ch.send({"t": "ack", "id": pid, "status": status, "detail": detail[:300], "sha256": sha})

    def _put_begin(self, m):
        pid = m.get("id")
        if not isinstance(pid, int) or not isinstance(m.get("size"), int) or not 0 <= m["size"] <= MAX_PUT or len(self.puts) > 4:
            return self._ack(pid, "error", "bad put_begin")
        self.puts[pid] = {"meta": m, "buf": bytearray()}

    def _put_chunk(self, m):
        p = self.puts.get(m.get("id"))
        if not p:
            return
        try:
            data = base64.b64decode(m["b64"], validate=True)
        except Exception:
            self.puts.pop(m.get("id"))
            return self._ack(m.get("id"), "error", "bad chunk")
        if m.get("off") != len(p["buf"]) or len(p["buf"]) + len(data) > p["meta"]["size"]:
            self.puts.pop(m["id"])
            return self._ack(m["id"], "error", "chunk out of order")
        p["buf"] += data

    def _put_end(self, m):
        p = self.puts.pop(m.get("id"), None)
        if not p:
            return
        meta, data = p["meta"], bytes(p["buf"])
        try:
            status, detail, sha = self.apply(meta, data)
        except Exception as e:
            status, detail, sha = "error", f"{type(e).__name__}: {e}", ""
        log(f"put {meta.get('rel')} -> {status} {detail}")
        self._ack(meta["id"], status, detail, sha)

    def apply(self, meta, data):
        sha = hashlib.sha256(data).hexdigest()
        if len(data) != meta["size"] or sha != meta.get("sha256"):
            return "error", "checksum mismatch in transit", ""
        rel, kind = str(meta.get("rel", "")), meta.get("kind", "edit")
        if kind == "drop":
            return self.apply_drop(rel, data, sha)
        if kind == "inbox":
            dest = safe_join(self.inbox, rel)
        else:
            fsid = str(meta.get("fsid", ""))
            if not fsid:
                return "unmapped", "host sent no filesystem id; re-index the VM and commit again", ""
            root = self.root_for(fsid)
            if not root:
                return "unmapped", f"no mounted filesystem with id {fsid}. Mount it, or add it under \"roots\" in {DEFAULT_CONF}", ""
            dest = safe_join(root, rel)
        dest = os.path.realpath(dest) if os.path.islink(dest) else dest
        if os.path.isfile(dest):
            cur = sha_file(dest)
            if cur == sha:
                return "applied", "already up to date", sha
            base = meta.get("base_sha256")
            if kind == "edit" and base and cur != base:           # the guest changed the file after the host's copy was read
                alt = f"{dest}.vmos-conflict-v{meta.get('version', 0)}"
                atomic_write(alt, data)
                return "conflict", f"guest file changed since your edit began; your version saved as {alt}", sha
            atomic_write(dest, data)
            return "applied", "replaced", sha
        atomic_write(dest, data)
        return "applied", "created", sha

    def drop_dest(self):
        """(folder, (uid, gid) or None) a dropped file is saved in."""
        mine = self.conf().get("drop_folder")
        if isinstance(mine, str) and mine.strip():
            return mine.strip(), None
        if self._drop_seen and time.time() - self._drop_seen[0] < 60:
            return self._drop_seen[1]
        where = drop_folder_windows() if IS_WIN else drop_folder_linux()
        self._drop_seen = (time.time(), where)
        return where

    def apply_drop(self, rel, data, sha):
        folder, owner = self.drop_dest()
        os.makedirs(folder, exist_ok=True)
        dest = os.path.join(folder, free_name(folder, drop_name(rel)))
        atomic_write(dest, data)
        if owner and not IS_WIN and os.geteuid() == 0:
            os.chown(dest, *owner)
        return "applied", dest, sha

    # -- guest -> host
    def _watch_outbox(self):
        os.makedirs(self.outbox, exist_ok=True)
        while not self.stop:
            try:
                for name in sorted(os.listdir(self.outbox)):
                    p = os.path.join(self.outbox, name)
                    if name.startswith(".") or not os.path.isfile(p) or time.time() - os.path.getmtime(p) < 1.5:
                        continue
                    if p in self.sending.values():
                        continue
                    self._send_file(p)
            except (OSError, EOFError, BrokenPipeError):
                return
            time.sleep(2)

    def _send_file(self, path):
        data = open(path, "rb").read()
        self.xid += 1
        xid = self.xid
        self.sending[xid] = path
        self.ch.send({"t": "send_begin", "xid": xid, "name": os.path.basename(path), "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        for off in range(0, len(data), CHUNK):
            self.ch.send({"t": "send_chunk", "xid": xid, "off": off, "b64": base64.b64encode(data[off:off + CHUNK]).decode()})
        self.ch.send({"t": "send_end", "xid": xid})

    def _send_ack(self, m):
        path = self.sending.pop(m.get("xid"), None)
        if not path or not os.path.exists(path):
            return
        sub = ".sent" if m.get("ok") else ".rejected"
        os.makedirs(os.path.join(self.outbox, sub), exist_ok=True)
        os.replace(path, os.path.join(self.outbox, sub, os.path.basename(path)))
        if not m.get("ok"):
            log(f"host rejected {os.path.basename(path)}: {m.get('detail')}")


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="VMOS guest agent")
    ap.add_argument("--port", default=DEFAULT_PORT)
    ap.add_argument("--conf", default=DEFAULT_CONF)
    ap.add_argument("--inbox", default=DEFAULT_INBOX)
    ap.add_argument("--outbox", default=DEFAULT_OUTBOX)
    a = ap.parse_args(argv)
    while True:
        try:
            log("connecting to", a.port)
            Agent(Chan(a.port), a.conf, a.inbox, a.outbox).run()
        except (OSError, EOFError, ProtocolError) as e:
            log("channel lost:", e)
        time.sleep(3)


if __name__ == "__main__":
    main()
