"""Reading what is installed on a machine: the parsers and collectors behind the vulnerability check.

They turn a package database or the Windows registry into a plain list of software. Nothing here runs inside a machine: the offline reader (offline.py) gives them
a machine's files and registry read from its disk, and the server's own package list is read with them too (read-only)."""
import base64
import collections
import json
import os
import platform
import re
import subprocess
import threading

IS_WIN = os.name == "nt"
DEB_NAME = re.compile(r"^[a-z0-9][a-z0-9+.\-]{0,99}\Z")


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



# -- Linux
DPKG_FMT = "${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n"
# A kernel's own packages carry its version in the name. Besides linux-image-5.15.0-1005-azure and linux-headers-5.15.0-1005 there are the ones a flavour names itself
# (linux-azure-tools-5.15.0-1005, linux-azure-cloud-tools-5.15.0-1005) and those of a newer series of the same flavour (linux-azure-6.8-headers-6.8.0-1077).
KERNEL_PKG = re.compile(r"^linux-(?:[a-z][a-z0-9]*(?:-\d+\.\d+)?-)?(?:image|image-unsigned|modules|modules-extra|headers|tools|cloud-tools|buildinfo)-(\d+\.\d.*)\Z")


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
            "hotfixes": [], "pending": [], "pending_known": False}


def with_kernel_meta(debs, installed, running):
    """A kernel is not updated by upgrading the old package: the new one is a different package, pulled in by the package that follows the flavour."""
    if not any(KERNEL_PKG.match(d) for d in debs):
        return list(debs)
    k = kernel_key(running)
    names = {i["n"] for i in installed}
    extra = [m for m in ((f"linux-image-{k[2]}", f"linux-{k[2]}", f"linux-headers-{k[2]}", f"linux-modules-extra-{k[2]}") if k and k[2] else ()) if m in names and DEB_NAME.match(m)]
    return sorted(set(debs) | set(extra))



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
            "items": items, "hotfixes": hot, "pending": pending, "pending_known": known, "reboot_required": bool(reasons), "reboot_reasons": reasons}
