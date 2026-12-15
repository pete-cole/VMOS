"""Windows updates with nothing installed inside the machine: a one-shot job, written onto its disk while it is switched off.

Why this exists. Windows installs its own updates, and only a program running inside Windows can ask it to. VMOS does what an imaging tool does, with nothing installed in the machine: while the machine is completely off it writes a short script onto the disk, arranges for Windows to run it once at
the next start, starts the machine, and waits. The script asks Windows Update (the normal Windows Update COM interface, the same one the Settings page uses) for the updates
Windows itself would install, installs them, restarts if they ask for it, writes a small result file, removes the way it was started, and switches the machine off. VMOS sees
the machine switch itself off, reads the result file and the registry from the disk, and proves the fix from the new Windows build number.

Nothing stays behind: no program, no service, no connection to VMOS. Everything the script does is fixed text below; the only things filled in are an 8-letter job number and
a mode word, both checked before use.

How Windows is made to run it (two ways, tried in this order; the first one that works is enough):

  gpo      the machine's own "Local Group Policy" startup script. Written as plain files (gpt.ini, scripts.ini and a .cmd), no registry change, and merged with whatever
           startup scripts the machine already has. The .cmd only creates a one-time scheduled task (as SYSTEM) and runs it, so the long update does not hold up start-up.
  service  a Windows service entry added to the SYSTEM registry file whose command is that same .cmd.

Both are removed by the script itself when it finishes, and again by VMOS from outside if the script never got to do it.
"""
from __future__ import annotations

import datetime as dt
import json
import re

ID_RE = re.compile(r"^[0-9a-f]{8}\Z")
MODES = ("update", "dryrun")
LAUNCHERS = ("gpo", "service")
TASK = "VMOSJob"
DIR = "/ProgramData/VMOS"
GPO = "/Windows/System32/GroupPolicy"
SCRIPTS_INI = f"{GPO}/Machine/Scripts/scripts.ini"
GPT_INI = f"{GPO}/gpt.ini"
STARTUP_DIR = f"{GPO}/Machine/Scripts/Startup"
SCRIPTS_CSE = "{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}"

HRESULT_RE = re.compile(r"0x[0-9A-Fa-f]{8}")
NAMES_FIX = ("The machine gets its name server from VMOS, which passes questions on to the servers under “Name servers machines use” (Network page, Overview tab). "
             "Check that this server can reach them (on the server: nslookup download.windowsupdate.com 9.9.9.9), or choose servers your network allows, such as your router's address or 8.8.8.8. "
             "Then look inside the machine for a leftover proxy: netsh winhttp show proxy (netsh winhttp reset proxy clears it).")
LINK_FIX = ("Check that the machine's zone is allowed to use the Internet (Network page), that nothing on the network blocks Microsoft's update servers, "
            "and that no proxy is set inside the machine (netsh winhttp show proxy).")
HRESULTS = {                                                      # what the error code Windows Update gives usually means, in plain words, and what to do about it
    "0x8024402C": ("Windows could not look up the names of the update servers (a name server problem)", NAMES_FIX),
    "0x80072EE7": ("Windows could not look up the names of the update servers (a name server problem)", NAMES_FIX),
    "0x80072EFD": ("Windows could not connect to the update servers", LINK_FIX),
    "0x80072EFE": ("The connection to the update servers was cut off", LINK_FIX),
    "0x80072EE2": ("The update servers did not answer in time", LINK_FIX),
    "0x8024401C": ("The update servers did not answer in time", LINK_FIX),
    "0x80244022": ("The update servers are busy right now (service unavailable)", "Nothing is wrong with the machine. Try again in a little while."),
    "0x80072F8F": ("Windows could not make a secure connection to the update servers", "This is most often a wrong clock in the machine. Check its date and time, then try again."),
    "0x80070422": ("The Windows Update service is switched off inside the machine", "Open the machine, open Services, set Windows Update to Manual and start it, then try again."),
}


def explain_error(msg: str) -> str:
    """The error Windows Update gave, with a plain sentence in front when the code is a known one. Unknown text is returned unchanged."""
    text = str(msg or "")
    for code in HRESULT_RE.findall(text):
        known = HRESULTS.get(code.upper().replace("0X", "0x"))
        if known:
            what, fix = known
            return f"{what}, so nothing was installed. {fix} (Windows said: {text[:200].rstrip('. ')})"
    return text

JOB = r'''# VMOS update job __ID__ (mode __MODE__).
# VMOS wrote this onto the machine's disk while the machine was switched off. It asks Windows Update for the updates Windows itself would install, leaves out the ones
# the administrator rejected (the KB numbers in $Skip), installs the rest, writes a short result file next to itself, removes the way it was started, and switches
# the machine off. Nothing here stays installed, listens, or talks to VMOS: VMOS reads the result from the disk afterwards.
$ErrorActionPreference = 'Stop'
$Id = '__ID__'
$Mode = '__MODE__'
$Skip = @(__SKIP__)
$Dir = 'C:\ProgramData\VMOS'
$Result = "$Dir\job-$Id.json"
$StateFile = "$Dir\job-$Id.state.json"
$LogFile = "$Dir\job-$Id.log"
$MaxBoots = 4
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$mutex = New-Object System.Threading.Mutex($false, "Global\VMOS-job-$Id")
if (-not $mutex.WaitOne(0)) { exit 0 }

function Log([string]$m) { try { Add-Content -Path $LogFile -Value ((Get-Date).ToString('s') + ' ' + $m) } catch { } }
function Reg-Ver {
    $k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    return @{ build = [string]$k.CurrentBuildNumber; ubr = [int]$k.UBR }
}
function Write-Json($o, $path) { ($o | ConvertTo-Json -Depth 6) | Set-Content -Path $path -Encoding UTF8 }
function Reboot-Pending {
    foreach ($p in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        if (Test-Path $p) { return $true }
    }
    return $false
}
function Undo-Start {
    $cleaned = $true
    try {
        $ini = "$env:SystemRoot\System32\GroupPolicy\Machine\Scripts\scripts.ini"
        if (Test-Path $ini) {
            $keep = @(); $skip = 0
            foreach ($l in (Get-Content -Path $ini)) {
                if ($skip -gt 0) { $skip--; continue }
                if ($l -match '^\d+CmdLine=vmos-job-') { $skip = 1; continue }
                $keep += $l
            }
            if (@($keep | Where-Object { $_ -match 'CmdLine=' }).Count -eq 0) { Remove-Item -Path $ini -Force } else { Set-Content -Path $ini -Value $keep -Encoding ASCII }
        }
        Remove-Item -Path "$env:SystemRoot\System32\GroupPolicy\Machine\Scripts\Startup\vmos-job-*.cmd" -Force -ErrorAction SilentlyContinue
    } catch { $cleaned = $false; Log ('could not remove the start-up entry: ' + $_.Exception.Message) }
    try { & sc.exe delete VMOSJob 2>&1 | Out-Null } catch { }
    return $cleaned
}
function Finish([bool]$ok, [string]$err) {
    $v = Reg-Ver
    $hot = @()
    try { $hot = @(Get-HotFix | Select-Object -ExpandProperty HotFixID) } catch { }
    $cleaned = Undo-Start
    $o = [ordered]@{ id = $Id; mode = $Mode; dry = ($Mode -eq 'dryrun'); ok = $ok; error = $err; build = $v.build; ubr = $v.ubr; ubr0 = [int]$st.ubr0
        offered = @($st.offered); skipped = @($st.skipped); installed = @($st.installed); failed = @($st.failed); hotfixes = $hot; reboot_pending = (Reboot-Pending)
        boots = [int]$st.boots; cleaned = $cleaned; started = $st.started; finished = (Get-Date).ToUniversalTime().ToString('o') }
    Write-Json $o $Result
    Log ("finished ok=$ok $err")
    $ErrorActionPreference = 'Continue'
    & shutdown.exe /s /full /t 30 /c "VMOS update job finished" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { & shutdown.exe /s /t 30 /c "VMOS update job finished" 2>&1 | Out-Null }
    & schtasks.exe /delete /tn VMOSJob /f 2>&1 | Out-Null
    exit 0
}
function Get-Offered {
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'VMOS'
    $searcher = $session.CreateUpdateSearcher()
    $found = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    $rows = @()
    $left = @()
    foreach ($u in $found.Updates) {
        $upgrade = $false
        foreach ($c in $u.Categories) { if ($c.Name -eq 'Upgrades') { $upgrade = $true } }
        if ($upgrade -or -not $u.AutoSelectOnWebSites -or $u.InstallationBehavior.CanRequestUserInput) { continue }
        $all = @(); foreach ($k in $u.KBArticleIDs) { $all += [string]$k }
        $hit = @($all | Where-Object { $Skip -contains $_ })
        if ($hit.Count -gt 0) { $left += [pscustomobject]@{ kb = [string]$hit[0]; title = [string]$u.Title }; continue }
        $kb = ''
        if ($u.KBArticleIDs.Count -gt 0) { $kb = [string]$u.KBArticleIDs.Item(0) }
        $cves = @(); foreach ($c in $u.CveIDs) { $cves += [string]$c }
        $rows += [pscustomobject]@{ kb = $kb; title = [string]$u.Title; size = [int64]$u.MaxDownloadSize; reboot = ([int]$u.InstallationBehavior.RebootBehavior -ne 0); cves = $cves }
        [void]$coll.Add($u)
    }
    return @{ session = $session; coll = $coll; rows = $rows; skipped = $left }
}

$st = $null
if (Test-Path $StateFile) { try { $st = Get-Content -Raw -Path $StateFile | ConvertFrom-Json } catch { $st = $null } }
if ($null -eq $st) {
    $v = Reg-Ver
    $st = [pscustomobject]@{ stage = 1; boots = 0; started = (Get-Date).ToUniversalTime().ToString('o'); build = $v.build; ubr0 = $v.ubr; offered = @(); skipped = @(); installed = @(); failed = @(); reboot = $false }
}
$st.boots = [int]$st.boots + 1
Write-Json $st $StateFile
Log ("start, boot " + $st.boots + ", stage " + $st.stage + ", mode " + $Mode)
try {
    if ([int]$st.boots -gt $MaxBoots) { throw "The job started $MaxBoots times without finishing." }
    if ([int]$st.stage -eq 1) {
        $tries = 0
        $o = $null
        while ($true) {
            try { $o = Get-Offered; break } catch {
                $tries++
                Log ('asking Windows Update failed: ' + $_.Exception.Message)
                if ($tries -ge 12) { throw ('Windows Update could not be asked for updates: ' + $_.Exception.Message) }
                Start-Sleep -Seconds 30
            }
        }
        $st.offered = @($o.rows)
        $st.skipped = @($o.skipped)
        Write-Json $st $StateFile
        Log ('Windows Update offers ' + @($o.rows).Count + ' update(s)')
        if (@($o.skipped).Count -gt 0) { Log ('left out because the administrator rejected them: ' + ((@($o.skipped) | ForEach-Object { 'KB' + $_.kb }) -join ', ')) }
        if ($Mode -eq 'dryrun' -or @($o.rows).Count -eq 0) { Finish $true '' }
        foreach ($u in $o.coll) { if (-not $u.EulaAccepted) { $u.AcceptEula() } }
        $d = $o.session.CreateUpdateDownloader()
        $d.Updates = $o.coll
        $dr = $d.Download()
        Log ('download result ' + $dr.ResultCode)
        if ($dr.ResultCode -ne 2 -and $dr.ResultCode -ne 3) { throw ('Windows Update could not download the updates (result ' + $dr.ResultCode + ').') }
        $i = $o.session.CreateUpdateInstaller()
        $i.Updates = $o.coll
        $i.AllowSourcePrompts = $false
        $i.ForceQuiet = $true
        $ir = $i.Install()
        Log ('install result ' + $ir.ResultCode + ', restart needed: ' + $ir.RebootRequired)
        $inst = @(); $fail = @()
        for ($n = 0; $n -lt $o.coll.Count; $n++) {
            $u = $o.coll.Item($n)
            $r = $ir.GetUpdateResult($n)
            $kb = ''
            if ($u.KBArticleIDs.Count -gt 0) { $kb = [string]$u.KBArticleIDs.Item(0) }
            $row = [pscustomobject]@{ kb = $kb; title = [string]$u.Title; code = [int]$r.ResultCode; hresult = [int]$r.HResult }
            if ($r.ResultCode -eq 2) { $inst += $row } else { $fail += $row }
        }
        $st.installed = $inst
        $st.failed = $fail
        $st.reboot = [bool]$ir.RebootRequired
        if ($ir.RebootRequired) {
            $st.stage = 2
            Write-Json $st $StateFile
            & shutdown.exe /r /t 20 /c "VMOS: restarting to finish the updates" 2>&1 | Out-Null
            exit 0
        }
        $st.stage = 3
        Write-Json $st $StateFile
    }
    $bad = @($st.failed).Count
    if ($bad -gt 0) { Finish $false "$bad update(s) did not install." }
    Finish $true ''
} catch {
    Log ('failed: ' + $_.Exception.Message)
    Finish $false $_.Exception.Message
}
'''

START_CMD = ("@echo off\r\n"
             "rem VMOS update job __ID__: starts the job as a one-time task and goes away.\r\n"
             "schtasks.exe /create /tn VMOSJob /ru SYSTEM /rl HIGHEST /sc onstart /delay 0000:30 "
             "/tr \"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\\ProgramData\\VMOS\\job-__ID__.ps1\" /f >nul 2>&1\r\n"
             "schtasks.exe /run /tn VMOSJob >nul 2>&1\r\n"
             "exit /b 0\r\n")


KB_RE = re.compile(r"^\d{6,8}\Z")
MAX_SKIP = 200


def check(jid: str, mode: str = "update") -> None:
    if not ID_RE.match(str(jid)):
        raise ValueError("a job number is 8 lower-case hexadecimal characters")
    if mode not in MODES:
        raise ValueError("unknown job mode")


def check_skip(skip) -> list[str]:
    """The KB numbers to leave out, as a sorted list of plain digits. Anything else raises: only digits are ever written into the script."""
    out = sorted({str(k) for k in (skip or ())})
    if len(out) > MAX_SKIP or any(not KB_RE.match(k) for k in out):
        raise ValueError("an update to leave out is a KB number of 6 to 8 digits")
    return out


def script(jid: str, mode: str, skip=()) -> bytes:
    check(jid, mode)
    kbs = ",".join(f"'{k}'" for k in check_skip(skip))
    return JOB.replace("__ID__", jid).replace("__MODE__", mode).replace("__SKIP__", kbs).replace("\n", "\r\n").encode("utf-8-sig")


def start_cmd(jid: str) -> bytes:
    check(jid)
    return START_CMD.replace("__ID__", jid).encode("ascii")


# ------------------------------------------------------------------------------------------------------------------ the two start-up files, merged with what is there
def _text(raw: bytes | None) -> tuple[str, str]:
    """(text, encoding) of an .ini file that may be UTF-16 (with a byte-order mark) or plain."""
    if not raw:
        return "", "ascii"
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace"), "utf-16"
    return raw.decode("utf-8-sig", "replace"), "ascii"


def _bytes(text: str, enc: str) -> bytes:
    return text.encode("utf-16") if enc == "utf-16" else text.encode("ascii", "replace")


def add_to_scripts_ini(raw: bytes | None, jid: str) -> bytes:
    """scripts.ini with one more start-up entry, numbered after the ones already there."""
    check(jid)
    text, enc = _text(raw)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    kept, skip = [], False
    for ln in lines:                                                                                     # a job that was never cleaned up: its two lines go
        if skip and re.match(r"^\d+Parameters=", ln):
            skip = False
            continue
        skip = bool(re.match(r"^\d+CmdLine=vmos-job-", ln))
        if not skip:
            kept.append(ln)
    lines = kept
    while lines and not lines[-1].strip():
        lines.pop()
    start = next((i for i, ln in enumerate(lines) if ln.strip().lower() == "[startup]"), None)
    if start is None:
        while lines and not lines[-1].strip():
            lines.pop()
        lines += ["", "[Startup]"] if lines else ["[Startup]"]
        start = len(lines) - 1
    end = next((i for i in range(start + 1, len(lines)) if lines[i].strip().startswith("[")), len(lines))
    n = sum(1 for ln in lines[start + 1:end] if re.match(r"^\d+CmdLine=", ln))
    new = [f"{n}CmdLine=vmos-job-{jid}.cmd", f"{n}Parameters="]
    lines[end:end] = new
    return _bytes("\r\n".join(lines).rstrip("\r\n") + "\r\n", enc)


def remove_from_scripts_ini(raw: bytes | None, jid: str | None = None) -> bytes | None:
    """scripts.ini without our entries, or None when nothing else is left in it (the file can be deleted)."""
    text, enc = _text(raw)
    lines, out, skip = text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), [], 0
    for ln in lines:
        if skip:
            skip -= 1
            continue
        if re.match(r"^\d+CmdLine=vmos-job-" + (re.escape(jid) if jid else r"[0-9a-f]{8}") + r"\.cmd\s*$", ln):
            skip = 1
            continue
        out.append(ln)
    if not any(re.match(r"^\d+CmdLine=", ln) for ln in out):
        return None
    return _bytes("\r\n".join(out).rstrip("\r\n") + "\r\n", enc)


def gpt_ini(raw: bytes | None) -> bytes:
    """gpt.ini that says "the start-up scripts part of this policy changed" so Windows applies it at the next start. Everything else in it is kept."""
    text, enc = _text(raw)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    if not any(ln.strip().lower() == "[general]" for ln in lines):
        lines = ["[General]"] + lines
    gi = next(i for i, ln in enumerate(lines) if ln.strip().lower() == "[general]")
    end = next((i for i in range(gi + 1, len(lines)) if lines[i].strip().startswith("[")), len(lines))
    ext = next((i for i in range(gi + 1, end) if lines[i].lower().startswith("gpcmachineextensionnames=")), None)
    group = f"[{SCRIPTS_CSE}]"
    if ext is None:
        lines.insert(end, f"gPCMachineExtensionNames={group}")
        end += 1
    elif group.lower() not in lines[ext].lower():
        lines[ext] = lines[ext].rstrip() + group
    ver = next((i for i in range(gi + 1, end) if lines[i].lower().startswith("version=")), None)
    old = 0
    if ver is not None:
        try:
            old = int(lines[ver].split("=", 1)[1].strip())
        except ValueError:
            old = 0
    low = old & 0xFFFF
    new = (old & 0xFFFF0000) | (low + 1 if low < 0xFFFF else 1)                                           # the computer half goes up by one (and starts again after 65535); the user half is left alone
    if ver is None:
        lines.insert(end, f"Version={new}")
    else:
        lines[ver] = f"Version={new}"
    return _bytes("\r\n".join(lines).rstrip("\r\n") + "\r\n", enc)


# ------------------------------------------------------------------------------------------------------------------ what is written, and taken away again
def build(jid: str, mode: str, launcher: str, existing: dict | None = None, skip=()) -> tuple[list[dict], list[dict]]:
    """(files, registry changes) that arrange one run. existing: {"scripts.ini": bytes|None, "gpt.ini": bytes|None} as they are on the disk now."""
    check(jid, mode)
    if launcher not in LAUNCHERS:
        raise ValueError("unknown way to start the job")
    existing = existing or {}
    files = [(f"{DIR}/job-{jid}.ps1", script(jid, mode, skip)), (f"{DIR}/job-{jid}-start.cmd", start_cmd(jid))]
    ops = []
    if launcher == "gpo":
        files += [(f"{STARTUP_DIR}/vmos-job-{jid}.cmd", start_cmd(jid)), (SCRIPTS_INI, add_to_scripts_ini(existing.get("scripts.ini"), jid)), (GPT_INI, gpt_ini(existing.get("gpt.ini")))]
    else:
        ops.append({"op": "reg_set", "hive": "SYSTEM", "path": ["CurrentControlSet", "Services", TASK], "values": [
            {"name": "Type", "type": 4, "value": 0x10}, {"name": "Start", "type": 4, "value": 2}, {"name": "ErrorControl", "type": 4, "value": 1},
            {"name": "ImagePath", "type": 2, "value": f"%SystemRoot%\\System32\\cmd.exe /c C:\\ProgramData\\VMOS\\job-{jid}-start.cmd"},
            {"name": "DisplayName", "type": 1, "value": "VMOS update job"}, {"name": "ObjectName", "type": 1, "value": "LocalSystem"}]})
    items = [{"kind": "inbox", "fsid": "", "rel": rel, "data": data, "sha": "", "base_sha": "", "version": 1} for rel, data in files]
    return items, ops


STALE_VMOS = re.compile(r"^job-([0-9a-f]{8})(?:\.ps1|-start\.cmd|\.state\.json)\Z", re.I)
STALE_STARTUP = re.compile(r"^vmos-job-([0-9a-f]{8})\.cmd\Z", re.I)


def stale_ops(vmos_names, startup_names, keep: str | None = None) -> list[dict]:
    """Removal of the job files an interrupted earlier run left behind (a job number other than keep), found by their exact names. The small result and log files are left for the person to read."""
    ops = []
    for n in vmos_names or []:
        m = STALE_VMOS.match(n)
        if m and m.group(1).lower() != (keep or ""):
            ops.append({"op": "remove", "rel": f"{DIR}/{n}"})
    for n in startup_names or []:
        m = STALE_STARTUP.match(n)
        if m and m.group(1).lower() != (keep or ""):
            ops.append({"op": "remove", "rel": f"{STARTUP_DIR}/{n}"})
    return ops


def cleanup(jid: str, scripts_ini: bytes | None) -> tuple[list[dict], list[dict]]:
    """What VMOS takes away from outside afterwards, whether or not the job removed its own start-up entry. scripts_ini: its contents on the disk now (None: no file)."""
    check(jid)
    ops = [{"op": "remove", "rel": f"{DIR}/{n}"} for n in (f"job-{jid}.ps1", f"job-{jid}-start.cmd", f"job-{jid}.state.json")]
    ops.append({"op": "remove", "rel": f"{STARTUP_DIR}/vmos-job-{jid}.cmd"})
    ops.append({"op": "reg_delete", "hive": "SYSTEM", "path": ["CurrentControlSet", "Services", TASK]})
    items = []
    if scripts_ini is not None and re.search(rb"CmdLine=vmos-job-", scripts_ini.replace(b"\x00", b"")):
        left = remove_from_scripts_ini(scripts_ini, None)
        if left is None:
            ops.append({"op": "remove", "rel": SCRIPTS_INI})
        else:
            items.append({"kind": "inbox", "fsid": "", "rel": SCRIPTS_INI, "data": left, "sha": "", "base_sha": "", "version": 1})
    return items, ops


# ------------------------------------------------------------------------------------------------------------------ the result
def _s(x, n=200) -> str:
    return str(x if x is not None else "")[:n]


def _i(x) -> int:
    try:
        return int(x)
    except (TypeError, ValueError):
        return 0


def _rows(x, limit=300) -> list[dict]:
    if isinstance(x, dict):
        x = [x]
    out = []
    for r in (x if isinstance(x, list) else [])[:limit]:
        if isinstance(r, dict):
            kb = re.sub(r"\D", "", _s(r.get("kb"), 12))[:8]
            cves = r.get("cves")
            cves = [c for c in ([cves] if isinstance(cves, str) else cves if isinstance(cves, list) else []) if isinstance(c, str) and re.match(r"^CVE-\d{4}-\d{4,8}\Z", c)][:40]
            out.append({"kb": kb, "title": _s(r.get("title")), "size": _i(r.get("size")), "reboot": bool(r.get("reboot")), "cves": cves, "code": _i(r.get("code")), "hresult": _i(r.get("hresult"))})
    return out


LOG_LINE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\s+(.*)$")
PHASES = (("start", "looking for updates", "offers"), ("offers", "downloading", "download"), ("download", "installing", "install"), ("install", "restarting and finishing off", "finished"))


def _at(text):
    try:
        return dt.datetime.fromisoformat(str(text).replace("Z", "+00:00")).replace(tzinfo=None).timestamp()
    except ValueError:
        return None


def _span(sec: float) -> str:
    m = max(0, int(round(sec / 60)))
    return f"{m // 60} h {m % 60} min" if m >= 60 else f"{m} min" if m >= 1 else "under a minute"


def timing(log: str, res: dict | None = None) -> str:
    """One plain sentence on how long Windows took, and where the time went, from the job's own time-stamped log and its result. '' when there is nothing to say."""
    marks = {}
    for ln in str(log or "").splitlines():
        m = LOG_LINE.match(ln.strip())
        if not m:
            continue
        ts, text = _at(m.group(1)), m.group(2)
        key = ("start" if text.startswith("start, boot 1") else "offers" if text.startswith("Windows Update offers") else "download" if text.startswith("download result")
               else "install" if text.startswith("install result") else "finished" if text.startswith("finished") else "")
        if ts is not None and key:
            marks.setdefault(key, ts)
    total = None
    if res and _at(res.get("started")) is not None and _at(res.get("finished")) is not None:
        total = _at(res["finished"]) - _at(res["started"])
    elif "start" in marks and "finished" in marks:
        total = marks["finished"] - marks["start"]
    if total is None or total < 0:
        return ""
    parts = [f"{what} {_span(marks[b] - marks[a])}" for a, what, b in PHASES if a in marks and b in marks and marks[b] >= marks[a]]
    return f"Windows took {_span(total)} in all" + (": " + ", ".join(parts) if parts else "") + "."


def parse_result(raw: bytes | None) -> dict | None:
    """What the job wrote, checked: None when there is no usable result."""
    if not raw:
        return None
    try:
        d = json.loads(raw.decode("utf-8-sig", "replace"))
    except ValueError:
        return None
    if not isinstance(d, dict) or not ID_RE.match(str(d.get("id", ""))):
        return None
    return {"id": d["id"], "mode": _s(d.get("mode"), 10), "dry": bool(d.get("dry")), "ok": bool(d.get("ok")), "error": _s(d.get("error"), 300), "build": _s(d.get("build"), 12), "ubr": _i(d.get("ubr")),
            "ubr0": _i(d.get("ubr0")), "offered": _rows(d.get("offered")), "skipped": _rows(d.get("skipped")), "installed": _rows(d.get("installed")), "failed": _rows(d.get("failed")), "reboot_pending": bool(d.get("reboot_pending")),
            "boots": _i(d.get("boots")), "cleaned": bool(d.get("cleaned")), "started": _s(d.get("started"), 40), "finished": _s(d.get("finished"), 40)}
