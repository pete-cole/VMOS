"""The watcher programs that run inside a machine (vmos/smartsec/sensors/).

  * both are filled in correctly and refuse a bad address or code;
  * the Linux watcher is RUN for real here, against the real web doors of a real server: it enrols with its one-time code, places its decoys, reports, and a changed decoy cuts the machine
    off. (Needs to run as root, as the watcher does. The one program it calls that this test machine may not have, `ss`, is played by a stand-in that prints what `ss` prints.)
  * the Windows watcher is run under PowerShell with stand-ins for the Windows commands it calls (there is no Windows here): its text parses, it gathers a report of the right shape, it does
    not report its own task or its own script, a program number that Windows re-used is not taken for a parent, and the report it makes is judged quiet by the real rules. Needs `pwsh`
    (PowerShell 7) on the PATH, or VMOS_TEST_PWSH pointing at it; skipped otherwise. THIS IS NOT A TEST ON WINDOWS: Windows PowerShell 5.1 and the real commands may still differ."""
import json
import os
import shutil
import stat
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from vmos.smartsec import catalog as K, rules as R, sensor as SN

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
ON = {f["id"] for f in K.FEATURES if f["default"] is True}
PWSH = os.environ.get("VMOS_TEST_PWSH") or shutil.which("pwsh")


def test_the_watcher_programs_are_filled_in_and_refuse_a_bad_address_or_code(tmp_path):
    for kind in SN.KINDS:
        t = SN.render(kind, "https://192.168.1.10:8443", "ABCD-EFGH-JKLM-NPQR", {"sha256": "AB" * 32})
        assert "@@" not in t and "ABCD-EFGH-JKLM-NPQR" in t and "192.168.1.10:8443" in t
    f = tmp_path / "s.py"
    f.write_text(SN.render("linux", "https://192.168.1.10:8443", "ABCD-EFGH-JKLM-NPQR", None))
    import py_compile
    py_compile.compile(str(f), doraise=True)
    with pytest.raises(ValueError):
        SN.render("windows", "https://x';calc;'", "ABCD-EFGH-JKLM-NPQR", None)
    with pytest.raises(ValueError):
        SN.render("windows", "https://192.168.1.10:8443", "bad code", None)
    with pytest.raises(ValueError):
        SN.render("solaris", "https://192.168.1.10:8443", "ABCD-EFGH-JKLM-NPQR", None)
    c = SN.commands("windows", "https://192.168.1.10:8443", "ABCD-EFGH-JKLM-NPQR", {"sha256": "AB" * 32})
    assert any("Invoke-WebRequest" in s["code"] for s in c["steps"])
    w = SN.render("windows", "https://192.168.1.10:8443", "ABCD-EFGH-JKLM-NPQR", None)
    assert "never runs commands from the server" in w and "What it changes on this machine" in w            # it says what it does to the machine before anyone runs it


# ---- Linux: the real thing ----------------------------------------------------------------------------------------------------------------------------------------
SS = """#!/bin/sh
# a stand-in for `ss` (not on this test machine): prints what `ss -tnpH state established` and `ss -unpH` print
case "$*" in
  *-tnpH*) echo '0      0      10.0.0.5:51000    93.184.216.34:443    users:(("curl",pid=4242,fd=5))'
           echo '0      0      127.0.0.1:40000   127.0.0.1:5432       users:(("psql",pid=4243,fd=3))'
           echo '0      0      [2001:db8::5]:51002 [2606:4700::6810:1]:443 users:(("firefox",pid=4244,fd=90))' ;;
  *-unpH*) echo 'UNCONN 0      0      0.0.0.0:60123    0.0.0.0:*    users:(("firefox",pid=4244,fd=91))' ;;
esac
"""


@pytest.mark.skipif(os.geteuid() != 0 if hasattr(os, "geteuid") else True, reason="the watcher installs as root")
def test_the_linux_watcher_enrols_reports_and_a_changed_decoy_cuts_the_machine_off(tmp_path):
    from demosite import ADM, Site
    site = Site(tmp_path / "site")
    site.start()
    try:
        core, sm = site.core, site.core.smart
        assert not sm.demo
        vid = core.create_vm("Linux box", 0.01, 64, 1)["id"]
        core.fw.ensure(vid)
        real = sm._watched
        sm._watched = lambda: [dict(w, ip="127.0.0.1") if w["vid"] == vid else w for w in real()]        # the "machine" is this computer
        sm.set_cfg(ADM, {"learn_hours": 0})
        sm.intel.refresh = lambda *a, **k: {}
        code = sm.new_code(ADM, vid, site.url)["code"]
        r = subprocess.run(["curl", "-fsS", f"{site.url}/smart/sensor/linux/{code}"], capture_output=True, text=True, timeout=30) if shutil.which("curl") else None
        script = tmp_path / "vmos-sensor.py"
        script.write_text(r.stdout if r and r.returncode == 0 else SN.render("linux", site.url, code, None))      # fetched through the real door where curl is at hand
        assert f'CODE = "{code}"' in script.read_text()
        home = tmp_path / "homes" / "sam"
        (home / "Documents").mkdir(parents=True)
        (tmp_path / "homes" / "nodocs").mkdir()
        fake = tmp_path / "bin"
        fake.mkdir()
        (fake / "ss").write_text(SS)
        (fake / "ss").chmod(0o755)
        env = dict(os.environ, YADO_SENSOR_CONF=str(tmp_path / "etc"), YADO_SENSOR_DIR=str(tmp_path / "lib"), YADO_SENSOR_HOMES=str(tmp_path / "homes"), YADO_SENSOR_NOSERVICE="1", PATH=f"{fake}:{os.environ['PATH']}")
        p = subprocess.run([sys.executable, str(script)], env=env, capture_output=True, text=True, timeout=120)
        assert p.returncode == 0, p.stdout + p.stderr
        assert "set up on this machine" in p.stdout
        # enrolled, with the code used up and taken out of the installed copy
        m = sm._m(vid)
        assert m["sensor"]["key"] and m["sensor"]["n"] == 1 and m["sensor"]["os"] == "Linux" and m["sensor"]["sampled"] == 1
        assert 'CODE = ""' in (tmp_path / "lib" / "sensor.py").read_text() and (tmp_path / "etc" / "sensor.json").stat().st_mode & 0o777 == 0o600
        # the decoys: hidden, in the folder that exists, owned like it, and none made where nobody keeps documents
        decoys = sorted(x.name for x in (home / "Documents").iterdir())
        assert decoys == [".Passwords - backup.txt", ".Payroll 2026 (confidential).csv"] and not (tmp_path / "homes" / "nodocs" / "Documents").exists()
        assert sm.status_of(vid) in ("ok", "watch") and not sm.is_quarantined(vid) and not sm.flags(), [(f["rule"], f["points"], f["evidence"]) for f in m["f_sensor"]]       # this very test machine, judged: nothing to warn about
        # what it gathers: which program holds which connection (through the stand-in `ss`), and the programs that run here
        sys.path.insert(0, str(tmp_path / "lib"))
        ns = {}
        exec(compile((tmp_path / "lib" / "sensor.py").read_text().replace('if __name__ == "__main__":', "if False:"), "sensor.py", "exec"), ns)
        os.environ["PATH"], keep = env["PATH"], os.environ["PATH"]
        try:
            body = ns["gather"]({"decoys": []}, 1)
        finally:
            os.environ["PATH"] = keep
        rep = R.clean_report(body)
        assert {(s["proto"], s["lport"], s["proc"]) for s in rep["socks"]} == {("tcp", 51000, "curl"), ("tcp", 51002, "firefox"), ("udp", 60123, "firefox")}        # (the one to this machine itself is left out)
        assert {(c["proc"], c["dst"], c["port"]) for c in rep["conns"]} == {("curl", "93.184.216.34", 443), ("firefox", "2606:4700::6810:1", 443)}
        assert rep["sampled"] == 1 and any(p["name"].startswith("python") for p in rep["procs"]) and rep["os"] == "Linux"
        assert R.evaluate_report(rep, {"features": ON, "boot": True}) == [] or all(f["points"] < 35 for f in R.evaluate_report(rep, {"features": ON, "boot": True}))      # this very test machine, judged: nothing to warn about
        # a program rewrites a decoy: the next report cuts the machine off
        (home / "Documents" / ".Passwords - backup.txt").write_text("encrypted!")
        sm.hits.clear()
        q = subprocess.run([sys.executable, str(tmp_path / "lib" / "sensor.py"), "quick"], env=env, capture_output=True, text=True, timeout=120)
        assert q.returncode == 0, q.stdout + q.stderr
        assert sm.is_quarantined(vid) and "decoy" in next(f for f in sm.flags() if f["vid"] == vid)["rules"]
        # and it removes itself, decoys included
        u = subprocess.run([sys.executable, str(tmp_path / "lib" / "sensor.py"), "uninstall"], env=env, capture_output=True, text=True, timeout=60)
        assert u.returncode == 0 and not (tmp_path / "lib").exists() and list((home / "Documents").iterdir()) == []
    finally:
        site.stop()


@pytest.mark.skipif(os.geteuid() != 0 if hasattr(os, "geteuid") else True, reason="needs root, like the watcher itself")
def test_the_linux_watcher_never_writes_reads_or_hands_over_anything_through_a_planted_link(tmp_path, monkeypatch):
    """The watcher is root and works inside folders ordinary people can write to. Somebody who plants a link under a decoy's name, or in place of the Documents folder, before the
    watcher is installed must not get root to create a file somewhere else and hand it over (that would be a way to become root)."""
    homes = tmp_path / "homes"
    monkeypatch.setenv("YADO_SENSOR_HOMES", str(homes))
    monkeypatch.setenv("YADO_SENSOR_CONF", str(tmp_path / "etc"))
    ns = {}
    exec(compile(SN.render("linux", "https://192.168.1.10:8443", "ABCD-EFGH-JKLM-NPQR", None).replace('if __name__ == "__main__":', "if False:"), "sensor.py", "exec"), ns)
    one, two = sorted(ns["DECOYS"])
    target, elsewhere = tmp_path / "root-only" / "cron.d-evil", tmp_path / "elsewhere"
    (tmp_path / "root-only").mkdir()
    elsewhere.mkdir()
    sam, eve, bob = homes / "sam", homes / "eve", homes / "bob"
    for h, uid in ((sam, 2001), (eve, 2002), (bob, 2003)):
        h.mkdir(parents=True)
        os.chown(h, uid, uid)
    (sam / "Documents").mkdir()
    os.chown(sam / "Documents", 2001, 2001)
    os.symlink(target, sam / "Documents" / one)                                                   # a link to a file that does not exist yet, under the first decoy's name
    os.symlink(elsewhere, eve / "Documents")                                                      # the whole folder swapped for a link
    (bob / "Documents").mkdir()
    os.chown(bob / "Documents", 2999, 2999)                                                       # a "Documents" in bob's home that is not bob's
    st = {}
    ns["place_decoys"](st)
    assert not target.exists() and os.path.islink(sam / "Documents" / one)                        # nothing was created through the link, and the link was not touched
    assert list(elsewhere.iterdir()) == [] and list((bob / "Documents").iterdir()) == []          # nothing was written through the swapped folder, nor into a folder that is not its owner's
    assert [d["path"] for d in st["decoys"]] == [str(sam / "Documents" / two)]                    # the other decoy is there and watched; the name with the link under it is left alone
    made = os.lstat(sam / "Documents" / two)
    assert (made.st_uid, made.st_gid) == (2001, 2001) and made.st_mode & 0o777 == 0o600
    assert ns["check_decoys"](st) == []
    # afterwards: the decoy swapped for a link to a file only root may read, then for a pipe that would make a reader wait for ever. Reported as changed; never followed, never waited on
    real = sam / "Documents" / two
    real.unlink()
    os.symlink("/etc/shadow", real)
    assert ns["check_decoys"](st) == [{"name": two, "what": "changed"}]
    real.unlink()
    os.mkfifo(real)
    t0 = time.monotonic()
    assert ns["check_decoys"](st) == [{"name": two, "what": "changed"}] and time.monotonic() - t0 < 5
    ns["rearm"](st, [{"name": two, "what": "changed"}])
    assert stat.S_ISFIFO(os.lstat(real).st_mode)                                                  # what is there is left as it is (for whoever examines the machine), and not adopted as the decoy
    real.unlink()
    assert ns["check_decoys"](st) == [{"name": two, "what": "deleted"}]
    ns["rearm"](st, [{"name": two, "what": "deleted"}])                                           # once the server has taken the report, the tripwire is set again
    again = os.lstat(real)
    assert stat.S_ISREG(again.st_mode) and again.st_uid == 2001 and ns["check_decoys"](st) == []
    real.write_text("encrypted!")
    assert ns["check_decoys"](st) == [{"name": two, "what": "changed"}]
    ns["rearm"](st, [{"name": two, "what": "changed"}])
    assert ns["check_decoys"](st) == [] and real.read_text() == "encrypted!"                      # remembered as it is now (and left as it is): only a further change counts
    real.write_text("encrypted twice")
    assert ns["check_decoys"](st) == [{"name": two, "what": "changed"}]
    # the folder itself swapped for a link later: said once, then no longer watched
    os.rename(sam / "Documents", sam / "Documents.real")
    os.symlink(elsewhere, sam / "Documents")
    assert ns["check_decoys"](st) == [{"name": two, "what": "deleted"}] and st["decoys"] == [] and list(elsewhere.iterdir()) == []
    assert ns["boot_time"]() == ns["boot_time"]() and abs(ns["boot_time"]() - (time.time() - float(open("/proc/uptime").read().split()[0]))) < 5       # the same number at every run


# ---- Windows: under PowerShell, with stand-ins for the Windows commands -------------------------------------------------------------------------------------------
MOCKS = r"""
$ErrorActionPreference = 'Stop'
$env:ProgramData = '@TMP@/ProgramData'; $env:SystemRoot = 'C:\Windows'; $env:COMPUTERNAME = 'TESTPC'
$global:T = Get-Date
$global:SelfPath = Join-Path (Join-Path $env:ProgramData 'YadoOne') 'vmos-sensor.ps1'
function P($id, $par, $name, $path, $cmd, $age) { [pscustomobject]@{ ProcessId = $id; ParentProcessId = $par; Name = $name; ExecutablePath = $path; CommandLine = $cmd; CreationDate = $global:T.AddMinutes(-$age) } }
$global:MOCKPROCS = @(
  (P 4 0 'System' $null $null 3000),
  (P 600 500 'winlogon.exe' 'C:\Windows\System32\winlogon.exe' 'winlogon.exe' 2990),
  (P 500 4 'chrome.exe' 'C:\Program Files\Google\Chrome\Application\chrome.exe' 'chrome.exe' 60),                # Windows gave the number 500 to a later program: it is NOT winlogon's parent
  (P 1000 990 'explorer.exe' 'C:\Windows\explorer.exe' 'C:\Windows\explorer.exe' 2980),
  (P 2000 1000 'calc.exe' 'C:\Windows\System32\calc.exe' 'calc.exe' 30),
  (P 2100 1000 'acct.exe' 'C:\Users\sam\AppData\Local\Acct\acct.exe' 'acct.exe --sync' 200),
  (P 3000 700 'powershell.exe' 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "C:\ProgramData\YadoOne\vmos-sensor.ps1" -Mode Run' 1)
)
$global:LOOKS = 0
function Get-CimInstance { param([Parameter(Position = 0)]$ClassName, $Filter)
  if ($ClassName -eq 'Win32_OperatingSystem') { return [pscustomobject]@{ LastBootUpTime = $global:T.AddMinutes(-3000) } }
  if ($ClassName -eq 'Win32_Service') { return @([pscustomobject]@{ Name = 'OddSvc'; PathName = 'C:\Users\sam\AppData\Local\Temp\svc.exe' }, [pscustomobject]@{ Name = 'Spooler'; PathName = 'C:\Windows\System32\spoolsv.exe' }) }
  if ($Filter) { $id = [int]($Filter -replace 'ProcessId=', ''); if ($id -eq 4100) { return (P 4100 1000 'late.exe' 'C:\Program Files\Late\late.exe' 'late.exe' 0) }; return ($global:MOCKPROCS | Where-Object { $_.ProcessId -eq $id }) }
  return $global:MOCKPROCS }
function Get-NetTCPConnection { param($State, $ErrorAction)
  $global:LOOKS++
  $c = @([pscustomobject]@{ LocalPort = 50001; RemoteAddress = '13.107.1.1'; RemotePort = 443; OwningProcess = 2000 },
         [pscustomobject]@{ LocalPort = 50002; RemoteAddress = '142.250.1.1'; RemotePort = 443; OwningProcess = 500 },
         [pscustomobject]@{ LocalPort = 50003; RemoteAddress = '127.0.0.1'; RemotePort = 8080; OwningProcess = 500 })
  if ($global:LOOKS -ge 2) { $c += [pscustomobject]@{ LocalPort = 50009; RemoteAddress = '203.0.113.77'; RemotePort = 443; OwningProcess = 4100 } }      # a program that started between two looks
  return $c }
function Get-NetUDPEndpoint { param($ErrorAction) return @([pscustomobject]@{ LocalPort = 61000; OwningProcess = 500 }, [pscustomobject]@{ LocalPort = 53; OwningProcess = 4 }) }
function Get-DnsClientCache { param($ErrorAction) return @([pscustomobject]@{ Entry = 'finance.services.microsoft.com'; Data = '13.107.1.1' }, [pscustomobject]@{ Entry = 'www.google.com'; Data = '142.250.1.1' }, [pscustomobject]@{ Entry = 'cname.only'; Data = $null }) }
function Ev($props) { [pscustomobject]@{ Properties = @($props | ForEach-Object { [pscustomobject]@{ Value = $_ } }) } }
function Get-WinEvent { param($FilterHashtable, $MaxEvents, $ErrorAction)
  if ($FilterHashtable.LogName -eq 'Security') {
    return @((Ev @('s', 'u', 'd', 1, 1, 'C:\Windows\System32\cmd.exe', 't', 2, 'cmd.exe /c dir C:\Reports', 's')),
             (Ev @('s', 'u', 'd', 1, 1, 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', 't', 2, 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "C:\ProgramData\YadoOne\vmos-sensor.ps1" -Mode Run', 's')),
             (Ev @('s', 'u', 'd', 1, 1, 'C:\Windows\System32\notepad.exe', 't', 2, '', 's'))) }
  return @((Ev @(1, 1, 'function Install-Sensor { schtasks /Create /TN x /TR "powershell.exe -WindowStyle Hidden" }', 'id', $global:SelfPath)),       # the watcher's own text: must not be reported
           (Ev @(1, 1, "Get-ChildItem C:\Reports  |  Sort-Object Length", 'id', 'C:\Scripts\report.ps1'))) }
function Get-ScheduledTask { param($ErrorAction)
  return @([pscustomobject]@{ TaskName = 'Yado One SmartSecurity'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = ('-NoProfile -File "' + $global:SelfPath + '" -Mode Run') }) },
           [pscustomobject]@{ TaskName = 'Yado One SmartSecurity (start-up)'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = '-w hidden -enc AAAA' }) },      # the name borrowed by something else: reported
           [pscustomobject]@{ TaskName = 'ZoomUpdater'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'C:\Users\sam\AppData\Roaming\Zoom\bin\Zoom.exe'; Arguments = '--update' }) },
           [pscustomobject]@{ TaskName = 'Defrag'; TaskPath = '\Microsoft\Windows\Defrag\'; Actions = @([pscustomobject]@{ Execute = 'defrag.exe'; Arguments = '' }) }) }
function Get-AuthenticodeSignature { param($LiteralPath) return [pscustomobject]@{ Status = $(if ($LiteralPath -like '*Program Files*') { 'Valid' } else { 'NotSigned' }) } }
function Start-Sleep { param($Seconds) $global:SLEPT += [int]$Seconds }
$global:SLEPT = 0
function Get-ChildItem { [CmdletBinding()] param([Parameter(Position = 0)]$Path, [switch]$Directory, [switch]$Recurse, [switch]$File, [switch]$Force)
  if ($Path -eq 'C:\Users') { $u = @([pscustomobject]@{ Name = 'sam'; FullName = '@TMP@/Users/sam' }, [pscustomobject]@{ Name = 'Public'; FullName = '@TMP@/Users/Public' })
    if ($global:MORE) { $u += [pscustomobject]@{ Name = 'eve'; FullName = '@TMP@/Users/eve' }; $u += [pscustomobject]@{ Name = 'mallory'; FullName = '@TMP@/Users/mallory' } }
    return $u }
  Microsoft.PowerShell.Management\Get-ChildItem -Path $Path -Recurse:$Recurse -File:$File -Force:$Force -ErrorAction SilentlyContinue }
"""
DRIVE = r"""
$s = Load-State
Place-Decoys $s
$one = Gather $s 3
Save-State $s
$s2 = Load-State
Set-Content -LiteralPath (Join-Path '@TMP@/Users/sam/Documents' 'Passwords - backup.txt') -Value 'encrypted'
1..3 | ForEach-Object { Set-Content -LiteralPath (Join-Path '@TMP@/Users/sam/Documents' "photo$_.heic") -Value 'x' }
$two = Gather $s2 1
Rearm-Decoys $s2 $two.decoys                                                  # the server took the report: the changed decoy is remembered as it is now
$quiet = @(Check-Decoys $s2).Count
$kept = Get-Content -Raw -LiteralPath (Join-Path '@TMP@/Users/sam/Documents' 'Passwords - backup.txt')
Remove-Item -Force -LiteralPath (Join-Path '@TMP@/Users/sam/Documents' 'Payroll 2026 (confidential).csv')
$del = @(Check-Decoys $s2)
Rearm-Decoys $s2 $del                                                         # a deleted one is put back
$back = Test-Path -LiteralPath (Join-Path '@TMP@/Users/sam/Documents' 'Payroll 2026 (confidential).csv')
$quiet2 = @(Check-Decoys $s2).Count
$global:MORE = $true                                                          # two more people: one with a link under a decoy's name, one whose Documents is a link to somewhere else
$s3 = @{ decoys = @() }
Place-Decoys $s3
$global:MORE = $false
Remove-Item -Recurse -Force '@TMP@/Users/sam/Documents'
$three = @(Check-Decoys $s2)
@{ one = $one; two = $two; slept = $global:SLEPT; decoys = @($s.decoys | ForEach-Object { [string]$_.path }); names = @($s2.names.Keys); gone = $three.Count; left = @($s2.decoys).Count;
   quiet = $quiet; kept = $kept.Trim(); del = $del; back = $back; quiet2 = $quiet2; more = @($s3.decoys | ForEach-Object { [string]$_.path }) } | ConvertTo-Json -Depth 9 -Compress
"""


def run_ps(tmp_path, text):
    f = tmp_path / "t.ps1"
    f.write_text(text)
    p = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(f)], capture_output=True, text=True, timeout=180, env=dict(os.environ, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT="1"))
    assert p.returncode == 0, p.stdout[-3000:] + p.stderr[-3000:]
    return p.stdout


@pytest.mark.skipif(not PWSH, reason="PowerShell (pwsh) is not on this machine")
def test_the_windows_watcher_parses_as_powershell(tmp_path):
    script = tmp_path / "vmos-sensor.ps1"
    script.write_text(SN.render("windows", "https://192.168.1.10:8443", "ABCD-EFGH-JKLM-NPQR", {"sha256": "AB" * 32}))
    out = run_ps(tmp_path, textwrap.dedent(f"""
        $tokens = $null; $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile('{script}', [ref]$tokens, [ref]$errs)
        if ($errs.Count) {{ $errs | ForEach-Object {{ "{{0}}:{{1}} {{2}}" -f $_.Extent.StartLineNumber, $_.Extent.StartColumnNumber, $_.Message }}; exit 1 }}
        "ok $($tokens.Count)"
    """))
    assert out.startswith("ok ")


@pytest.mark.skipif(not PWSH, reason="PowerShell (pwsh) is not on this machine")
def test_the_windows_watcher_gathers_a_report_the_server_understands_and_does_not_report_itself(tmp_path):
    (tmp_path / "Users" / "sam" / "Documents").mkdir(parents=True)
    (tmp_path / "Users" / "sam" / "Documents" / "letter.docx").write_text("x")
    (tmp_path / "Users" / "Public").mkdir()
    (tmp_path / "ProgramData" / "YadoOne").mkdir(parents=True)
    (tmp_path / "Users" / "eve" / "Documents").mkdir(parents=True)
    os.symlink(tmp_path / "not-there-yet.txt", tmp_path / "Users" / "eve" / "Documents" / "Passwords - backup.txt")      # a link planted under a decoy's name
    (tmp_path / "Users" / "mallory").mkdir()
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", tmp_path / "Users" / "mallory" / "Documents")                                     # a Documents folder that is really a link to somewhere else
    body = SN.render("windows", "https://192.168.1.10:8443", "ABCD-EFGH-JKLM-NPQR", {"sha256": "AB" * 32})
    body = body[:body.rindex("if (-not $Mode)")]                                               # everything but the last two lines, which would start installing
    text = MOCKS.replace("@TMP@", str(tmp_path)) + "\n. {\n" + body + "\n}\n" + DRIVE.replace("@TMP@", str(tmp_path))
    d = json.loads(run_ps(tmp_path, text).strip().splitlines()[-1])
    one, two = d["one"], d["two"]
    # the shape the server expects
    assert one["v"] == 1 and one["host"] == "TESTPC" and one["sampled"] == 3 and d["slept"] == 40 and isinstance(one["boot"], int) and one["uptime"] > 100000
    procs = {p["name"]: p for p in one["procs"]}
    assert procs["winlogon.exe"]["parent"] == ""                                                # the re-used number is not taken for a parent
    assert procs["calc.exe"]["parent"] == "explorer.exe" and procs["calc.exe"]["signed"] is True and procs["acct.exe"]["signed"] is False and procs["chrome.exe"]["signed"] is True
    socks = {(s["t"], s["l"]): s["n"] for s in one["socks"]}
    assert socks == {("tcp", 50001): "calc.exe", ("tcp", 50002): "chrome.exe", ("tcp", 50009): "late.exe", ("udp", 61000): "chrome.exe"}       # looked at again and again: the late-comer is there, loopback and the system's own ports are not
    conns = {c["proc"]: c for c in one["conns"]}
    assert conns["calc.exe"]["host"] == "finance.services.microsoft.com" and conns["calc.exe"]["dst"] == "13.107.1.1" and conns["late.exe"]["host"] == ""
    assert one["names"]["13.107.1.1"] == "finance.services.microsoft.com" and one["names"]["142.250.1.1"] == "www.google.com" and "13.107.1.1" in d["names"]      # remembered for the next run too
    assert set(one["dns"]) == {"finance.services.microsoft.com", "www.google.com", "cname.only"}                                                               # every name it looked up
    tasks = {p["name"] for p in one["persist"] if p["kind"] == "task"}
    assert tasks == {"ZoomUpdater", "Yado One SmartSecurity (start-up)"}                        # its own task is left out only while it really is its own; Microsoft's are left out
    assert [p["name"] for p in one["persist"] if p["kind"] == "service"] == ["OddSvc"]
    cmds = [c["cmd"] for c in one["cmds"]]
    assert "cmd.exe /c dir C:\\Reports" in cmds and "Get-ChildItem C:\\Reports | Sort-Object Length" in cmds and not any("Install-Sensor" in c for c in cmds)      # its own script text is not reported
    assert one["decoys"] == [] and len(d["decoys"]) == 2 and all("Documents" in p for p in d["decoys"])
    assert one["files"] == {"renamed_per_min": 0, "new_ext": []}
    # the server takes it, and judges this ordinary machine quiet (its own run line is not a sign; nor is a per-user updater task it found on its first look)
    rep = R.clean_report(one)
    assert len(rep["socks"]) == 4 and rep["names"]["13.107.1.1"] == "finance.services.microsoft.com" and rep["sampled"] == 3
    from vmos.smartsec import baseline as B
    base = B.fresh(0)
    B.seed(base, rep)
    fs = R.evaluate_report(rep, {"features": ON, "known_persist": set(base["persist"])})
    assert not [f for f in fs if f["points"] >= 35], [(f["rule"], f["points"], f["evidence"]) for f in fs]
    assert not any(f["rule"] in ("cmd:ps-hidden", "wrong-parent", "cmd:persist-cmd", "never-net") for f in fs), [(f["rule"], f["evidence"]) for f in fs]
    # the second run: the decoy was rewritten, and files with an ending this machine never had appeared
    assert two["decoys"] == [{"name": "Passwords - backup.txt", "what": "changed"}] and two["sampled"] == 1
    assert two["files"]["new_ext"] == [".heic"] and two["files"]["renamed_per_min"] >= 0
    got = {f["rule"]: f for f in R.evaluate_report(R.clean_report(two), {"features": ON, "known_persist": set(base["persist"])})}
    assert got["decoy"]["fatal"]
    # once the server has taken the report the tripwire is set again: the changed decoy is left as it is and remembered so, a deleted one is put back
    assert d["quiet"] == 0 and d["kept"] == "encrypted" and d["del"] == [{"name": "Payroll 2026 (confidential).csv", "what": "deleted"}] and d["back"] is True and d["quiet2"] == 0
    # nothing is ever written through a link: not under a decoy's name, not through a Documents folder that is one
    assert not (tmp_path / "not-there-yet.txt").exists() and list((tmp_path / "elsewhere").iterdir()) == []
    assert [os.path.basename(x) for x in d["more"] if "/eve/" in x] == ["Payroll 2026 (confidential).csv"] and not [x for x in d["more"] if "/mallory/" in x]
    # a person's whole profile removed: not a sign, and the decoys there are no longer watched
    assert d["gone"] == 0 and d["left"] == 0


def test_a_vmos_vm_enrols_with_no_code_by_its_own_address_and_a_template_copy_becomes_itself(tmp_path):
    from demosite import Site
    from vmos.smartsec.service import SmartError
    site = Site(tmp_path / "site")
    site.start()
    try:
        core, sm = site.core, site.core.smart
        a = core.create_vm("Box A", 0.01, 64, 1)["id"]
        b = core.create_vm("Box B", 0.01, 64, 1)["id"]
        core.fw.ensure(a)
        core.fw.ensure(b)
        real = sm._watched
        ips = {a: "10.9.0.5", b: "10.9.0.6"}
        sm._watched = lambda: [dict(w, ip=ips.get(w["vid"], w["ip"])) for w in real()]

        # codeless enrolment: the server knows which of its OWN machines this is, from the address the request came in on
        r = sm.auto_enrol("10.9.0.5")
        tok_a = f"{a}.{r['secret']}"
        assert r["id"] == a and r["secret"]
        assert sm.admit(tok_a, "10.9.0.5") == a                        # the key works from that machine's own address
        with pytest.raises(SmartError):
            sm.admit(tok_a, "10.9.0.9")                                # and only from there (checked before the rate limiter)

        # no machine at this address, or (a stale record) two: refused, never a guess
        with pytest.raises(SmartError):
            sm.auto_enrol("10.9.0.250")
        sm._watched = lambda: [dict(w, ip="10.9.0.5") for w in real()]
        with pytest.raises(SmartError):
            sm.auto_enrol("10.9.0.5")
        sm._watched = lambda: [dict(w, ip=ips.get(w["vid"], w["ip"])) for w in real()]

        # a copy of A, built into machine B, carries A's token but sits at B's address: reporting as A from there is refused,
        # so the watcher re-enrols by its own address and becomes B, while A's own record is left untouched
        with pytest.raises(SmartError):
            sm.admit(tok_a, "10.9.0.6")
        copy = sm.auto_enrol("10.9.0.6")
        assert copy["id"] == b and b != a
        assert sm.admit(f"{b}.{copy['secret']}", "10.9.0.6") == b
        assert sm._m(a)["sensor"]["key"] and sm._m(b)["sensor"]["key"] != sm._m(a)["sensor"]["key"]
    finally:
        site.stop()


def test_the_codeless_door_refuses_a_request_passed_on_by_a_tunnel_or_proxy(tmp_path):
    import urllib.error
    import urllib.request
    from demosite import Site
    site = Site(tmp_path / "site")
    site.start()
    try:
        req = urllib.request.Request(site.url + "/smart/enrol/auto", data=b"{}",
                                     headers={"Content-Type": "application/json", "Cf-Connecting-Ip": "203.0.113.7"}, method="POST")
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=30)
        assert e.value.code == 403                                     # ip_of refuses anything that did not arrive straight on the machine's own connection
    finally:
        site.stop()
