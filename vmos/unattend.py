"""The small setup disc attached to a new Windows machine (volume label VMOS_SETUP).

It holds a Windows Setup answer file (`autounattend.xml`, which Setup finds on any attached disc) that switches off Windows 11's TPM / Secure Boot / RAM / CPU checks
(the same four registry values people set by hand with Shift+F10), and one more thing: while Windows is being set up (the "specialize" step, before the first sign-in, running
as the system) it runs `vmos-drivers.ps1` from this same disc, which copies the drivers from the Windows drivers disc (drivers.py) into Windows. Windows checks the signature of
every driver itself. Everything else in Setup stays interactive, and nothing is left installed in the machine except those drivers.
"""
import io

import pycdlib

CHECKS = ("BypassTPMCheck", "BypassSecureBootCheck", "BypassRAMCheck", "BypassCPUCheck")
NS = ('xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"')
COMP = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'


# Run by Windows during setup. Plain ASCII on purpose: Windows PowerShell reads a file without a byte-order mark as the local code page.
DRIVERS_SCRIPT = r"""# VMOS: adds the Windows drivers from the virtio-win disc to this Windows. Runs once during setup. Safe to run again (right-click, Run with PowerShell, as administrator).
$ErrorActionPreference = 'Continue'
$log = Join-Path $env:SystemRoot 'Temp\vmos-drivers.log'
function Say($m) { try { Add-Content -Path $log -Value ('{0}  {1}' -f (Get-Date -Format s), $m) } catch { } }
try {
  $root = $null
  foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
    if ($d.DriveType -eq 'CDRom' -and $d.IsReady -and (Test-Path ($d.Name + 'NetKVM')) -and (Test-Path ($d.Name + 'viogpudo'))) { $root = $d.Name; break }
  }
  if (-not $root) { Say 'No Windows drivers disc found, so nothing was added.'; exit 0 }
  $build = [Environment]::OSVersion.Version.Build
  $type = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -ErrorAction SilentlyContinue).ProductType
  if ($type -eq 'WinNT') { if ($build -ge 22000) { $os = @('w11', 'w10') } else { $os = @('w10') } }
  elseif ($build -ge 26100) { $os = @('2k25', '2k22') }
  elseif ($build -ge 20348) { $os = @('2k22', '2k19') }
  elseif ($build -ge 17763) { $os = @('2k19', '2k16') }
  else { $os = @('2k16') }
  Say ('Disc {0}, Windows build {1}, driver folders {2}' -f $root, $build, ($os -join ','))
  foreach ($name in 'NetKVM', 'viogpudo', 'viostor', 'vioscsi', 'Balloon', 'vioserial', 'viorng', 'vioinput', 'pvpanic', 'fwcfg', 'qemufwcfg') {
    foreach ($o in $os) {
      $dir = Join-Path $root ($name + '\' + $o + '\amd64')
      if (Test-Path $dir) {
        $out = & pnputil.exe /add-driver (Join-Path $dir '*.inf') /install 2>&1 | Out-String
        Say ('{0} ({1}): {2}' -f $name, $o, (($out -replace '\s+', ' ').Trim()))
        break
      }
    }
  }
} catch { Say ('Stopped: ' + $_.Exception.Message) }
exit 0
""".replace("\n", "\r\n")

# What Setup runs (the path of a command is limited to 259 characters, so no more than the search for the disc is written here).
# Only plain text: no percent signs, ampersands or angle brackets, which an answer file would have to treat specially.
FIND_AND_RUN = ("powershell -NoProfile -ExecutionPolicy Bypass -Command \"foreach($d in 68..90){$f='{0}:\\vmos-drivers.ps1' -f [char]$d;"
                "if(Test-Path $f){powershell -NoProfile -ExecutionPolicy Bypass -File $f;break}};exit 0\"")


def answer_file(drivers: bool = True) -> bytes:
    cmds = "".join(f'        <RunSynchronousCommand wcm:action="add">\n          <Order>{i}</Order>\n'
                   f'          <Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v {n} /t REG_DWORD /d 1 /f</Path>\n        </RunSynchronousCommand>\n'
                   for i, n in enumerate(CHECKS, 1))
    section = f'  <settings pass="windowsPE">\n    <component name="Microsoft-Windows-Setup" {COMP} {NS}>\n      <RunSynchronous>\n{cmds}      </RunSynchronous>\n    </component>\n  </settings>\n'
    if drivers:
        section += (f'  <settings pass="specialize">\n    <component name="Microsoft-Windows-Deployment" {COMP} {NS}>\n      <RunSynchronous>\n'
                    f'        <RunSynchronousCommand wcm:action="add">\n          <Order>1</Order>\n          <Path>{FIND_AND_RUN}</Path>\n'
                    f'          <Description>VMOS: add the Windows drivers</Description>\n        </RunSynchronousCommand>\n      </RunSynchronous>\n    </component>\n  </settings>\n')
    return ('<?xml version="1.0" encoding="utf-8"?>\n<unattend xmlns="urn:schemas-microsoft-com:unattend">\n' + section + '</unattend>\n').encode("utf-8")


def build_iso(drivers: bool = True) -> bytes:
    xml = answer_file(drivers)
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, vol_ident="VMOS_SETUP")
    iso.add_fp(io.BytesIO(xml), len(xml), "/AUTOUNAT.XML;1", joliet_path="/autounattend.xml")
    if drivers:
        ps = DRIVERS_SCRIPT.encode("ascii")
        iso.add_fp(io.BytesIO(ps), len(ps), "/VMOSDRV.PS1;1", joliet_path="/vmos-drivers.ps1")
    out = io.BytesIO()
    iso.write_fp(out)
    iso.close()
    return out.getvalue()
