"""The small setup disc attached to a new Windows machine (volume label VMOS_SETUP).

It holds a Windows Setup answer file (`autounattend.xml`, which Setup finds on any attached disc) that switches off Windows 11's TPM / Secure Boot / RAM / CPU checks
(the same four registry values people set by hand with Shift+F10), and one more thing: while Windows is being set up (the "specialize" step, before the first sign-in, running
as the system) it runs `vmos-drivers.ps1` from this same disc, which copies the drivers from the Windows drivers disc (drivers.py) into Windows. Windows checks the signature of
every driver itself. Everything else in Setup stays interactive, and nothing is left installed in the machine except those drivers and the small screen-size service that goes with the display driver.
"""
import io

import pycdlib

CHECKS = ("BypassTPMCheck", "BypassSecureBootCheck", "BypassRAMCheck", "BypassCPUCheck")
NS = ('xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"')
COMP = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'


# Run by Windows during setup. Plain ASCII on purpose: Windows PowerShell reads a file without a byte-order mark as the local code page.
DRIVERS_SCRIPT = r"""# VMOS: adds the Windows drivers from the virtio-win disc to this Windows, the display driver among them (with its hardware cursor turned on), and the small service that lets the screen follow the size of the VMOS window. Runs once during setup. Safe to run again.
param([switch]$Show)
$ErrorActionPreference = 'Continue'
$log = Join-Path $env:SystemRoot 'Temp\vmos-drivers.log'
function Say($m) {
  try { Add-Content -Path $log -Value ('{0}  {1}' -f (Get-Date -Format s), $m) } catch { }
  if ($Show) { Write-Host $m }
}
function Finish() {
  if ($Show) { Write-Host ''; Read-Host 'Press Enter to close this window' | Out-Null }
  exit 0
}
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if ($Show -and -not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "{0}" -Show' -f $PSCommandPath)
  exit 0
}
try {
  $root = $null
  foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
    if ($d.DriveType -eq 'CDRom' -and $d.IsReady -and (Test-Path ($d.Name + 'NetKVM')) -and (Test-Path ($d.Name + 'viogpudo'))) { $root = $d.Name; break }
  }
  if (-not $root) { Say 'No Windows drivers disc found, so nothing was added. In VMOS, open the machine settings, tick the Windows drivers disc, and start the machine again.'; Finish }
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
  if ($Show) {
    # Only for a person running this on a Windows that is already installed (not while Setup itself is running this unattended): the storage drivers just staged above are not
    # necessarily set to load at boot yet, because Windows normally only does that once a real matching device has triggered an install. Converting this machine's own disk to
    # virtio-blk before that (Machine settings, Disk) can blue-screen it (INACCESSIBLE_BOOT_DEVICE). Staging already creates each driver's own service entry, so this forces it
    # to load at the earliest boot phase regardless -- the same effect DISM's offline driver injection has, which is the documented way to convert an existing Windows to a new
    # storage controller without reinstalling. This is the best this script can do without a real device to install onto; it is not a substitute for a restore point.
    foreach ($svc in 'viostor', 'vioscsi') {
      $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
      if (Test-Path $key) {
        try { Set-ItemProperty -Path $key -Name 'Start' -Value 0 -Type DWord -ErrorAction Stop; Say ("$svc is set to load at boot (Start=0), so it is ready before the disk is switched to virtio-blk.") }
        catch { Say ("Could not set $svc to load at boot: " + $_.Exception.Message) }
      } else {
        Say ("$svc has no service entry yet, so it was not set to load at boot. Before switching Disk to Faster: attach a small Volume, start Windows once with it attached so Windows installs the driver for a real device, then detach it -- and take a restore point regardless.")
      }
    }
  }
  # The mouse pointer. The display driver can hand the real pointer to the screen viewer, which then draws it itself in the browser, so it follows the mouse at once instead of being painted into the
  # picture about a tenth of a second late. An earlier version of this script turned the setting off again because a viewer then showed a dot or a tiny cross instead of the pointer; checked live on
  # the Preview machine on 2026-12-21 (the setting flipped by hand, then a restart), the pointer drew normally across several places (desktop, the search box, File Explorer), so it is turned on again.
  # The setting is written by the driver's installation, so it is only changed where it is already there.
  $cursorOn = 0; $cursorSeen = 0
  foreach ($k in Get-ChildItem -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue) {
    $v = (Get-ItemProperty -Path $k.PSPath -ErrorAction SilentlyContinue).HWCursor
    if ($null -ne $v) {
      $cursorSeen++
      if ($v -ne 1) {
        try { Set-ItemProperty -Path $k.PSPath -Name 'HWCursor' -Value 1 -Type DWord -ErrorAction Stop; $cursorOn++ } catch { Say ('Could not turn on the hardware cursor: ' + $_.Exception.Message) }
      }
    }
  }
  if ($cursorOn) { Say ('Hardware cursor turned on ({0}). It is used once Windows has restarted.' -f $cursorOn) }
  elseif ($cursorSeen) { Say 'Hardware cursor was already on.' }
  else { Say 'The display driver has no hardware cursor setting yet. Run this again after Windows has restarted.' }
  # The display driver alone gives Windows a list of screen sizes. A small service that comes with it (vgpusrv.exe) makes Windows follow the size of the VMOS window by itself.
  $svc = $null
  foreach ($o in $os) {
    $p = Join-Path $root ('viogpudo\' + $o + '\amd64\vgpusrv.exe')
    if (Test-Path $p) { $svc = $p; break }
  }
  if (-not $svc) {
    $f = Get-ChildItem -Path (Join-Path $root 'viogpudo') -Recurse -Filter 'vgpusrv.exe' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match 'amd64' } | Select-Object -First 1
    if ($f) { $svc = $f.FullName }
  }
  if (-not $svc) {
    $f = Get-ChildItem -Path (Join-Path $env:SystemRoot 'System32\DriverStore\FileRepository') -Recurse -Filter 'vgpusrv.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($f) { $svc = $f.FullName }
  }
  if ($svc) {
    $to = Join-Path $env:ProgramFiles 'VMOS\viogpu'
    New-Item -ItemType Directory -Path $to -Force | Out-Null
    foreach ($f in Get-ChildItem -Path (Split-Path $svc) -File -ErrorAction SilentlyContinue) {
      if ($f.Extension -eq '.exe' -or $f.Extension -eq '.dll') { Copy-Item -Path $f.FullName -Destination $to -Force }
    }
    $out = & (Join-Path $to 'vgpusrv.exe') -i 2>&1 | Out-String
    Say ('Screen size service: ' + (($out -replace '\s+', ' ').Trim()))
    foreach ($s in Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*VioGpu*' -or $_.Name -like '*viogpu*' }) {
      if ($s.Status -ne 'Running') { try { Start-Service -Name $s.Name } catch { Say ('Could not start ' + $s.Name + ': ' + $_.Exception.Message) } }
    }
  } else {
    Say 'The screen size service (vgpusrv.exe) was not found on the drivers disc.'
  }
  $gpu = Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object { $_.PNPDeviceID -like 'PCI\VEN_1AF4*' -and $_.PNPClass -eq 'Display' }
  if ($gpu) { Say ('Display adapter: ' + $gpu.Name + ' (' + $gpu.Status + '). Restart Windows so that it is used.') }
  else { Say 'This machine has no VirtIO display adapter yet. In VMOS, shut the machine down, open its settings, set Display to Improved, and run this again.' }
  if ($Show) {
    # Done: eject this disc (harmless if it does not work -- some Windows builds refuse to eject a disc that was attached before boot) and restart, so everything just staged is used
    # from the next boot on. A short, visible countdown instead of an instant restart, so nothing else open on the machine is lost without warning.
    try {
      $sh = New-Object -ComObject Shell.Application
      $sh.Namespace(17).ParseName($root.TrimEnd('\')).InvokeVerb('Eject')
    } catch { Say ('Could not eject the disc: ' + $_.Exception.Message) }
    Say 'Finished. Restarting Windows in 15 seconds to use the drivers just installed.'
    & shutdown.exe /r /t 15 /c 'Yado One: restarting to finish installing the drivers.'
    exit 0
  }
} catch { Say ('Stopped: ' + $_.Exception.Message) }
Finish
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
