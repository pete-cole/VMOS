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
DRIVERS_SCRIPT = r"""# VMOS: adds the Windows drivers from the virtio-win disc to this Windows, the display driver among them (with its hardware cursor turned on), the small service that lets the screen follow the size of the VMOS window, and turns off the window animations and see-through effects that are slow without a graphics card. Runs once during setup. Safe to run again.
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
  # The mouse pointer. The display driver can hand the real pointer to the screen viewer, which then draws it itself in the browser, so it follows the mouse at once. The driver ships with that off
  # (its setting HWCursor is 0), and Windows then paints the pointer into the picture, which arrives about a tenth of a second late. The setting is written by the driver's installation, so it is
  # only changed where it is already there.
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
  # Windows draws every window with the processor when there is no graphics card. Its animations (a window shrinking into the taskbar, fading away when it is closed, menus sliding open) and the
  # see-through effects then make opening, closing, minimising and moving windows look slow, and the closing animation alone adds about a second. They are turned off here, for everyone who is added to
  # this Windows later (the Default user is the template their settings are copied from), and, when this is run by hand, for the person running it. These are the values Windows itself writes when
  # Performance Options is set to "Adjust for best performance", except that window contents are still shown while a window is dragged and text keeps its smooth edges.
  $fx = @(
    @('Control Panel\Desktop', 'UserPreferencesMask', 'REG_BINARY', '9012038010000000'),
    @('Control Panel\Desktop\WindowMetrics', 'MinAnimate', 'REG_SZ', '0'),
    @('Software\Microsoft\Windows\CurrentVersion\Themes\Personalize', 'EnableTransparency', 'REG_DWORD', '0'),
    @('Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced', 'TaskbarAnimations', 'REG_DWORD', '0'),
    @('Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects', 'VisualFXSetting', 'REG_DWORD', '3'),
    @('Software\Microsoft\Windows\DWM', 'EnableAeroPeek', 'REG_DWORD', '0')
  )
  $fxDone = 0
  $hive = Join-Path $env:SystemDrive 'Users\Default\NTUSER.DAT'
  if (Test-Path $hive) {
    $loaded = $false
    if (-not (Test-Path 'Registry::HKEY_USERS\VmosDefault')) {
      & reg.exe load 'HKU\VmosDefault' $hive 2>&1 | Out-Null
      $loaded = ($LASTEXITCODE -eq 0)
    }
    if (Test-Path 'Registry::HKEY_USERS\VmosDefault') {
      foreach ($e in $fx) {
        & reg.exe add ('HKU\VmosDefault\' + $e[0]) /v $e[1] /t $e[2] /d $e[3] /f 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { $fxDone++ }
      }
      if ($loaded) {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg.exe unload 'HKU\VmosDefault' 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Say 'The settings were written but the template could not be closed again; it is closed when Windows restarts.' }
      }
    } else { Say 'Could not open the template settings for new users, so window animations were left as they are.' }
  } else { Say 'No template settings for new users were found, so window animations were left as they are.' }
  if ($Show) {
    foreach ($e in $fx) { & reg.exe add ('HKCU\' + $e[0]) /v $e[1] /t $e[2] /d $e[3] /f 2>&1 | Out-Null }
    & rundll32.exe user32.dll,UpdatePerUserSystemParameters
    Say 'Window animations and see-through effects turned off for you as well. Sign out and in once for all of it to apply.'
  }
  Say ('Window animations and see-through effects turned off for new people ({0} of {1} settings written).' -f $fxDone, $fx.Count)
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
} catch { Say ('Stopped: ' + $_.Exception.Message) }
Finish
""".replace("\n", "\r\n")

# For a Windows that is already installed: the same script, with a file to double-click. VMOS plugs these into the running machine as a small disc (the file-drop disc, see drop.py).
HELPER_CMD = "@echo off\r\ntitle VMOS: install the Windows display driver\r\npowershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0vmos-drivers.ps1\" -Show\r\n"
HELPER_NAME = "Install display driver.cmd"


def helper_files() -> list:
    """[(file name, bytes)] for the helper disc of an installed Windows."""
    return [(HELPER_NAME, HELPER_CMD.encode("ascii")), ("vmos-drivers.ps1", DRIVERS_SCRIPT.encode("ascii"))]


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
