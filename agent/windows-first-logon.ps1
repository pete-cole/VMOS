# Runs ONCE, at the first sign-in of a Windows machine that VMOS created. Started by the answer file on the VMOS helper disc (volume label VMOS_SETUP).
# Installs Python (if missing), the virtio serial driver (so Windows can talk to the host) and the VMOS helper.  Log: C:\ProgramData\VMOS\setup.log
# UNTESTED on a real Windows machine.
$ErrorActionPreference = "Continue"
$dir = "C:\ProgramData\VMOS"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Start-Transcript -Path "$dir\setup.log" -Append | Out-Null
try {
  $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $admin) { Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""; exit }
  $vol = Get-Volume | Where-Object { $_.FileSystemLabel -eq "VMOS_SETUP" } | Select-Object -First 1
  if (-not $vol) { throw "The VMOS helper disc was not found. Is it still attached to this machine?" }
  $src = "$($vol.DriveLetter):\"
  Write-Host "VMOS: setting up the helper from $src"
  Copy-Item "$src\agent\*" $dir -Recurse -Force
  Copy-Item "$src\vendor" "$dir\vendor" -Recurse -Force -ErrorAction SilentlyContinue      # keep the installers so nothing needs the disc afterwards

  $pyexe = (Get-Command python -ErrorAction SilentlyContinue).Source
  if (-not $pyexe) { $pyexe = Get-ChildItem "C:\Program Files\Python3*\python.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName }
  if (-not $pyexe) {
    $inst = Get-ChildItem "$dir\vendor\python-*.exe" | Select-Object -First 1
    if (-not $inst) { throw "No Python installer on the helper disc." }
    Write-Host "VMOS: installing Python..."
    Start-Process $inst.FullName -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_test=0 Include_launcher=0" -Wait
    $pyexe = Get-ChildItem "C:\Program Files\Python3*\python.exe" | Select-Object -First 1 -ExpandProperty FullName
  }
  if (-not $pyexe) { throw "Python did not install." }

  $drv = Get-ChildItem "$dir\vendor\virtio-win-gt-x64.msi" -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($drv) {
    Write-Host "VMOS: installing the virtio drivers..."
    Start-Process msiexec.exe -ArgumentList "/i `"$($drv.FullName)`" /qn /norestart" -Wait
  }

  $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")
  & powershell -NoProfile -ExecutionPolicy Bypass -File "$dir\install-windows.ps1"
  Write-Host ""
  Write-Host "VMOS helper installed. If VMOS does not show this machine as connected within a minute, restart Windows once."
} catch {
  Write-Host "VMOS helper setup stopped: $($_.Exception.Message)" -ForegroundColor Red
  Write-Host "The log is at $dir\setup.log. You can run the setup again from the VMOS helper disc: D:\setup\windows-first-logon.ps1"
}
Stop-Transcript | Out-Null
Start-Sleep -Seconds 20
