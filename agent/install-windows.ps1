# UNTESTED. Run in an elevated PowerShell INSIDE a Windows guest.
# Needs: Python 3.8+ on PATH, and the virtio-serial driver ("vioserial") from the virtio-win ISO installed in the guest.
$ErrorActionPreference = "Stop"
$dir = "C:\ProgramData\VMOS"
New-Item -ItemType Directory -Force -Path $dir, "$dir\Inbox", "$dir\Outbox" | Out-Null
Copy-Item "$PSScriptRoot\vmos_agent.py" "$dir\vmos_agent.py" -Force
$py = (Get-Command python).Source
$action  = New-ScheduledTaskAction -Execute $py -Argument "`"$dir\vmos_agent.py`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$princ   = New-ScheduledTaskPrincipal -UserId "SYSTEM" -RunLevel Highest
Register-ScheduledTask -TaskName "VMOS Agent" -Action $action -Trigger $trigger -Principal $princ -Force | Out-Null
Start-ScheduledTask -TaskName "VMOS Agent"
Write-Host "Installed. Drop files in $dir\Outbox to offer them to the host."
