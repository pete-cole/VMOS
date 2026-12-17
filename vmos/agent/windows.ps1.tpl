<#
 VMOS health check for Windows.

 Run it once, in PowerShell as Administrator:   powershell -ExecutionPolicy Bypass -File .\vmos-health.ps1
 It reports what is installed, which security updates are waiting and whether the antivirus and firewall are on, to your VMOS server, every 15 minutes (every two minutes while the
 server is waiting for something to be fixed). When VMOS asks, it can do only these things: switch the antivirus on, update the antivirus, scan for viruses and remove what is found,
 switch the firewall on, install the waiting security updates, and restart if the updates need it.
 It talks only to the VMOS server named below, over a connection that is checked against the server's own certificate.
 Remove it with:  powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VMOS\vmos-health.ps1" -Mode Uninstall
#>
param([ValidateSet('Install','Run','Uninstall')][string]$Mode = '')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Version = @@VERSION@@
$Url  = '@@URL@@'
$Pin  = '@@PIN_SHA256@@'      # SHA-256 of the server's certificate; empty only when the server has no certificate (then the connection is not protected)
$Code = '@@CODE@@'            # the one-time code; the installed copy has none
$Dir  = Join-Path $env:ProgramData 'VMOS'
$Conf = Join-Path $Dir 'agent.json'

function Say($m) { Write-Host $m }

function Enable-Pin($pin) {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  if (-not $pin) { return }
  if (-not ('VMOSPin' -as [type])) {
    Add-Type -TypeDefinition @'
using System;using System.Net;using System.Net.Security;using System.Security.Cryptography;using System.Security.Cryptography.X509Certificates;
public static class VMOSPin {
  public static string Fp = "";
  public static bool Check(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) {
    if (c == null) return false;
    using (var h = SHA256.Create()) { return BitConverter.ToString(h.ComputeHash(c.GetRawCertData())).Replace("-", "").Equals(Fp, StringComparison.OrdinalIgnoreCase); }
  }
  public static void On(string fp) { Fp = fp; ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(Check); }
}
'@
  }
  [VMOSPin]::On($pin)
}

function Send($url, $path, $body, $token) {
  $h = @{ 'X-VMOS' = '1' }
  if ($token) { $h['Authorization'] = "Bearer $token" }
  $json = ConvertTo-Json -InputObject $body -Depth 8 -Compress
  try {
    return Invoke-RestMethod -Method Post -Uri ($url + $path) -Headers $h -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($json)) -TimeoutSec 120
  } catch {
    $msg = $_.Exception.Message
    try { $r = (New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())).ReadToEnd() | ConvertFrom-Json; if ($r.error) { $msg = $r.error } } catch {}
    throw $msg
  }
}

# ---- what is installed ------------------------------------------------------------------------------------------------------------
function Get-Report {
  $nt = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $build = [int]$nt.CurrentBuildNumber
  $name = [string]$nt.ProductName
  if ($build -ge 22000 -and $name -like '*Windows 10*') { $name = $name -replace 'Windows 10', 'Windows 11' }
  $items = New-Object System.Collections.ArrayList
  foreach ($p in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
    foreach ($k in (Get-ItemProperty $p -ErrorAction SilentlyContinue)) {
      if (-not $k.DisplayName -or -not $k.DisplayVersion -or $k.SystemComponent -eq 1 -or $k.ParentKeyName) { continue }
      if ($k.ReleaseType -in 'Update', 'Security Update', 'Hotfix', 'Service Pack') { continue }
      if ($k.DisplayName -match '^(KB\d{6,8}|(Security |Hotfix |Cumulative )?Update for )') { continue }
      [void]$items.Add(@{ k = 'win'; n = [string]$k.DisplayName; v = [string]$k.DisplayVersion; p = [string]$k.Publisher })
    }
  }
  $fx = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
  foreach ($pair in @(@(533320,'4.8.1'), @(528040,'4.8'), @(461808,'4.7.2'), @(461308,'4.7.1'), @(460798,'4.7'), @(394802,'4.6.2'))) { if ($fx -ge $pair[0]) { [void]$items.Add(@{ k = 'dotnetfx'; n = '.NET Framework'; v = $pair[1]; r = [int]$fx }); break } }
  $hot = @(); try { $hot = @(Get-HotFix | ForEach-Object { $_.HotFixID }) } catch {}
  $pending = New-Object System.Collections.ArrayList; $known = $false
  try {
    $s = New-Object -ComObject Microsoft.Update.Session
    $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    foreach ($u in $r.Updates) {
      $kb = @(); foreach ($x in $u.KBArticleIDs) { $kb += [string]$x }
      $cv = @(); try { foreach ($x in $u.CveIDs) { $cv += [string]$x } } catch {}
      $rb = $false; try { $rb = ([int]$u.InstallationBehavior.RebootBehavior -ne 0) } catch {}
      [void]$pending.Add(@{ kb = ($kb -join ','); title = [string]$u.Title; cves = $cv; sev = [string]$u.MsrcSeverity; reboot = $rb; size = [int64]$u.MaxDownloadSize })
    }
    $known = $true
  } catch {}
  $reasons = @()
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reasons += 'Windows Update asked for a restart' }
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reasons += 'an installation is waiting for a restart' }
  $inst = [string]$nt.InstallationType
  return @{ os = @{ family = 'windows'; id = 'windows'; name = $name; version = '10.0'; build = $build; ubr = [int]$nt.UBR; arch = 'x86_64'; edition = [string]$nt.EditionID; server = $inst.StartsWith('Server'); core = ($inst -eq 'Server Core') }
            items = @($items); hotfixes = @($hot); pending = @($pending); pending_known = $known; reboot_required = ($reasons.Count -gt 0); reboot_reasons = @($reasons) }
}

function Get-Health {
  $av = @{ present = $false; realtime = $false; sig_age_days = $null; threats = 0; threat_names = @() }
  try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if ($mp.AMServiceEnabled -and $mp.AntivirusEnabled) {
      $av.present = $true; $av.name = 'Microsoft Defender'; $av.realtime = [bool]$mp.RealTimeProtectionEnabled
      $av.sig_age_days = [int]$mp.AntivirusSignatureAge
      $t = @(Get-MpThreat -ErrorAction SilentlyContinue | Where-Object { $_.IsActive })
      $av.threats = $t.Count; $av.threat_names = @($t | Select-Object -First 3 | ForEach-Object { [string]$_.ThreatName })
    }
  } catch {}
  if (-not $av.present) {                      # another antivirus, as Windows' Security Center sees it
    try {
      $p = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntivirusProduct -ErrorAction Stop)
      if ($p.Count -gt 0) {
        $st = [int]$p[0].productState
        $av.present = $true; $av.name = [string]$p[0].displayName
        $av.realtime = (($st -band 0x1000) -ne 0)
        if (($st -band 0x10) -ne 0) { $av.sig_age_days = 30 } else { $av.sig_age_days = 0 }
      }
    } catch {}
  }
  $fw = $null
  try { $fw = -not (@(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled }).Count -gt 0) } catch {}
  return @{ av = $av; fw = @{ enabled = $fw } }
}

# ---- what it may be asked to do ---------------------------------------------------------------------------------------------------
function Do-Word($w) {
  try {
    switch ($w) {
      'enable-av'  { Set-MpPreference -DisableRealtimeMonitoring $false; return @{ ok = $true; msg = 'Live protection is on.' } }
      'update-av'  { Update-MpSignature; return @{ ok = $true; msg = 'The virus list was updated.' } }
      'scan-av'    {
        Start-MpScan -ScanType QuickScan
        $t = @(Get-MpThreat -ErrorAction SilentlyContinue | Where-Object { $_.IsActive })
        if ($t.Count -gt 0) { Remove-MpThreat; Start-MpScan -ScanType QuickScan; $t = @(Get-MpThreat -ErrorAction SilentlyContinue | Where-Object { $_.IsActive }) }
        return @{ ok = ($t.Count -eq 0); msg = $(if ($t.Count -eq 0) { 'No active threats.' } else { "$($t.Count) threat(s) are still active: a full scan or a restart may be needed." }) }
      }
      'enable-fw'  { Set-NetFirewallProfile -Profile Domain, Public, Private -Enabled True; return @{ ok = $true; msg = 'The firewall is on.' } }
      'install-updates' {
        $s = New-Object -ComObject Microsoft.Update.Session
        $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        if ($r.Updates.Count -eq 0) { return @{ ok = $true; msg = 'Nothing to install.' } }
        $c = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($u in $r.Updates) { if (-not $u.InstallationBehavior.CanRequestUserInput) { try { $u.AcceptEula() } catch {}; [void]$c.Add($u) } }
        $d = $s.CreateUpdateDownloader(); $d.Updates = $c; [void]$d.Download()
        $i = $s.CreateUpdateInstaller(); $i.Updates = $c; $res = $i.Install()
        return @{ ok = ($res.ResultCode -in 2, 3); msg = "Installed $($c.Count) update(s); Windows says $($res.ResultCode)." }
      }
      'restart' {
        if ((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')) {
          & shutdown.exe /r /t 90 /c 'VMOS: restarting to finish security updates'; return @{ ok = $true; msg = 'Restarting in 90 seconds.' }
        }
        return @{ ok = $true; msg = 'No restart is needed.' }
      }
      default { return @{ ok = $false; msg = 'Not something this program does.' } }
    }
  } catch { return @{ ok = $false; msg = ([string]$_.Exception.Message).Substring(0, [Math]::Min(180, ([string]$_.Exception.Message).Length)) } }
}

# ---- install, run, remove --------------------------------------------------------------------------------------------------------
function Test-Admin { return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

function Do-Install {
  if (-not (Test-Admin)) { Say 'Run this in PowerShell as Administrator.'; exit 1 }
  if (-not $Code -or $Code -like '*@@*') { Say 'This copy has no one-time code. Ask the administrator for a new command.'; exit 1 }
  Enable-Pin $Pin
  $r = Send $Url '/agent/enrol' @{ code = $Code; host = $env:COMPUTERNAME; v = $Version } $null
  New-Item -ItemType Directory -Force -Path $Dir | Out-Null
  & icacls.exe $Dir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
  @{ url = $Url; pin = $Pin; token = "$($r.id).$($r.secret)"; name = $r.name } | ConvertTo-Json | Set-Content -Path $Conf -Encoding UTF8
  $me = $PSCommandPath
  if (-not $me) { Say 'Save this program as a file and run it from there.'; exit 1 }
  $text = [regex]::Replace((Get-Content -Raw -Path $me), "(?m)^\`$Code = '[^']*'", [Text.RegularExpressions.MatchEvaluator]{ param($m) "`$Code = ''" })
  $dst = Join-Path $Dir 'vmos-health.ps1'
  Set-Content -Path $dst -Value $text -Encoding UTF8
  $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$dst`" -Mode Run"
  $t = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)))
  $s = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2) -StartWhenAvailable
  Register-ScheduledTask -TaskName 'VMOS health check' -Action $a -Trigger $t -Settings $s -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
  Say "Enrolled as '$($r.name)'. It will check in by itself, every 15 minutes and at start-up."
  Do-Run
}

function Do-Run {
  if (-not (Test-Path $Conf)) { Say 'Not installed.'; exit 1 }
  $c = Get-Content -Raw -Path $Conf | ConvertFrom-Json
  Enable-Pin $c.pin
  $results = @(); $report = $null
  for ($round = 0; $round -lt 12; $round++) {
    try {
      if ($null -eq $report -or $results.Count -gt 0) { $report = Get-Report }
      $body = @{ agent = @{ v = $Version; host = $env:COMPUTERNAME }; report = $report; health = (Get-Health); results = @($results) }
      $reply = Send $c.url '/agent/checkin' $body $c.token
    } catch {
      $m = "Could not check in: $_"; Say $m; Set-Content -Path (Join-Path $Dir 'status.txt') -Value $m; exit 2
    }
    $results = @()
    Set-Content -Path (Join-Path $Dir 'status.txt') -Value $reply.message
    Say $reply.message
    foreach ($d in @($reply.directives)) { if ($d.do) { $o = Do-Word $d.do; $results += @{ id = $d.id; ok = [bool]$o.ok; msg = [string]$o.msg }; Say "  $($d.do): $(if ($o.ok) { 'done' } else { 'failed' }) $($o.msg)" } }
    if ($results.Count -eq 0 -and [int]$reply.next_in -gt 300) { return }
    if ($results.Count -eq 0) { Start-Sleep -Seconds ([Math]::Min([int]$reply.next_in, 300)) }
  }
}

function Do-Uninstall {
  if (-not (Test-Admin)) { Say 'Run this in PowerShell as Administrator.'; exit 1 }
  Unregister-ScheduledTask -TaskName 'VMOS health check' -Confirm:$false -ErrorAction SilentlyContinue
  Remove-Item -Recurse -Force $Dir -ErrorAction SilentlyContinue
  Say 'Removed. Tell the administrator, so that the computer is taken off the list in VMOS.'
}

if (-not $Mode) { $Mode = if (Test-Path $Conf) { 'Run' } else { 'Install' } }
try {
  switch ($Mode) { 'Install' { Do-Install } 'Run' { Do-Run } 'Uninstall' { Do-Uninstall } }
} catch { Say "$_"; exit 1 }
