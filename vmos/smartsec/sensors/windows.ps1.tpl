<#
 Yado One SmartSecurity watcher for Windows.

 Run it once, in PowerShell as Administrator:   powershell -ExecutionPolicy Bypass -File .\vmos-sensor.ps1
 It tells your Yado One server what this machine is doing: which programs run and who started them, which program owns which connection (looked at every 20 seconds, so the server can tell how
 much each program sends and takes: the amounts themselves are counted at the server, not here), what is set to start by itself, PowerShell and program-start records, and whether the decoy
 files and the documents are being changed. It reports every five minutes and at start-up.

 What it changes on this machine, and nothing else:
   * it keeps itself in C:\ProgramData\YadoOne and adds two scheduled tasks ("Yado One SmartSecurity");
   * it switches on two Windows records so that attacks are visible afterwards: PowerShell script blocks, and the command line of every program that starts;
   * it puts two hidden decoy files (made-up passwords and payroll) in each person's Documents folder. Nothing legitimate touches them.
 It never deletes anything, never changes your files, and never runs commands from the server. It talks only to the Yado One server named below, over a connection checked against the
 server's own certificate.
 Remove it with:  powershell -ExecutionPolicy Bypass -File "C:\ProgramData\YadoOne\vmos-sensor.ps1" -Mode Uninstall
#>
param([ValidateSet('Install','Run','Quick','Uninstall')][string]$Mode = '')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Version = @@VERSION@@
$Url  = '@@URL@@'
$Pin  = '@@PIN_SHA256@@'      # SHA-256 of the server's certificate; empty only when the server has no certificate (then the connection is not protected)
$Code = '@@CODE@@'            # the one-time code; the installed copy has none
$Dir   = Join-Path $env:ProgramData 'YadoOne'
$Conf  = Join-Path $Dir 'sensor.json'
$Self  = Join-Path $Dir 'vmos-sensor.ps1'
$State = Join-Path $Dir 'sensor-state.json'
$Tn1 = 'Yado One SmartSecurity'
$Tn2 = 'Yado One SmartSecurity (start-up)'
$Rounds = 12                  # looks at the connections in one run...
$Every  = 20                  # ...this many seconds apart (four minutes in all, inside the five between two runs)

function Say($m) { Write-Host $m }
function Epoch($d) { [int64]([DateTimeOffset]$d).ToUnixTimeSeconds() }

function Enable-Pin($pin) {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  if (-not $pin) { return }
  if (-not ('YadoPin' -as [type])) {
    Add-Type -TypeDefinition @'
using System;using System.Net;using System.Net.Security;using System.Security.Cryptography;using System.Security.Cryptography.X509Certificates;
public static class YadoPin {
  public static string Fp = "";
  public static bool Check(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) {
    if (c == null) return false;
    using (var h = SHA256.Create()) { return BitConverter.ToString(h.ComputeHash(c.GetRawCertData())).Replace("-", "").Equals(Fp, StringComparison.OrdinalIgnoreCase); }
  }
  public static void On(string fp) { Fp = fp; ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(Check); }
}
'@
  }
  [YadoPin]::On($pin)
}

function Send($url, $path, $body, $token) {
  $h = @{ 'X-VMOS' = '1' }
  if ($token) { $h['Authorization'] = "Bearer $token" }
  $json = ConvertTo-Json -InputObject $body -Depth 8 -Compress
  $script:LastStatus = 0
  try {
    return Invoke-RestMethod -Method Post -Uri ($url + $path) -Headers $h -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($json)) -TimeoutSec 100
  } catch {
    try { $script:LastStatus = [int]$_.Exception.Response.StatusCode } catch {}
    $msg = $_.Exception.Message
    try { $r = (New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())).ReadToEnd() | ConvertFrom-Json; if ($r.error) { $msg = $r.error } } catch {}
    throw $msg
  }
}

function Primary-Mac {
  # A stable hardware fingerprint for this machine (the first physical network card's address). Yado One gives every machine
  # its own, so a machine built from a template differs from its original: that is how the watcher knows it has become a new
  # machine and must enrol again as itself. (External machines are never cloned by Yado One, so this simply stays put for them.)
  try {
    $a = Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True AND MACAddress IS NOT NULL' -ErrorAction Stop | Sort-Object DeviceID | Select-Object -First 1
    if ($a -and $a.MACAddress) { return [string]$a.MACAddress }
  } catch {}
  return ''
}

function Reenrol($c, $mac) {
  # Enrol with no one-time code: the server knows which machine this is from the address the request comes in on.
  $r = Send $c.url '/smart/enrol/auto' @{ host = $env:COMPUTERNAME; os = 'Windows' } $null
  @{ url = [string]$c.url; pin = [string]$c.pin; token = "$($r.id).$($r.secret)"; mac = [string]$mac } | ConvertTo-Json | Set-Content -Path $Conf -Encoding UTF8
  & icacls $Conf /inheritance:r /grant:r 'SYSTEM:F' 'Administrators:F' | Out-Null
  return (Get-Content $Conf -Raw | ConvertFrom-Json)
}

function Load-State {
  $s = @{ last = 0; ext = @(); sig = @{}; decoys = @(); names = [ordered]@{} }
  if (Test-Path $State) {
    try {
      $j = Get-Content $State -Raw | ConvertFrom-Json
      $s.last = [int64]$j.last; $s.ext = @($j.ext); $s.decoys = @($j.decoys)
      if ($j.sig) { foreach ($p in $j.sig.PSObject.Properties) { $s.sig[$p.Name] = [bool]$p.Value } }
      if ($j.names) { foreach ($p in $j.names.PSObject.Properties) { $s.names[$p.Name] = [string]$p.Value } }
    } catch {}
  }
  return $s
}
function Save-State($s) {
  while ($s.names.Count -gt 1500) { $s.names.RemoveAt(0) }                    # the oldest names go first
  if ($s.sig.Count -gt 3000) { $s.sig = @{} }                                 # checked again, a few at a time
  ConvertTo-Json -InputObject $s -Depth 5 -Compress | Set-Content -Path $State -Encoding UTF8
}

# ---- the decoys: hidden files that nothing legitimate ever touches ----------------------------------------------------------------------------
# This runs as SYSTEM inside folders ordinary people can write to, so it never writes through a link: a folder or a file that is really a link to somewhere else is left alone.
$DecoyTexts = @{
  'Passwords - backup.txt' = "Old passwords, DO NOT SHARE`r`nbank portal: fin-admin / Winter#2026!`r`nVPN: svc-backup / Tr0ub4dor&3`r`n"
  'Payroll 2026 (confidential).csv' = "name,iban,salary`r`nJ. Smith,GB00DECOY00000000000000,52000`r`nA. Jones,GB00DECOY00000000000001,61000`r`n"
}
function Put-Decoy($p, $text) {
  # Makes the decoy if nothing is there. Returns its fingerprint, or $null when it is not (or must not be) there as an ordinary file.
  $folder = Get-Item -LiteralPath (Split-Path $p -Parent) -Force -ErrorAction SilentlyContinue
  if (-not $folder -or $folder.LinkType) { return $null }
  $f = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
  if ($f -and $f.LinkType) { return $null }
  if (-not $f) {
    $fs = [IO.File]::Open($p, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)      # only ever as a NEW file
    try { $b = [Text.Encoding]::UTF8.GetBytes($text); $fs.Write($b, 0, $b.Length) } finally { $fs.Dispose() }
    try { (Get-Item -LiteralPath $p -Force).Attributes = 'Hidden' } catch {}      # people do not see them (and so do not tidy them away); a program that walks every file does
  }
  return (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
}
function Place-Decoys($s) {
  $items = @()
  foreach ($u in Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue) {
    if ($u.Name -in 'Public','Default','Default User','All Users') { continue }
    $docs = Join-Path $u.FullName 'Documents'
    if (-not (Test-Path -LiteralPath $docs)) { continue }
    foreach ($n in $DecoyTexts.Keys) {
      $p = Join-Path $docs $n
      try { $h = Put-Decoy $p $DecoyTexts[$n]; if ($h) { $items += @{ path = $p; sha = $h } } } catch {}
    }
  }
  $s.decoys = $items
}
function Rearm-Decoys($s, $reported) {
  # After the server has taken a report about a touched decoy, the tripwire is set again: a missing one is put back, a changed one is remembered as it is now (and left as it is, for
  # whoever examines the machine). The next change counts again.
  $names = @($reported | ForEach-Object { [string]$_.name })
  foreach ($d in $s.decoys) {
    $p = [string]$d.path; $n = Split-Path $p -Leaf
    if ($names -notcontains $n) { continue }
    try { $h = Put-Decoy $p $DecoyTexts[$n]; if ($h) { $d.sha = $h } } catch {}
  }
}
function Check-Decoys($s) {
  $out = @(); $keep = @()
  foreach ($d in $s.decoys) {
    $p = [string]$d.path
    if (-not (Test-Path -LiteralPath (Split-Path $p -Parent))) { continue }   # the whole folder is gone (a person's profile was removed): not a sign, and no longer watched
    $keep += $d
    if (-not (Test-Path -LiteralPath $p)) {
      $near = @(Get-ChildItem -Path "$p*" -Force -ErrorAction SilentlyContinue)
      $out += @{ name = (Split-Path $p -Leaf); what = $(if ($near.Count -gt 0) { 'renamed' } else { 'deleted' }) }
    } else {
      try { if ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne [string]$d.sha) { $out += @{ name = (Split-Path $p -Leaf); what = 'changed' } } } catch {}
    }
  }
  $s.decoys = $keep
  return $out
}

# ---- who is who ----------------------------------------------------------------------------------------------------------------------------------
$script:Procs = @{}           # process id -> what is known of it
$script:NewChecks = 0
function Signed($s, $path) {
  if (-not $path) { return $false }
  if (($path -like "$env:SystemRoot\*") -and ($path -notlike "$env:SystemRoot\Temp\*")) { return $true }
  if ($s.sig.ContainsKey($path)) { return [bool]$s.sig[$path] }
  if ($script:NewChecks -ge 50) { return $true }                              # not looked at yet (a few new ones a run): given the benefit of the doubt until it is
  $script:NewChecks++
  $v = $false
  try { $v = ((Get-AuthenticodeSignature -LiteralPath $path).Status -eq 'Valid') } catch {}
  $s.sig[$path] = $v
  return $v
}
function Know-Procs {
  $script:Procs = @{}
  foreach ($p in @(Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate)) { $script:Procs[[int]$p.ProcessId] = $p }
}
function Proc-Of($id) {
  $id = [int]$id
  if (-not $script:Procs.ContainsKey($id)) {
    $p = $null
    try { $p = Get-CimInstance Win32_Process -Filter "ProcessId=$id" | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate } catch {}
    $script:Procs[$id] = $p                                                   # (remembered even when it is already gone, so it is asked for once)
  }
  return $script:Procs[$id]
}

# ---- one look at the connections: which program holds which one ----------------------------------------------------------------------------------
function Look($s, $socks, $conns, $asked) {
  try {
    foreach ($e in Get-DnsClientCache -ErrorAction SilentlyContinue) {
      if ($e.Entry) { $asked[[string]$e.Entry] = $true }                       # every name this machine looked up
      if ($e.Data -and $e.Entry) { $k = [string]$e.Data; if ($s.names.Contains($k)) { $s.names.Remove($k) }; $s.names[$k] = [string]$e.Entry }
    }
  } catch {}
  try {
    foreach ($c in Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue) {
      $ra = [string]$c.RemoteAddress
      if ($ra -in '127.0.0.1','::1') { continue }
      $id = [int]$c.OwningProcess; $pp = Proc-Of $id
      $name = $(if ($pp) { [string]$pp.Name } else { '' }); $path = $(if ($pp) { [string]$pp.ExecutablePath } else { '' })
      $sg = $(if ($pp) { (Signed $s $path) } else { $false })
      $socks["t|$($c.LocalPort)|$id"] = @{ t = 'tcp'; l = [int]$c.LocalPort; n = $name; p = $path; s = $sg }
      $conns["$id|$ra|$($c.RemotePort)"] = @{ proc = $name; path = $path; dst = $ra; port = [int]$c.RemotePort; host = [string]$s.names[$ra]; signed = $sg }
    }
  } catch {}
  try {
    foreach ($u in Get-NetUDPEndpoint -ErrorAction SilentlyContinue) {
      if ([int]$u.LocalPort -lt 1024) { continue }                            # (name look-ups and the like: the server's own services)
      $id = [int]$u.OwningProcess; $pp = Proc-Of $id
      $path = $(if ($pp) { [string]$pp.ExecutablePath } else { '' })
      $socks["u|$($u.LocalPort)|$id"] = @{ t = 'udp'; l = [int]$u.LocalPort; n = $(if ($pp) { [string]$pp.Name } else { '' }); p = $path; s = $(if ($pp) { (Signed $s $path) } else { $false }) }
    }
  } catch {}
}

# ---- gathering ------------------------------------------------------------------------------------------------------------------------------------
function Gather($s, $rounds) {
  $now = Get-Date
  $last = if ($s.last -gt 0) { [DateTimeOffset]::FromUnixTimeSeconds($s.last).LocalDateTime } else { $now.AddMinutes(-5) }
  $os = Get-CimInstance Win32_OperatingSystem
  $boot = Epoch $os.LastBootUpTime
  $product = ''
  try { $product = [string](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').ProductName } catch {}
  Know-Procs
  $script:NewChecks = 0
  $pl = @()
  foreach ($p in @($script:Procs.Values)) {
    $par = $script:Procs[[int]$p.ParentProcessId]
    if ($par -and $par.CreationDate -and $p.CreationDate -and ($par.CreationDate -gt $p.CreationDate)) { $par = $null }      # a number Windows gave to a later program: the real parent is gone
    $pl += @{ name = [string]$p.Name; path = [string]$p.ExecutablePath; parent = $(if ($par) { [string]$par.Name } else { '' }); cmd = [string]$p.CommandLine; signed = (Signed $s $p.ExecutablePath) }
  }
  # the connections, looked at again and again until it is time to report
  $socks = @{}; $conns = @{}; $asked = @{}; $looked = 0
  for ($i = 0; $i -lt $rounds; $i++) {
    if ($i -gt 0) { Start-Sleep -Seconds $Every }
    Look $s $socks $conns $asked
    $looked++
  }
  $mins = [Math]::Max(1.0, ((Get-Date) - $last).TotalMinutes)
  $per = @()
  foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
    try { if (Test-Path $k) { foreach ($pr in (Get-ItemProperty $k).PSObject.Properties) { if ($pr.Name -notlike 'PS*') { $per += @{ kind = 'run'; name = $pr.Name; path = [string]$pr.Value } } } } } catch {}
  }
  try {
    foreach ($t in Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' }) {
      foreach ($a in $t.Actions) {
        if (-not $a.Execute) { continue }
        $what = ([string]$a.Execute + ' ' + [string]$a.Arguments)
        if (($t.TaskName -in $Tn1, $Tn2) -and ($what -like "*$Self*")) { continue }      # this watcher's own two tasks, and only while they still run this watcher
        $per += @{ kind = 'task'; name = [string]$t.TaskName; path = $what }
      }
    }
  } catch {}
  try {
    foreach ($sv in Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '(?i)\\Windows\\|Program Files' }) { $per += @{ kind = 'service'; name = [string]$sv.Name; path = [string]$sv.PathName } }
  } catch {}
  $cmds = @()
  $spawn = 0
  try {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $last } -MaxEvents 2000 -ErrorAction Stop)
    $spawn = [int]($ev.Count / $mins)
    foreach ($e in ($ev | Select-Object -First 150)) { $cl2 = [string]$e.Properties[8].Value; if ($cl2) { $cmds += @{ proc = (Split-Path ([string]$e.Properties[5].Value) -Leaf); cmd = $cl2.Substring(0, [Math]::Min(800, $cl2.Length)) } } }
  } catch { $spawn = @($script:Procs.Values | Where-Object { $_ -and $_.CreationDate -gt $now.AddSeconds(-60) }).Count }
  try {
    foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $last } -MaxEvents 80 -ErrorAction Stop) {
      $from = ''
      try { $from = [string]$e.Properties[4].Value } catch {}
      if ($from -and (($from -ieq $Self) -or ($from -ieq $PSCommandPath))) { continue }     # this watcher's own text is not a sign
      $m = ([string]$e.Properties[2].Value) -replace '\s+', ' '
      if ($m) { $cmds += @{ proc = 'powershell.exe'; cmd = $m.Substring(0, [Math]::Min(800, $m.Length)) } }
    }
  } catch {}
  # files: how fast documents are being changed, and whether endings this machine never had are appearing
  $roots = @(Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'Documents'; Join-Path $_.FullName 'Desktop' } | Where-Object { Test-Path $_ })
  $recent = @(); $known = @($s.ext); $first = ($known.Count -eq 0)
  if ($roots.Count -gt 0) {
    $files = @(Get-ChildItem -Path $roots -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 25000)
    if ($first) { $known = @($files | ForEach-Object { $_.Extension.ToLower() } | Sort-Object -Unique | Select-Object -First 400) }
    $recent = @($files | Where-Object { $_.LastWriteTime -gt $last })
  }
  $new = @($recent | ForEach-Object { $_.Extension.ToLower() } | Where-Object { $_ -and ($_ -notin $known) } | Sort-Object -Unique | Select-Object -First 20)
  $odd = @($recent | Where-Object { $_.Extension.ToLower() -notin $known }).Count
  $s.ext = @(@($known) + @($new) | Select-Object -Unique | Select-Object -First 600)       # an ending is news once: after it was reported it is one this machine has
  $names = @{}
  foreach ($c in $conns.Values) { if ($c.host) { $names[[string]$c.dst] = [string]$c.host } }
  $recentNames = @($s.names.Keys) | Select-Object -Last 500
  foreach ($k in $recentNames) { $names[[string]$k] = [string]$s.names[$k] }
  $body = @{ v = 1; sensor = "$Version"; host = $env:COMPUTERNAME; os = $product; boot = $boot; uptime = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
             procs = @($pl | Select-Object -First 600); conns = @($conns.Values | Select-Object -First 800); socks = @($socks.Values | Select-Object -First 3000); names = $names; sampled = $looked
             dns = @($asked.Keys | Select-Object -First 400); persist = $per; cmds = $cmds; decoys = @(Check-Decoys $s)
             files = @{ renamed_per_min = [int]($odd / $mins); new_ext = $new }
             rate = @{ spawn_per_min = $spawn; dns_per_min = 0; files_per_min = [int]($recent.Count / $mins) } }
  $s.last = Epoch (Get-Date)
  return $body
}

# ---- the modes -----------------------------------------------------------------------------------------------------------------------------------
function Install-Sensor {
  if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in PowerShell as Administrator.' }
  New-Item -ItemType Directory -Force -Path $Dir | Out-Null
  & icacls $Dir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
  Enable-Pin $Pin
  $r = Send $Url '/smart/enrol' @{ code = $Code; host = $env:COMPUTERNAME } $null
  @{ url = $Url; pin = $Pin; token = "$($r.id).$($r.secret)"; mac = (Primary-Mac) } | ConvertTo-Json | Set-Content -Path $Conf -Encoding UTF8
  & icacls $Conf /inheritance:r /grant:r 'SYSTEM:F' 'Administrators:F' | Out-Null
  $txt = Get-Content -LiteralPath $PSCommandPath -Raw
  Set-Content -Path $Self -Value $txt.Replace("`$Code = '$Code'", "`$Code = ''") -Encoding UTF8
  # records that make attacks visible afterwards: PowerShell script blocks, and the command line of every program that starts
  try { $k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; New-Item -Path $k -Force | Out-Null; Set-ItemProperty -Path $k -Name EnableScriptBlockLogging -Value 1 -Type DWord } catch {}
  try { $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; New-Item -Path $k -Force | Out-Null; Set-ItemProperty -Path $k -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord } catch {}
  try { & auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null } catch {}
  $s = Load-State
  Place-Decoys $s
  Save-State $s
  $act = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Self`" -Mode"
  & schtasks /Create /TN $Tn1 /TR "powershell.exe $act Run" /SC MINUTE /MO 5 /RU SYSTEM /RL HIGHEST /F | Out-Null
  & schtasks /Create /TN $Tn2 /TR "powershell.exe $act Quick" /SC ONSTART /DELAY 0000:45 /RU SYSTEM /RL HIGHEST /F | Out-Null
  Say 'Yado One SmartSecurity is set up on this machine. It reports at start-up and every five minutes.'
  Run-Sensor 1
}

function Run-Sensor($rounds) {
  if (-not (Test-Path $Conf)) { throw 'This watcher is not set up. Run it with a one-time code first.' }
  $c = Get-Content $Conf -Raw | ConvertFrom-Json
  Enable-Pin $c.pin
  $cur = Primary-Mac
  if (-not $c.token -or ($cur -and $c.mac -and $cur -ne $c.mac)) { $c = Reenrol $c $cur }   # our hardware identity is not the one we enrolled under (built from a template, or moved): become ourselves again BEFORE reporting
  $s = Load-State
  $body = Gather $s $rounds
  try {
    $r = Send $c.url '/smart/report' $body $c.token    # (anything but a yes from the server throws here: what was seen is kept and sent again next time)
  } catch {
    if ($script:LastStatus -eq 401 -or $script:LastStatus -eq 403) {   # not recognised, or the server does not believe this is the machine the token names: enrol again as who we are now, then report
      $c = Reenrol $c $cur
      $r = Send $c.url '/smart/report' $body $c.token
    } else { throw }
  }
  Rearm-Decoys $s $body.decoys
  Save-State $s
  if ($Host.Name -eq 'ConsoleHost' -and $r.ok) { Say 'Reported to Yado One.' }
}

function Uninstall-Sensor {
  & schtasks /Delete /TN $Tn1 /F 2>$null | Out-Null
  & schtasks /Delete /TN $Tn2 /F 2>$null | Out-Null
  try { foreach ($d in (Load-State).decoys) { Remove-Item -LiteralPath ([string]$d.path) -Force -ErrorAction SilentlyContinue } } catch {}
  if (Test-Path $Dir) { Remove-Item -Recurse -Force $Dir }
  Say 'The SmartSecurity watcher and its decoy files were removed. The two Windows records it switched on (PowerShell script blocks, program command lines) were left on.'
}

if (-not $Mode) { $Mode = if ($Code) { 'Install' } else { 'Run' } }
switch ($Mode) { 'Install' { Install-Sensor } 'Run' { Run-Sensor $Rounds } 'Quick' { Run-Sensor 1 } 'Uninstall' { Uninstall-Sensor } }
