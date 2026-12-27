<#
 Yado One health check - Group Policy deployment (computer startup script).

 Group Policy runs this at every boot, as SYSTEM. It does nothing if the check-in program is already installed, so it is
 safe to leave linked. Otherwise it fetches the program from the Yado One server over a connection checked against the
 server's own certificate, enrols this computer with the domain enrolment secret (no per-computer code needed), and sets
 it up. The server is reached on its address on the local network, where its certificate matches.
#>
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Url = '@@URL@@'
$Pin = '@@PIN_SHA256@@'
$Domain = '@@DOMAIN@@'
$Dir = Join-Path $env:ProgramData 'VMOS'

# Already set up? Then do nothing. Group Policy runs this at every boot, so it must be safe to run again, and it must not
# touch a computer that already has the watcher (skip, never re-install or enrol twice).
$installed = Test-Path (Join-Path $Dir 'vmos-health.ps1')
if (-not $installed) { & schtasks /Query /TN 'VMOS health check' *> $null; if ($LASTEXITCODE -eq 0) { $installed = $true } }
if ($installed) { exit 0 }

@@PS_PIN@@
if ($Pin) { [VP]::On($Pin) }
try {
  # exchange the domain secret for a one-time code for THIS computer, then fetch and run the installer (the installer carries
  # the code and the server's address and certificate baked in, and enrols from this computer's own address)
  $body = @{ domain = $Domain; host = $env:COMPUTERNAME; kind = 'windows' } | ConvertTo-Json -Compress
  $r = Invoke-RestMethod -Method Post -Uri ($Url + '/agent/domain') -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 100
  $script = Invoke-RestMethod -Method Get -Uri ($Url + '/agent/script/windows/' + $r.code) -TimeoutSec 100
  $tmp = Join-Path $env:TEMP ('vmos-health-' + [guid]::NewGuid().ToString('N') + '.ps1')
  Set-Content -Path $tmp -Value $script -Encoding UTF8
  try { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $tmp } finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
} finally {
  [Net.ServicePointManager]::ServerCertificateValidationCallback = $null
}
