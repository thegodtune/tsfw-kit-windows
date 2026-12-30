#Requires -Version 5.1
<#
  tsfw-kit-check: is every layer still in place? Anything missing is put back
  from the installed copy, the way the installer would.

  Runs as SYSTEM every 5 minutes, at startup and at every sign-in (the
  "tsfw-kit-check" scheduled task), and at the end of the installer.
    check.ps1 [-NoRepair]

  Writes C:\ProgramData\tsfw-kit\report.json and appends to check.log.
  Exit code: 0 all fine (or repaired), 1 something couldn't be repaired.
#>
param([switch]$NoRepair)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
foreach ($f in 'Common', 'Policies', 'Hosts', 'DnsGuard', 'TorGuard', 'NsfwGuard', 'Egress', 'Agents', 'ExtensionGuard', 'Task', 'Check') {
  . (Join-Path $PSScriptRoot "lib\$f.ps1")
}

$log = Join-Path $script:DataDir 'check.log'
function Log([string]$m) {
  $line = "$(Get-Date -Format s) $m"
  try {
    if ((Test-Path $log) -and (Get-Item $log).Length -gt 1MB) { Move-Item $log "$log.old" -Force }
    Add-Content $log $line
  } catch { }
  Write-Host $line
}

$problems = @(Invoke-KitCheck)
$repaired = @()
if ($problems.Count -and -not $NoRepair) {
  Log "found: $($problems -join '; ')"
  $repaired = @(Repair-Kit $problems)
  $problems = @(Invoke-KitCheck)
}
$report = [ordered]@{
  time = (Get-Date -Format s)
  version = (Get-Content (Join-Path $PSScriptRoot 'VERSION') -Raw).Trim()
  ok = -not $problems.Count
  problems = $problems
  repaired = $repaired
}
try { $report | ConvertTo-Json | Set-Content (Join-Path $script:DataDir 'report.json') -Encoding UTF8 } catch { }
if ($repaired.Count) { Log "repaired: $($repaired -join ', ')" }
if ($problems.Count) { Log "still wrong: $($problems -join '; ')"; exit 1 }
exit 0
