# The self-check task: runs check.ps1 as SYSTEM every 5 minutes, at startup
# and at every sign-in. tor-guard puts the task back if it's deleted, and the
# check puts tor-guard back: each guards the other.

$script:TaskName = 'tsfw-kit-check'

function Get-CheckTaskXml {
  $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $script = Join-Path $script:KitDir 'check.ps1'
  return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>tsfw-kit: checks every layer and puts back anything missing.</Description></RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled><Delay>PT1M</Delay></BootTrigger>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
    <TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled>
      <Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition></TimeTrigger>
  </Triggers>
  <Principals><Principal id="System"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <AllowHardTerminate>true</AllowHardTerminate>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
  </Settings>
  <Actions Context="System">
    <Exec><Command>$ps</Command><Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$script"</Arguments></Exec>
  </Actions>
</Task>
"@
}

function Install-CheckTask {
  $xml = Get-CheckTaskXml
  # Kept where tor-guard can find it to put the task back.
  $path = Join-Path $script:KitDir 'tsfw-kit-check.xml'
  [IO.File]::WriteAllText($path, $xml, [Text.Encoding]::Unicode)
  $ErrorActionPreference = 'Continue'
  $out = & schtasks.exe /Create /TN $script:TaskName /XML $path /F 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { throw "schtasks: $out" }
  Say '  runs as SYSTEM every 5 minutes, at startup and at sign-in; puts back anything missing'
  Add-KitComponent check-task
}

function Test-CheckTask {
  $t = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
  if (-not $t) { return @('check task: missing') }
  if ($t.State -eq 'Disabled') { return @('check task: disabled') }
  return @()
}

# Repair-Kit PROBLEMS: re-install each layer a problem names, from the
# installed copy, unattended. Only ever puts the kit's own settings back.
function Repair-Kit([string[]]$Problems) {
  $c = Read-KitConfig
  $social = @()
  if ($c.PSObject.Properties['social_groups']) { $social = @($c.social_groups) }
  $fixes = [ordered]@{
    'ExtensionGuard'   = { Install-ExtensionGuard '' $true }
    'HKLM:'            = { Install-BrowserPolicies }
    'hosts file'       = { Install-Hosts }
    'dns-guard|DNS policy' = { Install-DnsGuard $social }
    'tor-guard'        = { Install-TorGuard }
    'egress-guard|VPN drivers' = { Install-EgressGuard }
    'nsfw-guard'       = { Install-NsfwGuard }
    'agents'           = { Install-AgentsRequest '' }
    'check task'       = { Install-CheckTask }
  }
  $done = @()
  foreach ($k in $fixes.Keys) {
    if (@($Problems | Where-Object { $_ -match "^($k)" }).Count) {
      try { & $fixes[$k] | Out-Null; $done += ($k -split '\|')[0] } catch { Warn "repair $k failed: $($_.Exception.Message)" }
    }
  }
  return $done
}
