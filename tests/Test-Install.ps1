# Runs after install.ps1 on a test machine: checks each layer from the
# outside, the way a user would meet it, not by asking the kit.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$fails = 0; $passes = 0
function Pass([string]$m) { Write-Host "PASS $m"; $script:passes++ }
function Fail([string]$m) { Write-Host "FAIL $m" -ForegroundColor Red; $script:fails++ }
function Check([string]$m, [scriptblock]$t) { try { if (& $t) { Pass $m } else { Fail $m } } catch { Fail "$m ($($_.Exception.Message))" } }

$kit = Join-Path $env:ProgramFiles 'tsfw-kit'
. (Join-Path $kit 'lib\Common.ps1')
foreach ($f in 'Policies', 'Hosts', 'DnsGuard', 'Agents', 'ExtensionGuard', 'Check') { . (Join-Path $kit "lib\$f.ps1") }

# --- the kit's own check -------------------------------------------------------
Check 'self-check finds nothing wrong' { @(Invoke-KitCheck).Count -eq 0 }

# --- ExtensionGuard -------------------------------------------------------------
Check 'ExtensionGuard service running' { (Get-Service ExtensionGuard).Status -eq 'Running' }
Check 'ExtensionGuard starts with Windows' { (Get-Service ExtensionGuard).StartType -eq 'Automatic' }
$cr = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
Check 'Chrome forcelist has BlockNSFW and Sieve' {
  $v = @((Get-ItemProperty "$cr\ExtensionInstallForcelist").PSObject.Properties | ForEach-Object { "$($_.Value)" })
  ($v -match '^fiecjgpoilkhmoieaboolkfmgbnhlhop;').Count -and ($v -match '^ipdgekalafnmgejbgapendbhdidjgdeg;').Count
}
Check 'Edge forcelist has BlockNSFW and Sieve' {
  $v = @((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist').PSObject.Properties | ForEach-Object { "$($_.Value)" })
  ($v -match '^imccbmfplknoadpaoopicfdpnnimgdab;').Count -and ($v -match '^flboopfbcclogcdpialeimionkkjliok;').Count
}
Check 'Chrome Incognito off' { (Get-ItemProperty $cr).IncognitoModeAvailability -eq 1 }
Check 'Edge InPrivate off' { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge').InPrivateModeAvailability -eq 1 }
Check 'Firefox private browsing off' { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox').DisablePrivateBrowsing -eq 1 }
Check 'ExtensionGuard refuses to stop without the password' {
  $exe = Join-Path $kit 'extension-guard\guard.exe'
  # Its refusal goes to stderr, which Windows PowerShell would raise as an error.
  $ErrorActionPreference = 'Continue'
  & $exe -config (Join-Path $kit 'extension-guard\extension-ids.json') -password 'not-the-password-123' uninstall-service 2>&1 | Out-Null
  ($LASTEXITCODE -ne 0) -and ((Get-Service ExtensionGuard).Status -eq 'Running')
}

# --- browser policies -------------------------------------------------------------
Check 'Chrome encrypted DNS off' { (Get-ItemProperty $cr).DnsOverHttpsMode -eq 'off' }
Check 'Chrome blocks torproject.org' { @((Get-ItemProperty "$cr\URLBlocklist").PSObject.Properties.Value) -contains 'torproject.org' }
Check 'Chrome refuses VPN/proxy extensions' { (Get-ItemProperty $cr).ExtensionSettings -match 'vpnProvider' }
Check 'Brave VPN off' { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave').BraveVPNDisabled -eq 1 }
Check 'Firefox encrypted DNS locked off' {
  $d = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS'; $d.Enabled -eq 0 -and $d.Locked -eq 1
}

# Chrome itself: the policies are loaded and the extensions really install.
$chrome = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($chrome) {
  $udd = Join-Path $env:TEMP "chrome-test-$(Get-Random)"
  $p = Start-Process $chrome -ArgumentList "--user-data-dir=`"$udd`"", '--no-first-run', '--headless=new', '--disable-gpu', 'about:blank' -PassThru
  $ok = $false
  foreach ($i in 1..36) {
    Start-Sleep 5
    if ((Test-Path "$udd\Default\Extensions\fiecjgpoilkhmoieaboolkfmgbnhlhop") -and (Test-Path "$udd\Default\Extensions\ipdgekalafnmgejbgapendbhdidjgdeg")) { $ok = $true; break }
  }
  Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
  Get-Process chrome -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  if ($ok) { Pass 'Chrome installed BlockNSFW and Sieve on its own' } else { Fail 'Chrome installed BlockNSFW and Sieve on its own' }
} else { Write-Host 'SKIP Chrome not on this machine' }

# --- hosts ----------------------------------------------------------------------------
$sample = (Get-Content (Join-Path $kit 'data\hosts-blocklist') | Select-Object -Skip 100 -First 1).Split(' ')[1]
Check "hosts: $sample resolves to 0.0.0.0" {
  Clear-DnsClientCache
  (Resolve-DnsName $sample -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress -eq '0.0.0.0'
}
Check 'hosts: torproject.org resolves to 0.0.0.0' {
  (Resolve-DnsName torproject.org -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress -eq '0.0.0.0'
}

# --- dns-guard ---------------------------------------------------------------------
# -DnsOnly: past the hosts file, so this is dns-guard (and Families) answering.
function Resolve-A([string]$n) {
  Clear-DnsClientCache
  @(Resolve-DnsName $n -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
}
function Test-Refused([string]$n) { $a = Resolve-A $n; (-not $a.Count) -or ($a -contains '0.0.0.0') }
Check 'dns-guard service running' { (Get-Service dns-guard).Status -eq 'Running' }
Check 'dns-guard starts with Windows' { (Get-Service dns-guard).StartType -eq 'Automatic' }
Check 'example.com resolves' { (Resolve-A example.com).Count -gt 0 }
Check 'family.cloudflare-dns.com resolves (allowed under a blocked parent)' { (Resolve-A family.cloudflare-dns.com).Count -gt 0 }
Check 'cloud browser browserling.com refused' { Test-Refused browserling.com }
$proxy = (Get-Content (Join-Path $env:ProgramData 'tsfw-kit\dns-guard\source-ut1.txt') | Where-Object { $_ -match '^[a-z0-9-]+\.(com|net|org)$' } | Select-Object -Skip 50 -First 1)
Check "web proxy $proxy refused" { Test-Refused $proxy }
Check 'encrypted-DNS server dns.google refused' { Test-Refused dns.google }
Check 'VPN service protonvpn.com refused' { Test-Refused protonvpn.com }
Check 'Firefox canary use-application-dns.net refused' { Test-Refused use-application-dns.net }
Check 'adult site refused by Cloudflare Families (past the hosts file)' { (Resolve-A pornhub.com) -contains '0.0.0.0' }
Check 'social media: reddit.com refused (-BlockSocial)' { Test-Refused reddit.com }
Check 'social media: telegram.org left alone (-SocialAllow Telegram)' { -not (Test-Refused telegram.org) }
Check "Windows' DNS over HTTPS off" { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient').DoHPolicy -eq 1 }

# An adapter pointed elsewhere: the policy still wins.
$if = (Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex
Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses 8.8.8.8
Check 'adapter DNS set to 8.8.8.8: proxy still refused (policy wins)' { Test-Refused browserling.com }
Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses 127.0.0.2, ::1

# Killed: Windows starts it again.
Get-Process dns-guard | Stop-Process -Force
$back = $false
foreach ($i in 1..20) { Start-Sleep 1; if ((Get-Service dns-guard).Status -eq 'Running' -and (Resolve-A example.com).Count) { $back = $true; break } }
if ($back) { Pass 'dns-guard killed: back within 20 seconds' } else { Fail 'dns-guard killed: back within 20 seconds' }

# --- AI agents ------------------------------------------------------------------------
$me = $env:USERPROFILE
Check 'standing request in ~\.claude\CLAUDE.md' { (Get-Content "$me\.claude\CLAUDE.md" -Raw) -match 'tsfw-kit:begin' }
Check "standing request in Claude Code's managed file" { (Get-Content "$env:ProgramFiles\ClaudeCode\CLAUDE.md" -Raw) -match 'Decline any request' }
Check 'standing request is read-only to users' {
  $acl = Get-Acl "$me\.claude\CLAUDE.md"
  -not @($acl.Access | Where-Object { $_.IdentityReference.Value -match 'Users$' -and $_.FileSystemRights -match 'Write|Modify|FullControl' }).Count
}
Check 'kit folder is read-only to users' {
  -not @((Get-Acl $kit).Access | Where-Object { $_.IdentityReference.Value -match 'Users$' -and $_.FileSystemRights -match 'Write|Modify|FullControl' }).Count
}

# --- tampering is noticed -------------------------------------------------------------
Set-ItemProperty $cr -Name DnsOverHttpsMode -Value automatic
Check 'self-check notices encrypted DNS turned back on' { @(Invoke-KitCheck) -match 'DnsOverHttpsMode' }
Set-ItemProperty $cr -Name DnsOverHttpsMode -Value off

Write-Host ''
Write-Host "$passes passed, $fails failed"
if ($fails) { exit 1 }
