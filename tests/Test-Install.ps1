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
foreach ($f in 'Policies', 'Hosts', 'DnsGuard', 'TorGuard', 'NsfwGuard', 'Egress', 'Agents', 'ExtensionGuard', 'Task', 'Check') { . (Join-Path $kit "lib\$f.ps1") }

# --- the kit's own check -------------------------------------------------------
$first = @(Invoke-KitCheck)
if ($first.Count) { Fail "self-check finds nothing wrong (found: $($first -join '; '))" } else { Pass 'self-check finds nothing wrong' }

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

# --- egress-guard -----------------------------------------------------------------------
function Test-Dns([string]$server) {
  try { [bool](Resolve-DnsName example.com -Type A -Server $server -DnsOnly -QuickTimeout -ErrorAction Stop) } catch { $false }
}
function Test-Tcp([string]$ip, [int]$port) {
  $c = New-Object Net.Sockets.TcpClient
  try { $c.ConnectAsync($ip, $port).Wait(4000) -and $c.Connected } catch { $false } finally { $c.Dispose() }
}
$st = & (Join-Path $kit 'egress-guard\egress-guard.exe') status 2>&1 | Out-String
if ($LASTEXITCODE -eq 0) { Pass "egress-guard rules all in place ($($st.Trim()))" } else {
  Fail "egress-guard rules all in place ($($st.Trim()))"
  $d = Join-Path $env:ProgramData 'tsfw-kit'
  foreach ($l in "$d\tor-guard\tor-guard.log", "$d\dns-guard\dns-guard.log") { Write-Host "--- $l"; Get-Content $l -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  $_" } }
}
Check 'DNS to 8.8.8.8 blocked' { -not (Test-Dns 8.8.8.8) }
Check 'DNS to 9.9.9.9 blocked' { -not (Test-Dns 9.9.9.9) }
Check 'DNS to Cloudflare Families allowed' { Test-Dns 1.1.1.3 }
Check 'DNS over TLS to 9.9.9.9 blocked' { -not (Test-Tcp 9.9.9.9 853) }
Check 'DNS over TLS to Families allowed' { Test-Tcp 1.1.1.3 853 }
Check 'DoH server 1.1.1.1 unreachable on 443' { -not (Test-Tcp 1.1.1.1 443) }
Check 'DoH server 8.8.8.8 unreachable on 443' { -not (Test-Tcp 8.8.8.8 443) }
Check 'Families reachable on 443 (dns-guard upstream)' { Test-Tcp 1.1.1.3 443 }
Check 'the web still works (example.com:443)' { Test-Tcp ((Resolve-A example.com)[0]) 443 }
Check 'OpenVPN TCP 1194 blocked' { -not (Test-Tcp 93.184.215.14 1194) }
Set-NetFirewallProfile -All -Enabled False
Check 'Windows Firewall off: DNS to 8.8.8.8 still blocked' { -not (Test-Dns 8.8.8.8) }
Check 'Windows Firewall off: DoH server 1.1.1.1 still unreachable' { -not (Test-Tcp 1.1.1.1 443) }
Set-NetFirewallProfile -All -Enabled True
& (Join-Path $kit 'egress-guard\egress-guard.exe') remove | Out-Null
Check 'self-check notices egress-guard rules removed' { @(Invoke-KitCheck) -match 'egress-guard' }
& (Join-Path $kit 'egress-guard\egress-guard.exe') apply | Out-Null
Check 'egress-guard rules back after apply' { -not (@(Invoke-KitCheck) -match 'egress-guard') }

# A VPN app: WireGuard installs, but can't make its tunnel.
$msi = Join-Path $env:RUNNER_TEMP 'wireguard.msi'
if (Test-Path $msi) {
  Start-Process msiexec -ArgumentList '/i', "`"$msi`"", '/qn', 'DO_NOT_LAUNCH=1' -Wait
  $wg = "$env:ProgramFiles\WireGuard\wireguard.exe"
  $conf = Join-Path $env:TEMP 'wgtest.conf'
  Set-Content $conf "[Interface]`r`nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=`r`nAddress = 10.66.0.2/32`r`n`r`n[Peer]`r`nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=`r`nAllowedIPs = 10.66.0.1/32`r`nEndpoint = 93.184.215.14:443`r`n"
  & $wg /installtunnelservice $conf
  Start-Sleep 15
  $adapter = Get-NetAdapter -Name wgtest -ErrorAction SilentlyContinue
  if ($adapter) { Fail 'WireGuard tunnel refused (its driver is blocked)' } else { Pass 'WireGuard tunnel refused (its driver is blocked)' }
  & $wg /uninstalltunnelservice wgtest 2>$null
} else { Write-Host 'SKIP WireGuard not fetched' }

# --- tor-guard ---------------------------------------------------------------------------
Check 'tor-guard service running' { (Get-Service tor-guard).Status -eq 'Running' }
$relay = ((Get-Content (Join-Path $env:ProgramData 'tsfw-kit\tor-guard\relays.json') -Raw | ConvertFrom-Json).v4 | Select-Object -Skip 100 -First 1)
Check "Tor relay $relay unreachable" { -not (Test-Tcp $relay 443) -and -not (Test-Tcp $relay 9001) }
$torExe = Join-Path $env:RUNNER_TEMP 'tor.exe'
if (Test-Path $torExe) {
  foreach ($name in 'tor.exe', 'notepad3.exe') {
    $dir = Join-Path $env:USERPROFILE "tortest-$(Get-Random)"
    New-Item -ItemType Directory $dir | Out-Null
    $exe = Join-Path $dir $name
    Copy-Item $torExe $exe
    $p = Start-Process $exe -ArgumentList '--SocksPort', '9150' -PassThru -WindowStyle Hidden
    $killed = $false
    foreach ($i in 1..20) { Start-Sleep -Milliseconds 500; if ($p.HasExited) { $killed = $true; break } }
    $gone = $false
    foreach ($i in 1..10) { if (-not (Test-Path $exe)) { $gone = $true; break }; Start-Sleep 1 }
    if ($killed -and $gone) { Pass "Tor run as ${name}: killed and deleted" } else { Fail "Tor run as ${name}: killed=$killed deleted=$gone" }
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
  }
} else { Write-Host 'SKIP Tor not fetched' }
$dl = Join-Path $env:USERPROFILE 'Downloads'
New-Item -ItemType Directory -Force $dl | Out-Null
$bundle = Join-Path $dl 'tor-browser-windows-x86_64-portable-14.0.exe'
Set-Content $bundle 'not really Tor Browser'
$swept = $false
foreach ($i in 1..30) { Start-Sleep 1; if (-not (Test-Path $bundle)) { $swept = $true; break } }
if ($swept) { Pass 'Tor Browser installer in Downloads removed' } else { Fail 'Tor Browser installer in Downloads removed' }
Check 'Chrome is left alone' { & (Join-Path $kit 'tor-guard\tor-guard.exe') judge $chrome | Out-Null; $LASTEXITCODE -eq 0 }

# --- nsfw-guard -----------------------------------------------------------------------------
# Test videos are made with ffmpeg (a test pattern: clean). Explicit verdicts
# are put in the verdict cache by hand, the way a real check would leave them.
$ng = Join-Path $kit 'nsfw-guard'
$ngExe = Join-Path $ng 'nsfw-guard.exe'
$ffmpeg = Join-Path $ng 'ffmpeg\ffmpeg.exe'
$ffplay = Join-Path $ng 'ffmpeg\ffplay.exe'
$ngData = Join-Path $env:ProgramData 'tsfw-kit\nsfw-guard'
$ngLog = Join-Path $ngData 'nsfw-guard.log'
$vids = Join-Path $env:USERPROFILE 'Downloads'
New-Item -ItemType Directory -Force $vids | Out-Null
function Wait-NgLog([string]$Text, [int]$Secs) {
  foreach ($i in 1..$Secs) {
    if ((Test-Path $ngLog) -and (Select-String -LiteralPath $ngLog -Pattern $Text -SimpleMatch -Quiet)) { return $true }
    Start-Sleep 1
  }
  return $false
}
function New-TestVideo([string]$Path) {
  $ErrorActionPreference = 'Continue'
  & $ffmpeg -v error -y -f lavfi -i 'testsrc=size=640x360:rate=25' -t 20 -c:v mpeg4 -b:v 1M $Path 2>&1 | Out-Null
}
function Start-Player([string]$Path) {
  Start-Process $ffplay -ArgumentList '-v', 'quiet', '-nodisp', '-an', '-loop', '0', "`"$Path`"" -PassThru -WindowStyle Hidden
}
function Show-NgLog { if (Test-Path $ngLog) { Get-Content $ngLog -Tail 30 | ForEach-Object { Write-Host "    | $_" } } }
Check 'nsfw-guard service running' { (Get-Service nsfw-guard).Status -eq 'Running' }
Check 'nsfw-guard starts with Windows' { (Get-Service nsfw-guard).StartType -eq 'Automatic' }
$ready = Wait-NgLog 'classifier ready' 300
if ($ready) { Pass 'classifier loaded (NudeNet, offline)' } else { Fail 'classifier loaded (NudeNet, offline)'; Show-NgLog }
Check 'nsfw-guard check: a test pattern is clean' {
  $ErrorActionPreference = 'Continue'
  $v = Join-Path $env:TEMP 'tsfw-pattern.mp4'
  New-TestVideo $v
  $out = & $ngExe check $v 2>$null | Out-String
  Write-Host "    $($out.Trim())"
  ($LASTEXITCODE -eq 0) -and ($out -match '"nsfw":false') -and ($out -match '"stage":"screen"')
}
$arrived = Join-Path $vids 'tsfw-arrived.mp4'
New-TestVideo $arrived
$ok = Wait-NgLog "clean: $arrived" 180
if ($ok) { Pass 'a new video in Downloads is checked on arrival' } else { Fail 'a new video in Downloads is checked on arrival'; Show-NgLog }
$played = Join-Path $vids 'tsfw-played.mp4'
New-TestVideo $played
$p = Start-Player $played
$paused = Wait-NgLog "to check $played" 30
$clean = Wait-NgLog "clean: $played" 120
Start-Sleep 2
$alive = -not (Get-Process -Id $p.Id -ErrorAction SilentlyContinue).HasExited
if ($paused -and $clean -and $alive) { Pass 'a player opening an unchecked video is paused, then let go once it is clean' }
else { Fail "a player opening an unchecked video is paused, then let go (paused $paused, clean $clean, still playing $alive)"; Show-NgLog }
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue

# Explicit verdicts, as the classifier would have left them.
$confirmed = Join-Path $vids 'tsfw-confirmed.mp4'
$blocked = Join-Path $vids 'tsfw-blocked.mp4'
New-TestVideo $confirmed; New-TestVideo $blocked
$kc = (& $ngExe key $confirmed | Out-String).Trim()
$kb = (& $ngExe key $blocked | Out-String).Trim()
Check 'nsfw-guard key: videos have a cache key' { $kc -and $kb -and $kc -ne $kb }
Stop-Service nsfw-guard -Force
$cacheFile = Join-Path $ngData 'verdicts.json'
$cache = if (Test-Path $cacheFile) { Get-Content $cacheFile -Raw | ConvertFrom-Json } else { New-Object PSObject }
$cache | Add-Member -Force NoteProperty $kc ([pscustomobject]@{ nsfw = $true; stage = 'careful'; confirmed = $true; action = 'deleted'; test = $true })
$cache | Add-Member -Force NoteProperty $kb ([pscustomobject]@{ nsfw = $true; stage = 'careful'; confirmed = $false; action = 'blocked'; test = $true })
[IO.File]::WriteAllText($cacheFile, ($cache | ConvertTo-Json -Depth 10 -Compress), (New-Object Text.UTF8Encoding $false))
$restarted = Get-Date
Start-Service nsfw-guard
foreach ($i in 1..180) {
  try { $st = Get-Content (Join-Path $ngData 'status.json') -Raw | ConvertFrom-Json; if ($st.ready -and [datetime]$st.since -ge $restarted.AddSeconds(-2)) { break } } catch { }
  Start-Sleep 1
}
$renamed = Join-Path $vids 'holiday.mp4'
$gone = $false
try { Rename-Item $confirmed $renamed } catch { Write-Host "    (already gone before the rename: the startup scan got it)"; $gone = -not (Test-Path $confirmed) }
foreach ($i in 1..60) { if ($gone) { break }; Start-Sleep 1; if (-not (Test-Path $renamed)) { $gone = $true } }
if ($gone) { Pass 'a confirmed explicit video renamed to dodge: deleted on arrival' } else { Fail 'a confirmed explicit video renamed to dodge: deleted on arrival'; Show-NgLog }
$p = Start-Player $blocked
$killed = $false
foreach ($i in 1..30) { Start-Sleep 1; if ($p.HasExited -or -not (Get-Process -Id $p.Id -ErrorAction SilentlyContinue)) { $killed = $true; break } }
if ($killed) { Pass 'a player opening a blocked video is killed' } else { Fail 'a player opening a blocked video is killed'; Show-NgLog; Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
Check 'a blocked (unconfirmed) video is left in place' { Test-Path $blocked }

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

# --- the self-check task puts back what was taken away -----------------------------------
# Waits for a whole run that started after $Since. The task's own 5-minute
# trigger may already be running one that looked before the tampering, and
# then Start-ScheduledTask is ignored (one run at a time): wait it out first.
function Invoke-CheckTask([datetime]$Since) {
  foreach ($i in 1..900) {
    if ((Get-ScheduledTask -TaskName tsfw-kit-check).State -ne 'Running') {
      if ((Get-ScheduledTaskInfo -TaskName tsfw-kit-check).LastRunTime -ge $Since) { return }
      Start-ScheduledTask -TaskName tsfw-kit-check
    }
    Start-Sleep 1
  }
}
Check 'self-check task runs as SYSTEM' { (Get-ScheduledTask -TaskName tsfw-kit-check).Principal.UserId -match 'SYSTEM|S-1-5-18' }
Remove-ItemProperty $cr -Name DnsOverHttpsMode
Remove-Item 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter' -Recurse
$h = Get-Content $script:HostsFile | Where-Object { $_ -notmatch '0\.0\.0\.0' }; [IO.File]::WriteAllLines($script:HostsFile, $h)
Set-Service dns-guard -StartupType Disabled; Stop-Service dns-guard -Force
Stop-Service tor-guard -Force
Set-Service nsfw-guard -StartupType Disabled; Stop-Service nsfw-guard -Force
Remove-Item (Join-Path $ng 'models\640m.onnx') -Force
& (Join-Path $kit 'egress-guard\egress-guard.exe') remove | Out-Null
Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name NameServer
Remove-Item "$env:USERPROFILE\.claude\CLAUDE.md" -Force
$tamperedAt = (Get-Date).AddSeconds(-5)
$tamperDone = Get-Date
Check 'tampering seen by the self-check' { @(Invoke-KitCheck).Count -ge 6 }
Invoke-CheckTask $tamperDone
$left = @(Invoke-KitCheck)
if ($left.Count) {
  Fail "self-check task put everything back (left: $($left -join '; '))"
  Get-Content (Join-Path $env:ProgramData 'tsfw-kit\check.log') -Tail 10 | ForEach-Object { Write-Host "    $_" }
} else { Pass 'self-check task put everything back' }
Check 'nsfw-guard back with its model, starting with Windows' {
  (Get-Service nsfw-guard).Status -eq 'Running' -and (Get-Service nsfw-guard).StartType -eq 'Automatic' -and (Test-Path (Join-Path $ng 'models\640m.onnx'))
}
Check 'dns-guard back, starting with Windows' { (Get-Service dns-guard).Status -eq 'Running' -and (Get-Service dns-guard).StartType -eq 'Automatic' }
Check 'proxy refused again after the repair' { Test-Refused browserling.com }
Check 'DNS to 8.8.8.8 blocked again after the repair' { -not (Test-Dns 8.8.8.8) }
# check.log keeps every run (report.json only the latest: a scheduled run
# right after the repair finds nothing to do).
Check 'repair recorded in check.log' {
  @(Get-Content (Join-Path $env:ProgramData 'tsfw-kit\check.log') | Where-Object { $_ -match ' repaired: ' -and [datetime]($_ -split ' ')[0] -ge $tamperedAt }).Count -gt 0
}
Unregister-ScheduledTask -TaskName tsfw-kit-check -Confirm:$false
$back = $false
foreach ($i in 1..90) { Start-Sleep 1; if (Get-ScheduledTask -TaskName tsfw-kit-check -ErrorAction SilentlyContinue) { $back = $true; break } }
if ($back) { Pass 'self-check task deleted: tor-guard put it back' } else { Fail 'self-check task deleted: tor-guard put it back' }

Write-Host ''
Write-Host "$passes passed, $fails failed"
if ($fails) { exit 1 }
