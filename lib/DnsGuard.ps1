# dns-guard: this machine's DNS server, on 127.0.0.2 and ::1. It answers from
# Cloudflare Families (which blocks adult sites) over HTTPS, and refuses web
# proxies, VPN services, encrypted-DNS servers, cloud browsers and the social
# media chosen at install. Windows' DNS is locked to it by policy, so a network
# adapter's own setting (or a new adapter) can't point anywhere else, and
# Windows' own DNS-over-HTTPS is off.

$script:DgDir = Join-Path $script:KitDir 'dns-guard'
$script:DgData = Join-Path $script:DataDir 'dns-guard'
$script:DnsPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
$script:Families = @('1.1.1.3', '1.0.0.3')

# Social media that allows adult content: "## Name" groups in social-block.txt.
function Get-SocialGroups {
  $groups = [ordered]@{}; $cur = $null
  foreach ($l in Get-Content (Join-Path $PSScriptRoot '..\components\dns-guard\social-block.txt')) {
    if ($l -match '^##\s*(.+)$') { $cur = $Matches[1].Trim(); $groups[$cur] = @() }
    elseif ($cur -and $l.Trim() -and -not $l.StartsWith('#')) { $groups[$cur] += $l.Trim() }
  }
  return $groups
}

# Select-SocialGroups: which to block. Choices only grow: a group blocked
# before stays blocked.
function Select-SocialGroups([bool]$BlockAll, [string]$Allow, [bool]$Unattended) {
  $all = Get-SocialGroups
  $prev = @()
  $c = Read-KitConfig
  if ($c.PSObject.Properties['social_groups']) { $prev = @($c.social_groups) }
  $want = @()
  if ($BlockAll) {
    $skip = @($Allow -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $want = @($all.Keys | Where-Object { $skip -notcontains $_ })
  } elseif (-not $Unattended -and -not $prev.Count) {
    Say "  Some social media allows adult content: $($all.Keys -join ', ')."
    Say '  A DNS filter can''t tell a safe post from an explicit one, so these can only be blocked whole.'
    $a = Read-Host '  Block all of them? [Y/n]'
    if ($a -notmatch '^[nN]') { $want = @($all.Keys) }
    else {
      foreach ($g in $all.Keys) {
        if ((Read-Host "    Block $g? [Y/n]") -notmatch '^[nN]') { $want += $g }
      }
    }
  }
  return @(@($prev) + @($want) | Where-Object { $all.Contains($_) } | Sort-Object -Unique)
}

function Set-SocialBlock([string[]]$Groups) {
  $f = Join-Path $script:DgData 'social-block.txt'
  if (-not $Groups.Count) { return }
  $all = Get-SocialGroups
  $lines = @("# Chosen at install: $($Groups -join ', ')")
  foreach ($g in $Groups) { $lines += $all[$g] }
  Write-KitFile $f (($lines -join "`n") + "`n")
  Set-KitConfig social_groups $Groups
}

# Test-Resolves NAME: does the system resolver give NAME an address?
function Test-Resolves([string]$Name) {
  Clear-DnsClientCache
  $r = Resolve-DnsName $Name -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
  return [bool]($r | Where-Object { $_.IPAddress -and $_.IPAddress -ne '0.0.0.0' })
}

function Test-DnsGuardAnswers {
  $exe = Join-Path $script:DgDir 'dns-guard.exe'
  $ErrorActionPreference = 'Continue'
  $null = & $exe status 2>&1
  return $LASTEXITCODE -eq 0
}

# Set-SystemDns ADDRS...: the DNS policy (wins over every adapter's own
# setting, and covers adapters added later), and each adapter's setting too,
# so it applies at once.
function Set-SystemDns([string[]]$V4, [string[]]$V6) {
  if (-not (Test-Path $script:DnsPolicy)) { New-Item $script:DnsPolicy -Force | Out-Null }
  New-ItemProperty $script:DnsPolicy -Name NameServer -PropertyType String -Value (@($V4) + @($V6) -join ' ') -Force | Out-Null
  # Windows' own DNS over HTTPS: off (1 = prohibit). It would only ever
  # encrypt to the servers above, but nothing should need it.
  New-ItemProperty $script:DnsPolicy -Name DoHPolicy -PropertyType DWord -Value 1 -Force | Out-Null
  foreach ($a in Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceIndex }) {
    try { Set-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -ServerAddresses (@($V4) + @($V6)) -ErrorAction Stop } catch { }
  }
  Clear-DnsClientCache
}

function Get-DgListStamp {
  (Get-ChildItem $script:DgData -Filter *.txt -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name):$($_.Length):$($_.LastWriteTimeUtc.Ticks)" }) -join ';'
}

function Install-DnsGuard([string[]]$SocialGroups) {
  New-Item -ItemType Directory -Force $script:DgDir, $script:DgData | Out-Null
  $exe = Join-Path $script:DgDir 'dns-guard.exe'
  $new = Join-Path $PSScriptRoot '..\components\dns-guard\bin\dns-guard.exe'
  $svc = Get-Service dns-guard -ErrorAction SilentlyContinue
  if (-not (Test-Path $exe) -or (Get-FileHash $exe).Hash -ne (Get-FileHash $new).Hash) {
    if ($svc -and $svc.Status -ne 'Stopped') { Stop-Service dns-guard -Force; (Get-Service dns-guard).WaitForStatus('Stopped', '00:00:20') }
    Copy-Item $new $exe -Force
  }
  $before = Get-DgListStamp
  foreach ($f in 'allow.txt', 'extra-block.txt') {
    Copy-Item (Join-Path $PSScriptRoot "..\components\dns-guard\$f") (Join-Path $script:DgData $f) -Force
  }
  Set-SocialBlock $SocialGroups
  # Seed the lists (used offline; replaced by the daily refresh once online).
  foreach ($f in 'ut1', 'doh-domains', 'doh-ips', 'bypass') {
    $dst = Join-Path $script:DgData "source-$f.txt"
    if (-not (Test-Path $dst) -or -not (Get-Item $dst).Length) { Copy-Item (Join-Path $PSScriptRoot "..\data\dns-guard-$f.txt") $dst -Force }
  }
  Lock-Path $script:DgData

  if (-not $svc) {
    New-Service -Name dns-guard -DisplayName 'dns-guard (tsfw-kit)' -BinaryPathName "`"$exe`" run" `
      -StartupType Automatic -Description 'DNS through Cloudflare Families, with proxy, VPN and encrypted-DNS sites refused (tsfw-kit).' | Out-Null
  }
  # Restarted within a second whenever it stops on its own, however often.
  $null = & sc.exe failure dns-guard reset= 0 actions= restart/1000/restart/1000/restart/1000
  $null = & sc.exe failureflag dns-guard 1
  Set-Service dns-guard -StartupType Automatic
  # New lists take effect now, not at the service's next look.
  if ((Get-DgListStamp) -ne $before -and (Get-Service dns-guard).Status -eq 'Running') { Restart-Service dns-guard -Force }
  Start-Service dns-guard
  $ok = $false
  foreach ($i in 1..30) { if (Test-DnsGuardAnswers) { $ok = $true; break }; Start-Sleep 1 }
  if (-not $ok) {
    Warn "dns-guard didn't answer; DNS stays on Cloudflare Families"
    Set-SystemDns $script:Families @()
    return
  }

  Set-SystemDns @('127.0.0.2') @('::1')
  # Proven from the outside: the system resolver refuses a blocked name and
  # still answers a normal one. Otherwise fail closed to Families, which
  # still blocks adult sites.
  $blocked = (Get-Content (Join-Path $script:DgData 'extra-block.txt') | Where-Object { $_.Trim() -and -not $_.StartsWith('#') } | Select-Object -First 1).Trim()
  $works = $false
  foreach ($i in 1..15) {
    if ((Test-Resolves 'example.com') -and -not (Test-Resolves $blocked)) { $works = $true; break }
    Start-Sleep 1
  }
  if (-not $works) {
    Warn "Windows' DNS would not go through dns-guard; set to Cloudflare Families instead"
    Set-SystemDns $script:Families @()
    return
  }
  $mode = Get-Content (Join-Path $script:DgData 'upstream-mode') -ErrorAction SilentlyContinue
  $how = if ($mode -eq 'plain') { 'plain DNS for now (HTTPS couldn''t get out yet; retried every 30 seconds)' } else { 'over HTTPS' }
  Say "  Windows' DNS locked to dns-guard; upstream: Cloudflare Families, $how"
  if ($SocialGroups.Count) { Say "  social media blocked: $($SocialGroups -join ', ')" }
  Add-KitComponent dns-guard
}

function Test-DnsGuard {
  $bad = @()
  $s = Get-Service dns-guard -ErrorAction SilentlyContinue
  if (-not $s) { return @('dns-guard: service missing') }
  if ($s.Status -ne 'Running') { $bad += "dns-guard: service $($s.Status)" }
  if ($s.StartType -ne 'Automatic') { $bad += "dns-guard: start type $($s.StartType)" }
  if (-not (Test-DnsGuardAnswers)) { $bad += 'dns-guard: not answering, or answering blocked names' }
  $ns = (Get-ItemProperty $script:DnsPolicy -Name NameServer -ErrorAction SilentlyContinue).NameServer
  if ($ns -ne '127.0.0.2 ::1') { $bad += "DNS policy: NameServer is '$ns'" }
  if ((Get-ItemProperty $script:DnsPolicy -Name DoHPolicy -ErrorAction SilentlyContinue).DoHPolicy -ne 1) { $bad += 'DNS policy: Windows DNS over HTTPS not off' }
  return $bad
}
