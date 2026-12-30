# tor-guard: keeps Tor, Tor Browser and unmanaged browsers off this machine.
# Every new process is checked (by name, Tor Browser's folder, strings only
# Tor's programs contain, and the product name in the file's version
# information, which renaming doesn't change); Tor installers and Tails and
# Whonix images are swept from the users' folders; every Tor relay and the
# Tor download sites are unreachable (egress-guard's rules, from tor-guard's
# lists, refreshed every six hours).

$script:TgDir = Join-Path $script:KitDir 'tor-guard'
$script:TgData = Join-Path $script:DataDir 'tor-guard'

# Install-KitService NAME EXE DESCRIPTION: a service that starts with
# Windows and is restarted within a second whenever it stops on its own.
function Install-KitService([string]$Name, [string]$Exe, [string]$Description) {
  if (-not (Get-Service $Name -ErrorAction SilentlyContinue)) {
    New-Service -Name $Name -DisplayName "$Name (tsfw-kit)" -BinaryPathName "`"$Exe`" run" `
      -StartupType Automatic -Description $Description | Out-Null
  }
  $null = & sc.exe failure $Name reset= 0 actions= restart/1000/restart/1000/restart/1000
  $null = & sc.exe failureflag $Name 1
  Set-Service $Name -StartupType Automatic
}

# Copy-KitExe SRC DST SERVICE: replace a service's program (stopping it first).
function Copy-KitExe([string]$Src, [string]$Dst, [string]$Service) {
  if ((Test-Path $Dst) -and (Get-FileHash $Dst).Hash -eq (Get-FileHash $Src).Hash) { return }
  $s = Get-Service $Service -ErrorAction SilentlyContinue
  if ($s -and $s.Status -ne 'Stopped') { Stop-Service $Service -Force; (Get-Service $Service).WaitForStatus('Stopped', '00:00:20') }
  Copy-Item $Src $Dst -Force
}

function Install-TorGuard {
  New-Item -ItemType Directory -Force $script:TgDir, $script:TgData | Out-Null
  $exe = Join-Path $script:TgDir 'tor-guard.exe'
  Copy-KitExe (Join-Path $PSScriptRoot '..\components\tor-guard\bin\tor-guard.exe') $exe 'tor-guard'
  # Seed the lists (used offline; refreshed every six hours once online).
  foreach ($f in 'relays', 'sites') {
    $dst = Join-Path $script:TgData "$f.json"
    if (-not (Test-Path $dst)) { Copy-Item (Join-Path $PSScriptRoot "..\data\tor-guard-$f.json") $dst -Force }
  }
  Lock-Path $script:TgData
  Install-KitService 'tor-guard' $exe 'Keeps Tor, Tor Browser and unmanaged browsers off this machine (tsfw-kit).'
  Start-Service tor-guard
  $relays = (Get-Content (Join-Path $script:TgData 'relays.json') -Raw | ConvertFrom-Json)
  Say "  Tor programs and unmanaged browsers stopped on sight; $($relays.v4.Count + $relays.v6.Count) Tor relay addresses blocked (with egress-guard)"
  Add-KitComponent tor-guard
}

function Test-TorGuard {
  $s = Get-Service tor-guard -ErrorAction SilentlyContinue
  if (-not $s) { return @('tor-guard: service missing') }
  $bad = @()
  if ($s.Status -ne 'Running') { $bad += "tor-guard: service $($s.Status)" }
  if ($s.StartType -ne 'Automatic') { $bad += "tor-guard: start type $($s.StartType)" }
  if (-not (Test-Path (Join-Path $script:TgData 'relays.json'))) { $bad += 'tor-guard: relay list missing' }
  return $bad
}
