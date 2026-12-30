# ExtensionGuard: keeps BlockNSFW and Sieve force-installed in Chrome, Edge,
# Brave, Firefox and Zen, turns private and guest windows off, and blocks the
# browsers it can't manage. It runs as a service with a watchdog, and turning
# it off takes its uninstall password.

$script:EgDir = Join-Path $script:KitDir 'extension-guard'

function Get-EgConfigText {
  $c = Get-Content (Join-Path $PSScriptRoot '..\components\extension-guard\extension-ids.json') -Raw | ConvertFrom-Json
  # Private windows off everywhere; in Edge, also refuse InPrivate until the
  # extensions are allowed there. Browsers it can't manage don't start. The
  # kit updates ExtensionGuard itself, so its own updater stays off.
  $c.hardening = [ordered]@{ privateBrowsing = $true; privateExtensions = $true }
  $c | Add-Member -NotePropertyName blockUnsupported -NotePropertyValue $true -Force
  $c | Add-Member -NotePropertyName autoUpdate -NotePropertyValue 'off' -Force
  return ($c | ConvertTo-Json -Depth 8)
}

function Install-ExtensionGuard([string]$Password, [bool]$Unattended) {
  $exe = Join-Path $script:EgDir 'guard.exe'
  $new = Join-Path $PSScriptRoot '..\components\extension-guard\bin\guard.exe'
  $cfg = Join-Path $script:EgDir 'extension-ids.json'
  New-Item -ItemType Directory -Force $script:EgDir | Out-Null
  $running = [bool](Get-Service ExtensionGuard -ErrorAction SilentlyContinue)
  if (-not (Test-Path $exe) -or (Get-FileHash $exe).Hash -ne (Get-FileHash $new).Hash) {
    # A running service holds its .exe open, but Windows lets it be renamed.
    if (Test-Path $exe) { Move-Item $exe "$exe.old-$(Get-Date -Format yyyyMMddHHmmss)" -Force }
    Copy-Item $new $exe -Force
  }
  Write-KitFile $cfg (Get-EgConfigText)

  if ($running) {
    & $exe -config $cfg install-service | Out-Host       # keeps its existing password
  } elseif ($Password) {
    & $exe -config $cfg -password $Password install-service | Out-Host
  } elseif (-not $Unattended) {
    Say "  ExtensionGuard needs an uninstall password. It's what stands between a weak"
    Say "  moment and switching it off: giving it to someone you trust makes it a real lock."
    & $exe -config $cfg install-service | Out-Host
  } else {
    # Unattended: a random password nobody knows. Turning ExtensionGuard off
    # then takes an administrator and deliberate effort, like the rest of the kit.
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    & $exe -config $cfg -password ([Convert]::ToBase64String($bytes) -replace '[/+=]', '') install-service | Out-Host
    Say "  set a random uninstall password that nobody knows"
  }
  if ($LASTEXITCODE -ne 0) { throw "ExtensionGuard didn't install (exit $LASTEXITCODE)" }
  Get-ChildItem $script:EgDir -Filter 'guard.exe.old-*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
  Add-KitComponent extension-guard
}

function Test-ExtensionGuard {
  $bad = @()
  $s = Get-Service ExtensionGuard -ErrorAction SilentlyContinue
  if (-not $s) { return @('ExtensionGuard: service missing') }
  if ($s.Status -ne 'Running') { $bad += "ExtensionGuard: service $($s.Status)" }
  $exe = Join-Path $script:EgDir 'guard.exe'
  $ErrorActionPreference = 'Continue'      # stderr is output here, not an error
  $out = & $exe -config (Join-Path $script:EgDir 'extension-ids.json') status 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { $bad += "ExtensionGuard: status failed: $out" }
  return $bad
}
