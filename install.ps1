#Requires -Version 5.1
<#
  tsfw-kit for Windows: blocks pornography at every layer.

  Run as administrator, from the unpacked kit (get.ps1 does both):
    powershell -ExecutionPolicy Bypass -File install.ps1 [-Yes] [-Password PW] [-Force]

    -Yes            don't ask anything (ExtensionGuard gets a random password nobody knows)
    -Password PW    ExtensionGuard's uninstall password (give it to someone you trust)
    -BlockSocial    block all the social media that allows adult content (Reddit, X, ...)
    -SocialAllow LIST
                    with -BlockSocial: leave these unblocked, e.g. "Telegram,X"
    -AgentsRequest FILE
                    use FILE as the AI agents' standing request instead of the default
    -Force          install on a Windows version the kit isn't tested on

  Safe to run again: it repairs whatever is missing and changes nothing else.
#>
param(
  [switch]$Yes,
  [string]$Password,
  [switch]$BlockSocial,
  [string]$SocialAllow,
  [string]$AgentsRequest,
  [switch]$Force
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$src = $PSScriptRoot
foreach ($f in 'Common', 'Policies', 'Hosts', 'DnsGuard', 'TorGuard', 'NsfwGuard', 'Egress', 'Agents', 'ExtensionGuard', 'Task', 'Check') { . (Join-Path $src "lib\$f.ps1") }

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Say 'Run this as administrator (right-click PowerShell, "Run as administrator").'; exit 1
}

$version = (Get-Content (Join-Path $src 'VERSION') -Raw).Trim()
$os = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
Say "tsfw-kit $version for Windows: $($os.Caption) (build $build, $env:PROCESSOR_ARCHITECTURE)"
# Windows 10 22H2, Windows 11, Server 2022 and 2025, 64-bit Intel/AMD.
$supported = ($build -ge 19045) -and ($env:PROCESSOR_ARCHITECTURE -eq 'AMD64')
if (-not $supported) {
  Say 'This kit is tested on 64-bit Windows 10 22H2 and Windows 11 (and Server 2022/2025).'
  if (-not $Force) { Say 'Nothing was changed. Use -Force to try anyway.'; exit 1 }
}
# Nobody to answer (a service, a script, input piped in): ask nothing.
$unattended = $Yes -or -not [Environment]::UserInteractive -or [Console]::IsInputRedirected
$social = @(Select-SocialGroups $BlockSocial.IsPresent $SocialAllow $unattended)

Step 'Kit files'
# The installed copy: what the self-check repairs from. Only administrators
# can change it.
New-Item -ItemType Directory -Force $script:KitDir, $script:DataDir | Out-Null
if ((Resolve-Path $src).Path -ne (Resolve-Path $script:KitDir).Path) {
  foreach ($d in 'lib', 'data', 'agents') { Copy-Item (Join-Path $src $d) $script:KitDir -Recurse -Force }
  $dg = Join-Path $script:KitDir 'components\dns-guard'
  New-Item -ItemType Directory -Force (Join-Path $dg 'bin') | Out-Null
  Copy-Item (Join-Path $src 'components\dns-guard\*.txt') $dg -Force
  Copy-Item (Join-Path $src 'components\dns-guard\bin\dns-guard.exe') (Join-Path $dg 'bin') -Force
  $eg2 = Join-Path $script:KitDir 'components\egress-guard\bin'
  New-Item -ItemType Directory -Force $eg2 | Out-Null
  Copy-Item (Join-Path $src 'components\egress-guard\bin\egress-guard.exe') $eg2 -Force
  $tg = Join-Path $script:KitDir 'components\tor-guard\bin'
  New-Item -ItemType Directory -Force $tg | Out-Null
  Copy-Item (Join-Path $src 'components\tor-guard\bin\tor-guard.exe') $tg -Force
  $ng = Join-Path $script:KitDir 'components\nsfw-guard'
  New-Item -ItemType Directory -Force (Join-Path $ng 'bin') | Out-Null
  foreach ($f in 'deps.json', 'classifier.py', 'worker.py') { Copy-Item (Join-Path $src "components\nsfw-guard\$f") $ng -Force }
  Copy-Item (Join-Path $src 'components\nsfw-guard\bin\nsfw-guard.exe') (Join-Path $ng 'bin') -Force
  foreach ($f in 'install.ps1', 'check.ps1', 'VERSION', 'LICENSE') { Copy-Item (Join-Path $src $f) $script:KitDir -Force }
  $eg = Join-Path $script:KitDir 'components\extension-guard'
  New-Item -ItemType Directory -Force (Join-Path $eg 'bin') | Out-Null
  Copy-Item (Join-Path $src 'components\extension-guard\extension-ids.json') $eg -Force
  Copy-Item (Join-Path $src 'components\extension-guard\bin\guard.exe') (Join-Path $eg 'bin') -Force
}
Lock-Path $script:KitDir
Lock-Path $script:DataDir
Set-KitConfig version $version
Say "  $script:KitDir"

Step 'ExtensionGuard (keeps BlockNSFW and Sieve installed, private windows off)'
Install-ExtensionGuard $Password $unattended

Step 'Browser policies'
Install-BrowserPolicies

Step 'Hosts file'
Install-Hosts

Step 'dns-guard (DNS through Cloudflare Families; proxies, VPNs and encrypted DNS refused)'
Install-DnsGuard $social

Step 'tor-guard (no Tor, no Tor Browser, no unmanaged browsers)'
Install-TorGuard

Step 'egress-guard (no DNS around dns-guard, no encrypted DNS, no VPNs, no Tor relays)'
Install-EgressGuard

Step 'nsfw-guard (explicit videos blocked and removed, offline)'
Install-NsfwGuard

Step 'AI agents'
Install-AgentsRequest $AgentsRequest

Step 'Self-check task'
Install-CheckTask

Step 'Self-check'
$problems = @(Invoke-KitCheck)
if ($problems.Count) {
  $problems | ForEach-Object { Say "  FAIL $_" }
  Say ''; Say 'Installed, but the check found problems (above).'; exit 2
}
Say ''
Write-Host "Everything installed. You're protected." -ForegroundColor Green
