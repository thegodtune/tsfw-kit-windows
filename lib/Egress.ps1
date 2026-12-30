# egress-guard: the kit's rules in the Windows Filtering Platform, the engine
# under the Windows Firewall (they keep working with the Firewall off): DNS
# only through dns-guard and Cloudflare Families, the known encrypted-DNS
# servers unreachable, the common VPN ports closed. And the VPN network
# drivers (WireGuard, Wintun, OpenVPN's TAP and DCO) refused by device
# installation policy, so a VPN app can't make its tunnel on any port.

$script:EgressDir = Join-Path $script:KitDir 'egress-guard'
$script:DeviceDeny = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'

# Hardware IDs of the drivers VPN apps make their tunnels with.
function Get-VpnDriverIds {
  $ids = @('WireGuard', 'ovpn-dco', 'tap0901', 'root\tap0901', 'tap0801', 'root\tap0801')
  # Wintun is also Tailscale's: kept where Tailscale is installed, as on
  # Linux (where its WireGuard port is let through only there).
  if (-not (Get-Service Tailscale -ErrorAction SilentlyContinue)) { $ids += 'Wintun' }
  return $ids
}

function Install-VpnDriverBlock {
  $ids = Get-VpnDriverIds
  Set-RegValue $script:DeviceDeny 'DenyDeviceIDs' @('DWord', 1)
  Set-RegValue $script:DeviceDeny 'DenyDeviceIDsRetroactive' @('DWord', 0)
  Set-RegList "$script:DeviceDeny\DenyDeviceIDs" $ids
  Say "  VPN drivers refused: $($ids -join ', ')"
}

function Install-EgressGuard {
  New-Item -ItemType Directory -Force $script:EgressDir | Out-Null
  $exe = Join-Path $script:EgressDir 'egress-guard.exe'
  Copy-Item (Join-Path $PSScriptRoot '..\components\egress-guard\bin\egress-guard.exe') $exe -Force
  $ErrorActionPreference = 'Continue'
  $out = & $exe apply 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { throw "egress-guard: $out" }
  Say "  $($out.Trim()): DNS only through dns-guard, encrypted-DNS servers and VPN ports blocked (also with the Windows Firewall off)"
  Install-VpnDriverBlock
  Add-KitComponent egress-guard
}

function Test-EgressGuard {
  $bad = @()
  $exe = Join-Path $script:EgressDir 'egress-guard.exe'
  $ErrorActionPreference = 'Continue'
  $out = & $exe status 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { $bad += "egress-guard: $($out.Trim())" }
  if ((Get-ItemProperty $script:DeviceDeny -Name DenyDeviceIDs -ErrorAction SilentlyContinue).DenyDeviceIDs -ne 1) { $bad += 'VPN drivers: device installation policy off' }
  $have = @()
  if (Test-Path "$script:DeviceDeny\DenyDeviceIDs") { $have = @((Get-ItemProperty "$script:DeviceDeny\DenyDeviceIDs").PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } | ForEach-Object { [string]$_.Value }) }
  $missing = @(Get-VpnDriverIds | Where-Object { $have -notcontains $_ })
  if ($missing.Count) { $bad += "VPN drivers: not refused: $($missing -join ', ')" }
  return $bad
}
