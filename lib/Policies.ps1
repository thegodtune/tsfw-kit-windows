# Browser policies the kit adds next to ExtensionGuard's. ExtensionGuard owns
# the extension forcelist, private and guest windows and the browsers it can't
# manage; these are the rest of what the Linux kit's policy files set:
# encrypted DNS off (so the browser uses the system's filtered DNS), VPN and
# proxy extensions refused, extension developer mode off, the system proxy
# only, and the Tor and Tails sites blocked.
#
# Chromium browsers read HKLM\SOFTWARE\Policies\<vendor>\<browser>; a list
# policy is a subkey of numbered values, a dictionary one a JSON string.
# Firefox and Zen read HKLM\SOFTWARE\Policies\Mozilla\<name>.

$script:ChromiumRoots = @(
  'HKLM:\SOFTWARE\Policies\Google\Chrome',
  'HKLM:\SOFTWARE\Policies\Microsoft\Edge',
  'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave',
  'HKLM:\SOFTWARE\Policies\Chromium'
)
# One browser's own names. Edge calls Incognito InPrivate and reads only its
# own policy for it (ExtensionGuard writes Chrome's name there); Brave has a
# built-in VPN.
$script:OwnPolicies = @(
  @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'InPrivateModeAvailability', @('DWord', 1)),
  @('HKLM:\SOFTWARE\Policies\BraveSoftware\Brave', 'BraveVPNDisabled', @('DWord', 1))
)
$script:GeckoRoots = @(
  'HKLM:\SOFTWARE\Policies\Mozilla\Firefox',
  'HKLM:\SOFTWARE\Policies\Mozilla\Zen'
)

function Get-ChromiumPolicy {
  $tor = (Get-Content (Join-Path $PSScriptRoot '..\data\chromium-tor-block.json') -Raw | ConvertFrom-Json).URLBlocklist
  $ext = @{ '*' = @{
    blocked_permissions = @('proxy', 'vpnProvider')
    blocked_install_message = 'VPN/proxy extensions are blocked on this browser.' } }
  return @{
    Values = [ordered]@{
      DnsOverHttpsMode               = @('String', 'off')
      ExtensionDeveloperModeSettings = @('DWord', 1)
      ProxySettings                  = @('String', '{"ProxyMode":"system"}')
      ExtensionSettings              = @('String', ($ext | ConvertTo-Json -Compress -Depth 4))
    }
    Lists = @{ URLBlocklist = @($tor) }
  }
}

function Get-GeckoPolicy {
  $tor = Get-Content (Join-Path $PSScriptRoot '..\data\firefox-tor-block.json') -Raw | ConvertFrom-Json
  return @{
    Keys = [ordered]@{
      'DNSOverHTTPS' = [ordered]@{ Enabled = @('DWord', 0); Locked = @('DWord', 1) }
      'Proxy'        = [ordered]@{ Mode = @('String', 'system'); Locked = @('DWord', 1) }
    }
    Lists = @{ 'WebsiteFilter\Block' = @($tor) }
  }
}

function Set-RegValue([string]$Key, [string]$Name, $Spec) {
  if (-not (Test-Path $Key)) { New-Item -Path $Key -Force | Out-Null }
  New-ItemProperty -Path $Key -Name $Name -PropertyType $Spec[0] -Value $Spec[1] -Force | Out-Null
}

# Set-RegList KEY ITEMS: KEY holds ITEMS as values 1..n. Entries someone else
# put there are kept (after ours); only the numbering changes.
function Set-RegList([string]$Key, [string[]]$Items) {
  $others = @()
  if (Test-Path $Key) {
    $p = Get-ItemProperty -Path $Key
    $others = @($p.PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } |
      Sort-Object { [int]$_.Name } | ForEach-Object { [string]$_.Value } | Where-Object { $Items -notcontains $_ })
    Remove-Item -Path $Key -Force -Recurse
  }
  New-Item -Path $Key -Force | Out-Null
  $i = 1
  foreach ($v in @($Items) + $others) {
    New-ItemProperty -Path $Key -Name "$i" -PropertyType String -Value $v -Force | Out-Null
    $i++
  }
}

function Install-BrowserPolicies {
  $c = Get-ChromiumPolicy
  foreach ($root in $script:ChromiumRoots) {
    foreach ($n in $c.Values.Keys) { Set-RegValue $root $n $c.Values[$n] }
    foreach ($n in $c.Lists.Keys) { Set-RegList "$root\$n" $c.Lists[$n] }
  }
  foreach ($o in $script:OwnPolicies) { Set-RegValue $o[0] $o[1] $o[2] }
  $g = Get-GeckoPolicy
  foreach ($root in $script:GeckoRoots) {
    foreach ($k in $g.Keys.Keys) {
      foreach ($n in $g.Keys[$k].Keys) { Set-RegValue "$root\$k" $n $g.Keys[$k][$n] }
    }
    foreach ($n in $g.Lists.Keys) { Set-RegList "$root\$n" $g.Lists[$n] }
  }
  Say "  Chrome, Edge, Brave, Chromium, Firefox and Zen: encrypted DNS off, VPN/proxy extensions refused, Tor sites blocked"
  Add-KitComponent policies
}

# Test-BrowserPolicies: what's missing or changed, one line each (empty = fine).
function Test-BrowserPolicies {
  $bad = @()
  foreach ($o in $script:OwnPolicies) {
    if ("$((Get-ItemProperty $o[0] -Name $o[1] -ErrorAction SilentlyContinue).($o[1]))" -ne "$($o[2][1])") { $bad += "$($o[0])\$($o[1])" }
  }
  $c = Get-ChromiumPolicy
  $roots = @($script:ChromiumRoots | ForEach-Object { @{ Root = $_; Values = $c.Values; Lists = $c.Lists; Keys = @{} } })
  $g = Get-GeckoPolicy
  $roots += @($script:GeckoRoots | ForEach-Object { @{ Root = $_; Values = @{}; Lists = $g.Lists; Keys = $g.Keys } })
  foreach ($r in $roots) {
    $vals = @{}
    foreach ($n in $r.Values.Keys) { $vals["$($r.Root)|$n"] = $r.Values[$n] }
    foreach ($k in $r.Keys.Keys) { foreach ($n in $r.Keys[$k].Keys) { $vals["$($r.Root)\$k|$n"] = $r.Keys[$k][$n] } }
    foreach ($kv in $vals.GetEnumerator()) {
      $key, $name = $kv.Key -split '\|', 2
      $have = (Get-ItemProperty -Path $key -Name $name -ErrorAction SilentlyContinue).$name
      if ("$have" -ne "$($kv.Value[1])") { $bad += "$key\$name" }
    }
    foreach ($n in $r.Lists.Keys) {
      $key = "$($r.Root)\$n"
      $have = @()
      if (Test-Path $key) { $have = @((Get-ItemProperty $key).PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } | ForEach-Object { [string]$_.Value }) }
      $missing = @($r.Lists[$n] | Where-Object { $have -notcontains $_ })
      if ($missing.Count) { $bad += "$key ($($missing.Count) entries missing)" }
    }
  }
  return $bad
}
