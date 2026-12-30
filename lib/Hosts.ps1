# The hosts file: adult and Tor domains go to 0.0.0.0, between markers, so a
# re-run replaces the kit's block and leaves everything else as it was.

$script:HostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$script:HostsBegin = '# >>> tsfw-kit'
$script:HostsEnd = '# <<< tsfw-kit'

function Get-KitHostsLines {
  $lines = @()
  foreach ($f in 'hosts-blocklist', 'tor-hosts-block') {
    $lines += @(Get-Content (Join-Path $PSScriptRoot "..\data\$f") | Where-Object { $_.Trim() -and -not $_.StartsWith('#') })
  }
  return $lines
}

function Install-Hosts {
  $block = Get-KitHostsLines
  $out = New-Object System.Collections.Generic.List[string]
  $skip = $false
  foreach ($l in @(Get-Content $script:HostsFile -ErrorAction SilentlyContinue)) {
    if ($l -eq $script:HostsBegin) { $skip = $true }
    elseif ($l -eq $script:HostsEnd) { $skip = $false }
    elseif (-not $skip) { $out.Add($l) }
  }
  $out.Add($script:HostsBegin); $block | ForEach-Object { $out.Add($_) }; $out.Add($script:HostsEnd)
  # The hosts file is ASCII; the DNS Client reads it on change.
  [System.IO.File]::WriteAllLines($script:HostsFile, $out, [System.Text.Encoding]::ASCII)
  Say "  $($block.Count) adult and Tor domains in the hosts file"
  Add-KitComponent hosts
}

function Test-Hosts {
  $have = New-Object 'System.Collections.Generic.HashSet[string]'
  foreach ($l in [System.IO.File]::ReadAllLines($script:HostsFile)) { [void]$have.Add($l) }
  $missing = @(Get-KitHostsLines | Where-Object { -not $have.Contains($_) })
  if ($missing.Count) { return @("hosts file: $($missing.Count) kit entries missing") }
  return @()
}
