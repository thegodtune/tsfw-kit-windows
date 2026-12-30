# Packs the built kit (run tools/build.ps1 first) into dist\:
# tsfw-kit-windows.zip, get.ps1 and SHA256SUMS covering both.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$stage = Join-Path $dist 'kit'
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
New-Item -ItemType Directory -Force $stage | Out-Null
foreach ($f in 'install.ps1', 'check.ps1', 'get.ps1', 'VERSION', 'LICENSE', 'README.md') { Copy-Item (Join-Path $root $f) $stage }
foreach ($d in 'lib', 'data', 'agents', 'tests') { Copy-Item (Join-Path $root $d) $stage -Recurse }
$parts = @{
  'dns-guard'       = @('*.txt', 'bin\dns-guard.exe')
  'egress-guard'    = @('bin\egress-guard.exe')
  'tor-guard'       = @('bin\tor-guard.exe')
  'nsfw-guard'      = @('deps.json', 'classifier.py', 'worker.py', 'bin\nsfw-guard.exe')
  'extension-guard' = @('extension-ids.json', 'bin\guard.exe')
}
foreach ($c in $parts.Keys) {
  foreach ($p in $parts[$c]) {
    $from = Join-Path $root "components\$c\$p"
    if (-not (Test-Path $from)) { throw "missing $from (run tools/build.ps1 first)" }
    $to = Join-Path $stage "components\$c\$(Split-Path -Parent $p)"
    New-Item -ItemType Directory -Force $to | Out-Null
    Copy-Item $from $to
  }
}
Copy-Item (Join-Path $root 'components\extension-guard\source\LICENSE') (Join-Path $stage 'components\extension-guard\LICENSE') -ErrorAction SilentlyContinue
$zip = Join-Path $dist 'tsfw-kit-windows.zip'
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
Copy-Item (Join-Path $root 'get.ps1') $dist
$sums = foreach ($f in 'tsfw-kit-windows.zip', 'get.ps1') {
  "$((Get-FileHash (Join-Path $dist $f) -Algorithm SHA256).Hash.ToLower())  $f"
}
[IO.File]::WriteAllText((Join-Path $dist 'SHA256SUMS'), (($sums -join "`n") + "`n"))
Remove-Item $stage -Recurse -Force
Get-Content (Join-Path $dist 'SHA256SUMS')
