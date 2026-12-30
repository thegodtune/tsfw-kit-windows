# tsfw-kit for Windows, one-line installer. In PowerShell as administrator:
#
#   irm https://github.com/thegodtune/tsfw-kit-windows/releases/latest/download/get.ps1 | iex
#
# or, to pass options to install.ps1 (for example -BlockSocial):
#
#   & ([scriptblock]::Create((irm https://github.com/thegodtune/tsfw-kit-windows/releases/latest/download/get.ps1))) -BlockSocial
#
# Downloads the latest release, checks it against the release's SHA256SUMS,
# unpacks it and runs install.ps1.
# Everything runs in its own scope, so the caller's session is left as it was.
& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  $base = 'https://github.com/thegodtune/tsfw-kit-windows/releases/latest/download'
  $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
  if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Run this in PowerShell as administrator (right-click PowerShell, "Run as administrator").'
    return
  }
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $dir = Join-Path $env:ProgramData 'tsfw-kit\get'
  if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
  New-Item -ItemType Directory -Force $dir | Out-Null
  foreach ($f in 'SHA256SUMS', 'tsfw-kit-windows.zip') {
    Invoke-WebRequest -UseBasicParsing "$base/$f" -OutFile (Join-Path $dir $f)
  }
  $zip = Join-Path $dir 'tsfw-kit-windows.zip'
  $want = (Get-Content (Join-Path $dir 'SHA256SUMS') | Where-Object { $_ -match '\stsfw-kit-windows\.zip$' }) -split '\s+' | Select-Object -First 1
  $got = (Get-FileHash $zip -Algorithm SHA256).Hash
  if (-not $want -or $got -ne $want.ToUpper()) { Write-Host 'Checksum mismatch: not installing.'; return }
  Expand-Archive $zip (Join-Path $dir 'kit') -Force
  Set-ExecutionPolicy -Scope Process Bypass -Force
  & (Join-Path $dir 'kit\install.ps1') @args
} @args
