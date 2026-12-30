# Builds what the kit runs that isn't a script: ExtensionGuard's guard.exe
# (from the source in components/extension-guard/source) and dns-guard.exe.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'components\extension-guard\source'
$version = (Get-Content (Join-Path $src 'VERSION') -Raw).Trim()
$out = Join-Path $root 'components\extension-guard\bin'
New-Item -ItemType Directory -Force $out | Out-Null
$env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
Push-Location $src
try {
  go build -trimpath -ldflags "-s -w -X github.com/codepurse/extension-guard/internal/buildinfo.Version=$version" -o (Join-Path $out 'guard.exe') ./cmd/guard
  if ($LASTEXITCODE -ne 0) { throw 'go build failed' }
} finally { Pop-Location }
Write-Host "built guard.exe $version"
Push-Location $root
try {
  $dg = Join-Path $root 'components\dns-guard\bin'
  New-Item -ItemType Directory -Force $dg | Out-Null
  go build -trimpath -ldflags '-s -w' -o (Join-Path $dg 'dns-guard.exe') ./cmd/dns-guard
  if ($LASTEXITCODE -ne 0) { throw 'go build dns-guard failed' }
  $eg = Join-Path $root 'components\egress-guard\bin'
  New-Item -ItemType Directory -Force $eg | Out-Null
  go build -trimpath -ldflags '-s -w' -o (Join-Path $eg 'egress-guard.exe') ./cmd/egress-guard
  if ($LASTEXITCODE -ne 0) { throw 'go build egress-guard failed' }
  $tg = Join-Path $root 'components\tor-guard\bin'
  New-Item -ItemType Directory -Force $tg | Out-Null
  go build -trimpath -ldflags '-s -w' -o (Join-Path $tg 'tor-guard.exe') ./cmd/tor-guard
  if ($LASTEXITCODE -ne 0) { throw 'go build tor-guard failed' }
  $ng = Join-Path $root 'components\nsfw-guard\bin'
  New-Item -ItemType Directory -Force $ng | Out-Null
  go build -trimpath -ldflags '-s -w' -o (Join-Path $ng 'nsfw-guard.exe') ./cmd/nsfw-guard
  if ($LASTEXITCODE -ne 0) { throw 'go build nsfw-guard failed' }
  go test ./internal/...
  if ($LASTEXITCODE -ne 0) { throw 'go test failed' }
} finally { Pop-Location }
Write-Host 'built dns-guard.exe, egress-guard.exe, tor-guard.exe and nsfw-guard.exe'
