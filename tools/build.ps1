# Builds what the kit runs that isn't a script: ExtensionGuard's guard.exe,
# from the source in components/extension-guard/source.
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
