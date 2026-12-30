# nsfw-guard: keeps explicit videos off this machine, offline. New videos on
# every drive (USB drives too) are checked as they arrive, existing ones once
# at startup, and a media player that opens an unchecked video is paused
# until it's checked. Explicit ones are blocked (players killed), and deleted
# when a stricter test confirms them. The classifier is NudeNet, run by a
# private Python with its own ffmpeg; everything it needs is pinned by
# checksum in components\nsfw-guard\deps.json.

$script:NgDir = Join-Path $script:KitDir 'nsfw-guard'
$script:NgData = Join-Path $script:DataDir 'nsfw-guard'
$script:NgDownloads = Join-Path $script:DataDir 'downloads'

function Read-NsfwDeps {
  Get-Content (Join-Path $PSScriptRoot '..\components\nsfw-guard\deps.json') -Raw | ConvertFrom-Json
}

# Get-KitDownload DEP: the verified local copy of a pinned download (kept in
# C:\ProgramData\tsfw-kit\downloads, so a repair needs no network).
function Get-KitDownload($Dep) {
  New-Item -ItemType Directory -Force $script:NgDownloads | Out-Null
  $dst = Join-Path $script:NgDownloads $Dep.name
  if ((Test-Path $dst) -and (Get-FileHash $dst -Algorithm SHA256).Hash -eq $Dep.sha256) { return $dst }
  $part = "$dst.part"
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  for ($i = 1; $i -le 3; $i++) {
    try {
      Invoke-WebRequest -UseBasicParsing -Uri $Dep.url -OutFile $part -TimeoutSec 600
      break
    } catch {
      if ($i -eq 3) { throw "download of $($Dep.name) failed: $($_.Exception.Message)" }
      Start-Sleep -Seconds (5 * $i)
    }
  }
  $hash = (Get-FileHash $part -Algorithm SHA256).Hash
  if ($hash -ne $Dep.sha256) {
    Remove-Item $part -Force
    throw "$($Dep.name): checksum mismatch (got $hash); not used"
  }
  Move-Item $part $dst -Force
  return $dst
}

function Expand-KitZip([string]$Zip, [string]$Dst) {
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [IO.Compression.ZipFile]::ExtractToDirectory($Zip, $Dst)
}

# onnxruntime needs Microsoft's C++ runtime. Installed only if missing, and
# only if Microsoft's signature on the installer checks out.
function Install-VcRuntime {
  $sys = Join-Path $env:SystemRoot 'System32'
  if ((Test-Path (Join-Path $sys 'msvcp140.dll')) -and (Test-Path (Join-Path $sys 'vcruntime140_1.dll'))) { return }
  Say '  installing the Microsoft Visual C++ runtime'
  $exe = Join-Path $env:TEMP 'vc_redist.x64.exe'
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -UseBasicParsing -Uri 'https://aka.ms/vs/17/release/vc_redist.x64.exe' -OutFile $exe -TimeoutSec 600
  $sig = Get-AuthenticodeSignature $exe
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    Remove-Item $exe -Force
    throw "the Visual C++ runtime installer isn't signed by Microsoft ($($sig.Status)); not run"
  }
  $p = Start-Process $exe -ArgumentList '/install', '/quiet', '/norestart' -Wait -PassThru
  Remove-Item $exe -Force -ErrorAction SilentlyContinue
  if ($p.ExitCode -notin 0, 1638, 3010) { throw "Visual C++ runtime install failed ($($p.ExitCode))" }
}

# The stamp: what's unpacked in KitDir\nsfw-guard (re-unpacked when it changes).
function Get-NsfwStamp {
  $src = Join-Path $PSScriptRoot '..\components\nsfw-guard'
  $h = foreach ($f in 'deps.json', 'classifier.py', 'worker.py') { (Get-FileHash (Join-Path $src $f)).Hash }
  return ($h -join ',')
}

function Install-NsfwGuard {
  $src = Join-Path $PSScriptRoot '..\components\nsfw-guard'
  $deps = Read-NsfwDeps
  New-Item -ItemType Directory -Force $script:NgDir, $script:NgData | Out-Null
  Lock-Path $script:NgData
  Install-VcRuntime
  $stampFile = Join-Path $script:NgDir 'stamp'
  $stamp = Get-NsfwStamp
  $py = Join-Path $script:NgDir 'python\python.exe'
  $intact = (Test-Path $py) -and (Test-Path (Join-Path $script:NgDir 'ffmpeg\ffmpeg.exe')) -and
    (Test-Path (Join-Path $script:NgDir 'models\640m.onnx')) -and
    (Test-Path $stampFile) -and ((Get-Content $stampFile -Raw).Trim() -eq $stamp)
  if (-not $intact) {
    Say '  getting Python, NudeNet, ffmpeg and the model (about 320 MB, once)'
    $files = @{}
    foreach ($d in @($deps.python, $deps.ffmpeg, $deps.model) + @($deps.wheels)) { $files[$d.name] = Get-KitDownload $d }
    $s = Get-Service nsfw-guard -ErrorAction SilentlyContinue
    if ($s -and $s.Status -ne 'Stopped') { Stop-Service nsfw-guard -Force; (Get-Service nsfw-guard).WaitForStatus('Stopped', '00:00:30') }
    foreach ($d in 'python', 'ffmpeg', 'models', 'app') {
      $p = Join-Path $script:NgDir $d
      if (Test-Path $p) { Remove-Item $p -Recurse -Force }
    }
    $pyDir = Join-Path $script:NgDir 'python'
    Expand-KitZip $files[$deps.python.name] $pyDir
    $site = Join-Path $pyDir 'Lib\site-packages'
    New-Item -ItemType Directory -Force $site | Out-Null
    foreach ($w in $deps.wheels) { Expand-KitZip $files[$w.name] $site }
    # The embedded Python's search path: its own library and the packages,
    # nothing from the environment.
    $pth = Get-ChildItem $pyDir -Filter 'python*._pth' | Select-Object -First 1
    $zip = (Get-ChildItem $pyDir -Filter 'python3*.zip' | Select-Object -First 1).Name
    Write-KitFile $pth.FullName "$zip`r`n.`r`nLib\site-packages`r`n"
    $tmp = Join-Path $env:TEMP "tsfw-ffmpeg-$PID"
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    Expand-KitZip $files[$deps.ffmpeg.name] $tmp
    $ff = Join-Path $script:NgDir 'ffmpeg'
    New-Item -ItemType Directory -Force $ff | Out-Null
    foreach ($e in 'ffmpeg.exe', 'ffprobe.exe', 'ffplay.exe') {
      $f = Get-ChildItem $tmp -Recurse -Filter $e | Select-Object -First 1
      if (-not $f) { throw "ffmpeg download has no $e" }
      Copy-Item $f.FullName $ff -Force
    }
    Remove-Item $tmp -Recurse -Force
    $models = Join-Path $script:NgDir 'models'
    New-Item -ItemType Directory -Force $models | Out-Null
    Copy-Item $files[$deps.model.name] (Join-Path $models '640m.onnx') -Force
    $app = Join-Path $script:NgDir 'app'
    New-Item -ItemType Directory -Force $app | Out-Null
    foreach ($f in 'classifier.py', 'worker.py') { Copy-Item (Join-Path $src $f) $app -Force }
    $ErrorActionPreference = 'Continue'
    $out = & $py -B -c 'import nudenet, onnxruntime, cv2, numpy; print(onnxruntime.__version__)' 2>&1 | Out-String
    $ok = $LASTEXITCODE -eq 0
    $ErrorActionPreference = 'Stop'
    if (-not $ok) { throw "nsfw-guard's Python can't load the classifier: $out" }
    Write-KitFile $stampFile $stamp
  }
  $exe = Join-Path $script:NgDir 'nsfw-guard.exe'
  Copy-KitExe (Join-Path $src 'bin\nsfw-guard.exe') $exe 'nsfw-guard'
  Install-KitService 'nsfw-guard' $exe 'Blocks and removes explicit videos, offline (tsfw-kit).'
  Start-Service nsfw-guard
  Say '  new videos on every drive checked as they arrive, existing ones once; players paused until a video is checked'
  Add-KitComponent nsfw-guard
}

function Test-NsfwGuard {
  $s = Get-Service nsfw-guard -ErrorAction SilentlyContinue
  if (-not $s) { return @('nsfw-guard: service missing') }
  $bad = @()
  if ($s.Status -ne 'Running') { $bad += "nsfw-guard: service $($s.Status)" }
  if ($s.StartType -ne 'Automatic') { $bad += "nsfw-guard: start type $($s.StartType)" }
  foreach ($f in 'python\python.exe', 'app\worker.py', 'app\classifier.py', 'ffmpeg\ffmpeg.exe', 'ffmpeg\ffprobe.exe', 'models\640m.onnx', 'nsfw-guard.exe') {
    if (-not (Test-Path (Join-Path $script:NgDir $f))) { $bad += "nsfw-guard: $f missing" }
  }
  $model = Join-Path $script:NgDir 'models\640m.onnx'
  if ((Test-Path $model) -and (Get-Item $model).Length -ne (Read-NsfwDeps).model.size) { $bad += 'nsfw-guard: model damaged' }
  $stampFile = Join-Path $script:NgDir 'stamp'
  if (-not (Test-Path $stampFile) -or (Get-Content $stampFile -Raw).Trim() -ne (Get-NsfwStamp)) { $bad += 'nsfw-guard: classifier out of date' }
  # The classifier: loading takes seconds; not running for minutes is a problem.
  $st = Join-Path $script:NgData 'status.json'
  if ($s.Status -eq 'Running' -and (Test-Path $st)) {
    try {
      $j = Get-Content $st -Raw | ConvertFrom-Json
      $age = (Get-Date) - [datetime]$j.since
      if (-not $j.ready -and $age.TotalMinutes -ge 5) { $bad += "nsfw-guard: classifier not running ($($j.classifier))" }
    } catch { }
  }
  return $bad
}
