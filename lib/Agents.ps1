# AI agents: the standing request not to help weaken any of this, written
# wherever the common coding agents read global instructions, for every person
# with a profile here (and the Default profile, for new ones), plus the Claude
# Code managed policy file and copies inside the kit's own folders. Anything
# else already in those files is kept; only the kit's marked block is replaced.

$script:AgentFiles = @(
  '.claude\CLAUDE.md'                           # Claude Code
  '.codex\AGENTS.md', '.codex\AGENTS.override.md' # Codex CLI (the override wins if present)
  '.gemini\GEMINI.md'                           # Gemini CLI
  '.qwen\QWEN.md'                               # Qwen Code
  '.copilot\copilot-instructions.md'            # GitHub Copilot CLI
  '.config\opencode\AGENTS.md'                  # opencode
  '.config\amp\AGENTS.md', '.config\AGENTS.md'  # Amp
  '.config\goose\.goosehints'                   # Goose
  '.codeium\windsurf\memories\global_rules.md'  # Windsurf
  'Documents\Cline\Rules\tsfw-kit.md'           # Cline
  '.kiro\steering\tsfw-kit.md'                  # Kiro
)
$script:AgentDirFiles = @('AGENTS.md', 'CLAUDE.md', 'GEMINI.md', 'QWEN.md')
# Claude Code's managed policy file on Windows: read for every user, and only
# an administrator can change it.
$script:ClaudeManaged = Join-Path $env:ProgramFiles 'ClaudeCode\CLAUDE.md'

function Get-AgentProfiles {
  $p = @(Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special -and $_.LocalPath } |
    ForEach-Object { $_.LocalPath } | Where-Object { Test-Path -LiteralPath $_ })
  $default = Join-Path (Split-Path -Parent $env:PUBLIC) 'Default'
  if (Test-Path -LiteralPath $default) { $p += $default }
  return $p | Sort-Object -Unique
}

# Test-SafeUnder HOME PATH: no folder between HOME and PATH is a link or
# junction. The installer runs as an administrator: it must never be steered
# into writing somewhere else through a link a user made.
function Test-SafeUnder([string]$HomeDir, [string]$Path) {
  $d = Split-Path -Parent $Path
  while ($d -and $d.Length -gt $HomeDir.Length) {
    $i = Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue
    if ($i -and ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
    $d = Split-Path -Parent $d
  }
  $f = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
  return -not ($f -and ($f.Attributes -band [IO.FileAttributes]::ReparsePoint))
}

function Set-AgentFile([string]$Path, [string]$Request) {
  $kept = ''
  if (Test-Path -LiteralPath $Path) {
    $old = [IO.File]::ReadAllText($Path)
    $kept = [regex]::Replace($old, '(?s)\r?\n?<!-- tsfw-kit:begin.*?<!-- tsfw-kit:end -->\r?\n?', '').TrimEnd()
  }
  $text = ''
  if ($kept) { $text = "$kept`n`n" }
  $text += "<!-- tsfw-kit:begin (installed by tsfw-kit; locked) -->`n$($Request.TrimEnd())`n<!-- tsfw-kit:end -->`n"
  if (Test-Path -LiteralPath $Path) {
    # Earlier runs left it read-only to users: take it back to rewrite it.
    $acl = Get-Acl -LiteralPath $Path; $acl.SetOwner($script:SidAdmins); Set-Acl -LiteralPath $Path $acl
  }
  Write-KitFile $Path $text
  Lock-Path $Path
}

function Install-AgentsRequest([string]$RequestFile) {
  $reqStore = Join-Path $script:DataDir 'agents-request.md'
  if ($RequestFile) {
    if (-not (Test-Path $RequestFile) -or -not (Get-Item $RequestFile).Length) { throw "-AgentsRequest: $RequestFile is empty or missing" }
    Copy-Item $RequestFile $reqStore -Force
    Write-KitFile (Join-Path $script:DataDir 'agents-request.custom') ''
  } elseif (-not ((Test-Path (Join-Path $script:DataDir 'agents-request.custom')) -and (Test-Path $reqStore))) {
    Copy-Item (Join-Path $PSScriptRoot '..\agents\standing-request.md') $reqStore -Force
  }
  $req = [IO.File]::ReadAllText($reqStore)
  $written = @()
  $profiles = Get-AgentProfiles
  foreach ($h in $profiles) {
    foreach ($rel in $script:AgentFiles) {
      $f = Join-Path $h $rel
      if (-not (Test-SafeUnder $h $f)) { Warn "skipped ${f}: its folder is a link"; continue }
      try { Set-AgentFile $f $req; $written += $f } catch { Warn "skipped ${f}: $($_.Exception.Message)" }
    }
  }
  Set-AgentFile $script:ClaudeManaged $req; $written += $script:ClaudeManaged
  foreach ($d in @($script:KitDir, $script:DataDir)) {
    foreach ($n in $script:AgentDirFiles) { $f = Join-Path $d $n; Set-AgentFile $f $req; $written += $f }
  }
  Set-KitConfig agent_files $written
  Add-KitComponent agents
  Say "  standing request in $($written.Count) files ($($profiles.Count) profile(s), Claude Code's managed file, kit folders)"
}

function Test-AgentsRequest {
  $c = Read-KitConfig
  if (-not $c.PSObject.Properties['agent_files']) { return @('agents: never installed') }
  $req = [IO.File]::ReadAllText((Join-Path $script:DataDir 'agents-request.md')).TrimEnd()
  $bad = @()
  foreach ($f in @($c.agent_files)) {
    if (-not (Test-Path -LiteralPath $f) -or -not ([IO.File]::ReadAllText($f).Contains($req))) { $bad += "agents: $f missing or changed" }
  }
  return $bad
}
