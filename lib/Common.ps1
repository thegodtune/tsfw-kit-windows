# Shared helpers: where things live, output, the config record, locking files.
# Windows PowerShell 5.1 runs this (it ships with every Windows 10 and 11), so
# nothing newer than 5.1 is used.

$script:KitDir   = Join-Path $env:ProgramFiles 'tsfw-kit'          # the installed code
$script:DataDir  = Join-Path $env:ProgramData 'tsfw-kit'           # config and state
$script:Config   = Join-Path $script:DataDir 'config.json'

function Say([string]$Text)  { Write-Host $Text }
function Step([string]$Text) { Write-Host ''; Write-Host "== $Text" -ForegroundColor Cyan }
function Warn([string]$Text) { Write-Host "  warning: $Text" -ForegroundColor Yellow }

function Read-KitConfig {
  if (Test-Path $script:Config) {
    try { return Get-Content $script:Config -Raw | ConvertFrom-Json } catch { }
  }
  return New-Object psobject
}

function Set-KitConfig([string]$Name, $Value) {
  $c = Read-KitConfig
  $c | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force
  New-Item -ItemType Directory -Force $script:DataDir | Out-Null
  $c | ConvertTo-Json -Depth 6 | Set-Content -Path $script:Config -Encoding UTF8
}

function Add-KitComponent([string]$Name) {
  $c = Read-KitConfig
  $list = @()
  if ($c.PSObject.Properties['components']) { $list = @($c.components) }
  if ($list -notcontains $Name) { $list += $Name }
  Set-KitConfig components $list
}

# Well-known SIDs, so this works on any display language.
$script:SidAdmins = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'
$script:SidSystem = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'
$script:SidUsers  = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-545'

# Lock-Path: Administrators and SYSTEM own it; everyone else may only read.
# The same as root-owned and read-only on Linux: undoing it takes an
# administrator and a deliberate step, and the self-check puts it back.
function Lock-Path([string]$Path) {
  $isDir = (Get-Item -LiteralPath $Path -Force).PSIsContainer
  $acl = if ($isDir) { New-Object System.Security.AccessControl.DirectorySecurity }
         else { New-Object System.Security.AccessControl.FileSecurity }
  $acl.SetOwner($script:SidAdmins)
  $acl.SetAccessRuleProtection($true, $false)       # no inherited rules
  $inherit = if ($isDir) { 'ContainerInherit,ObjectInherit' } else { 'None' }
  foreach ($r in @(@($script:SidAdmins, 'FullControl'), @($script:SidSystem, 'FullControl'),
                   @($script:SidUsers, 'ReadAndExecute'))) {
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
      $r[0], $r[1], $inherit, 'None', 'Allow')))
  }
  Set-Acl -LiteralPath $Path -AclObject $acl
}

# Write-KitFile PATH TEXT: write UTF-8 without a BOM (agents and browsers read
# these files; a BOM shows up as stray characters in some of them).
function Write-KitFile([string]$Path, [string]$Text) {
  $dir = Split-Path -Parent $Path
  if ($dir) { New-Item -ItemType Directory -Force $dir | Out-Null }
  [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding $false))
}
