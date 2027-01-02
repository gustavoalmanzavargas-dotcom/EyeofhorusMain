<#
.SYNOPSIS
  Cyverax Horus Shield control script for Windows (installed in scripts\).
  Same commands as the Linux/macOS eyeofhorusctl where feasible:

    eyeofhorusctl.ps1 start|stop|restart
    eyeofhorusctl.ps1 status          # exit 0 = services up + healthy, 3 otherwise
    eyeofhorusctl.ps1 health          # exit 0 = /api/health + /api/ready OK
    eyeofhorusctl.ps1 version
    eyeofhorusctl.ps1 logs [app|postgres|all] [lines] [-Follow]
    eyeofhorusctl.ps1 backup [output.zip]
    eyeofhorusctl.ps1 restore <backup.zip> [-Yes]
    eyeofhorusctl.ps1 upgrade <eyeofhorus-*-windows-x64-setup.exe>
    eyeofhorusctl.ps1 doctor          # read-only checks, no secrets printed

  Start/stop/backup/restore/upgrade need an elevated PowerShell
  (Run as administrator). Backup/restore are cold snapshots (the bundled
  PostgreSQL ships no pg_dump): services are stopped, data+config are
  archived as a .zip (manifest.txt + config\eyeofhorus.env + postgres\),
  services are restarted if they were running. Archives contain secrets:
  the backup folder ACL is restricted like the config folder, and the
  archive itself must be stored safely.

  HONEST STATUS: built and inspected on Linux; NOT yet run on a real
  Windows machine. The installer is unsigned (SmartScreen will warn).
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)][string]$Command = 'status',
  [Parameter(Position = 1)][string]$Arg1,
  [Parameter(Position = 2)][string]$Arg2,
  [switch]$Yes,
  [switch]$Follow,
  [string]$InstallDir = (Split-Path -Parent $PSScriptRoot),
  [string]$DataRoot = $(if ($env:EYEOFHORUS_DATA_ROOT) { $env:EYEOFHORUS_DATA_ROOT }
                        else { Join-Path $env:ProgramData 'Cyverax Horus Shield' })
)
$ErrorActionPreference = 'Stop'

$ServiceUser = 'EyeofhorusSvc'
$PgService   = 'EyeofhorusPostgres'
$AppService  = 'Cyverax Horus Shield'
$ConfigDir   = Join-Path $DataRoot 'config'
$ConfigFile  = Join-Path $ConfigDir 'eyeofhorus.env'
$PgData      = Join-Path $DataRoot 'data\postgres'
$LogDir      = Join-Path $DataRoot 'logs'
$AppLog      = Join-Path $LogDir 'app.log'
$PgLog       = Join-Path $LogDir 'postgresql.log'
$BackupDir   = Join-Path $DataRoot 'backups'
$NodeExe     = Join-Path $InstallDir 'runtime\node\node.exe'
$PgExe       = Join-Path $InstallDir 'runtime\postgres\bin\postgres.exe'

function Get-ConfigValue([string]$Key) {
  if (-not (Test-Path -LiteralPath $ConfigFile)) { return $null }
  $m = Select-String -LiteralPath $ConfigFile -Pattern "^$Key=(.*)$" |
    Select-Object -First 1
  if ($m) { return $m.Matches[0].Groups[1].Value }
  return $null
}
$AppPort = 3000
$PgPort = 55432
$cfgPort = Get-ConfigValue 'PORT'
if ($cfgPort -match '^\d+$') { $AppPort = [int]$cfgPort }
$cfgUrl = Get-ConfigValue 'DATABASE_URL'
if ($cfgUrl -match '@127\.0\.0\.1:(\d+)/') { $PgPort = [int]$Matches[1] }
# Console TLS (phase 23): HTTPS unless setup ran with -NoTls.
$TlsCertFile = Get-ConfigValue 'EYEOFHORUS_TLS_CERT'
$TlsPin = Get-ConfigValue 'EYEOFHORUS_TLS_PIN'
if (-not $TlsPin) { $TlsPin = '' }
if (-not $TlsCertFile) { $TlsCertFile = Join-Path $ConfigDir 'tls\cert.pem' }
$RootCa = Join-Path $ConfigDir 'ca\root-ca.pem'
if (-not $TlsPin -and (Test-Path $RootCa)) { $TlsCertFile = $RootCa }
$Scheme = if (Get-ConfigValue 'EYEOFHORUS_TLS_CERT') { 'https' } else { 'http' }

function Test-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($id)
  return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Require-Admin([string]$What) {
  if (-not (Test-Admin)) {
    Write-Host "eyeofhorusctl $What needs an elevated PowerShell (Run as administrator)." -ForegroundColor Red
    exit 1
  }
}
function Invoke-ConsoleGet([string]$Path) {
  # Pin-verified loopback probe via the bundled Node (console-get.js).
  $probe = Join-Path $InstallDir 'scripts\console-get.js'
  $trustFile = $TlsCertFile
  $rootCa = Join-Path $ConfigDir 'ca\root-ca.pem'
  if (-not $TlsPin -and (Test-Path $rootCa)) { $trustFile = $rootCa }
  $out = & $NodeExe $probe $AppPort $Scheme $TlsPin $trustFile $Path 2>$null
  if ($LASTEXITCODE -ne 0) { return $null }
  return ($out -join "`n")
}
function Test-HttpOk([string]$Path) {
  return ($null -ne (Invoke-ConsoleGet $Path))
}
function Get-SetupRequired {
  $body = Invoke-ConsoleGet '/api/auth/setup-status'
  if ($null -eq $body) { return $null }
  try { return [bool](ConvertFrom-Json $body).setupRequired } catch { return $null }
}
function Get-ServiceState([string]$Name) {
  $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
  if (-not $svc) { return 'not installed' }
  return "$($svc.Status)".ToLower()
}
function Wait-Health([int]$TimeoutSec = 120) {
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  while ((Get-Date) -lt $deadline) {
    if (Test-HttpOk '/api/health') { return $true }
    Start-Sleep -Seconds 2
  }
  return $false
}
function Show-SetupHint {
  if ((Get-SetupRequired) -eq $true) {
    Write-Host 'No administrator exists yet: open the web UI and create the first'
    Write-Host 'account there now. Do not expose the console publicly before setup:'
    Write-Host 'whoever opens an unconfigured console first can claim that account.'
  }
}
function Invoke-Start {
  Require-Admin 'start'
  Start-Service -Name $PgService
  (Get-Service -Name $PgService).WaitForStatus('Running', '00:01:00')
  Start-Service -Name $AppService
  if (-not (Wait-Health 120)) {
    Write-Host "Cyverax Horus Shield did not become healthy in 120s. See $AppLog" -ForegroundColor Red
    exit 1
  }
  Write-Host "Cyverax Horus Shield is up: $Scheme`://localhost:$AppPort"
  Show-SetupHint
}
function Invoke-Stop {
  Require-Admin 'stop'
  foreach ($name in @($AppService, $PgService)) {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Stopped') {
      Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
      try { $svc.WaitForStatus('Stopped', '00:01:00') } catch { }
    }
  }
  Write-Host 'Cyverax Horus Shield services stopped.'
}
function Test-WasRunning {
  return ((Get-ServiceState $PgService) -eq 'running') -or (Test-HttpOk '/api/health')
}
function Set-RestrictedAcl([string]$Path, [switch]$Directory) {
  $inherit = if ($Directory) { '(OI)(CI)' } else { '' }
  & icacls.exe $Path /inheritance:r `
    /grant:r "BUILTIN\Administrators:${inherit}F" `
    /grant:r "NT AUTHORITY\SYSTEM:${inherit}F" `
    /grant:r "${env:COMPUTERNAME}\${ServiceUser}:${inherit}M" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path" }
}

function Invoke-Status {
  $ok = $true
  $versionFile = Join-Path $InstallDir 'VERSION'
  if (Test-Path -LiteralPath $versionFile) {
    Write-Host "Version: $(Get-Content -LiteralPath $versionFile -TotalCount 1)"
  }
  Write-Host "Install: $InstallDir"
  $pg = Get-ServiceState $PgService
  Write-Host "PostgreSQL: $pg (service $PgService, 127.0.0.1:$PgPort)"
  if ($pg -ne 'running') { $ok = $false }
  $app = Get-ServiceState $AppService
  Write-Host "App: $app (service $AppService, $Scheme`://localhost:$AppPort)"
  if ($app -ne 'running') { $ok = $false }
  if (Test-HttpOk '/api/health') {
    Write-Host "Health: OK ($Scheme`://localhost:$AppPort/api/health)"
    $setup = Get-SetupRequired
    if ($setup -eq $true) {
      Write-Host 'Setup: first-run setup required (open the web UI to create the first admin)'
    } elseif ($setup -eq $false) {
      Write-Host 'Setup: complete (sign in with your administrator account)'
    }
  } else {
    Write-Host 'Health: not responding'
    $ok = $false
  }
  if ($ok) { exit 0 } else { exit 3 }
}

function Invoke-Health {
  $fail = 0
  if (Test-HttpOk '/api/health') { Write-Host 'health: OK' } else { Write-Host 'health: FAIL'; $fail = 1 }
  if (Test-HttpOk '/api/ready') { Write-Host 'ready: OK' } else { Write-Host 'ready: FAIL'; $fail = 1 }
  if ((Get-ServiceState $PgService) -eq 'running') {
    Write-Host 'postgres: running'
  } else { Write-Host 'postgres: stopped'; $fail = 1 }
  exit $fail
}

function Invoke-Logs {
  $which = 'all'; $lines = 50
  foreach ($arg in @($Arg1, $Arg2)) {
    if (-not $arg) { continue }
    if ($arg -in @('app', 'postgres', 'all')) { $which = $arg }
    elseif ($arg -match '^\d+$') { $lines = [int]$arg }
    else {
      Write-Host 'Usage: eyeofhorusctl.ps1 logs [app|postgres|all] [lines] [-Follow]' -ForegroundColor Red
      exit 2
    }
  }
  $files = @()
  if ($which -in @('app', 'all') -and (Test-Path -LiteralPath $AppLog)) { $files += $AppLog }
  if ($which -in @('postgres', 'all') -and (Test-Path -LiteralPath $PgLog)) { $files += $PgLog }
  if ($files.Count -eq 0) {
    Write-Host "No log files yet in $LogDir"
    return
  }
  if ($Follow) { Get-Content -LiteralPath $files -Tail $lines -Wait }
  else { Get-Content -LiteralPath $files -Tail $lines }
}

function Invoke-Backup {
  Require-Admin 'backup'
  if (-not (Test-Path -LiteralPath (Join-Path $PgData 'base'))) {
    Write-Host "No database cluster in $PgData; nothing to back up." -ForegroundColor Red
    exit 1
  }
  $out = $Arg1
  if (-not $out) {
    $out = Join-Path $BackupDir ("backup-{0}.zip" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
  }
  $restart = Test-WasRunning
  Write-Host 'Stopping services for a consistent cold backup...'
  Invoke-Stop
  try {
    New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
    Set-RestrictedAcl $BackupDir -Directory
    $stage = Join-Path $BackupDir ('.tmp-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path (Join-Path $stage 'config') | Out-Null
    $version = 'unknown'
    $versionFile = Join-Path $InstallDir 'VERSION'
    if (Test-Path -LiteralPath $versionFile) {
      $version = Get-Content -LiteralPath $versionFile -TotalCount 1
    }
    @(
      'format=1'
      'label=manual'
      "created=$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
      "version=$version"
      "app_port=$AppPort"
      "pg_port=$PgPort"
    ) | Set-Content -LiteralPath (Join-Path $stage 'manifest.txt') -Encoding ASCII
    if (Test-Path -LiteralPath $ConfigFile) {
      Copy-Item -LiteralPath $ConfigFile -Destination (Join-Path $stage 'config\eyeofhorus.env')
      $tlsSrc = Join-Path $ConfigDir 'tls'
      if (Test-Path -LiteralPath $tlsSrc) {
        Copy-Item -LiteralPath $tlsSrc -Destination (Join-Path $stage 'config\tls') -Recurse
      }
    }
    Copy-Item -LiteralPath $PgData -Destination (Join-Path $stage 'postgres') -Recurse
    $parent = Split-Path -Parent $out
    if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $out
    Remove-Item -LiteralPath $stage -Recurse -Force
    Set-RestrictedAcl $out
    Write-Host "Backup written: $out (contains secrets, store it safely)"
  } catch {
    Write-Host "Backup failed: $($_.Exception.Message)" -ForegroundColor Red
    if ($restart) { Invoke-Start }
    exit 1
  }
  if ($restart) { Invoke-Start }
}

function Invoke-Restore {
  Require-Admin 'restore'
  $archive = $Arg1
  if (-not $archive -or -not (Test-Path -LiteralPath $archive)) {
    Write-Host 'Usage: eyeofhorusctl.ps1 restore <backup.zip> [-Yes]' -ForegroundColor Red
    exit 2
  }
  # Validate before touching anything: expected entries only, no absolute
  # or parent-traversing paths.
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [System.IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $archive).Path)
  try {
    $names = @($zip.Entries | ForEach-Object { $_.FullName -replace '\\', '/' })
  } finally { $zip.Dispose() }
  foreach ($name in $names) {
    if ($name.StartsWith('/') -or $name -match '(^|/)\.\.(/|$)' -or $name -match '^[A-Za-z]:') {
      Write-Host 'Refusing backup with absolute/traversing paths.' -ForegroundColor Red
      exit 1
    }
  }
  if ($names -notcontains 'manifest.txt') {
    Write-Host 'Backup has no manifest.txt; refusing.' -ForegroundColor Red; exit 1
  }
  if (-not ($names | Where-Object { $_ -like 'postgres/base/*' })) {
    Write-Host 'Backup has no postgres cluster; refusing.' -ForegroundColor Red; exit 1
  }
  if ($names -notcontains 'config/eyeofhorus.env') {
    Write-Host 'Backup has no config; refusing.' -ForegroundColor Red; exit 1
  }
  $extract = Join-Path $DataRoot ('.restore-' + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force -Path $extract | Out-Null
  try {
    Expand-Archive -LiteralPath $archive -DestinationPath $extract -Force
    $manifest = Get-Content -LiteralPath (Join-Path $extract 'manifest.txt')
    if ($manifest -notcontains 'format=1') {
      Write-Host 'Unsupported backup format; refusing.' -ForegroundColor Red
      exit 1
    }
    Write-Host 'Backup manifest:'
    $manifest | ForEach-Object { Write-Host "  $_" }
    if (-not $Yes) {
      $ans = Read-Host 'This replaces current data+config. Type "restore" to continue'
      if ($ans -ne 'restore') { Write-Host 'Aborted.'; exit 1 }
    }
    $restart = Test-WasRunning
    Invoke-Stop
    $pre = Join-Path $DataRoot ('.pre-restore-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Force -Path $pre | Out-Null
    if (Test-Path -LiteralPath $PgData) {
      Move-Item -LiteralPath $PgData -Destination (Join-Path $pre 'postgres')
    }
    if (Test-Path -LiteralPath $ConfigFile) {
      Copy-Item -LiteralPath $ConfigFile -Destination (Join-Path $pre 'eyeofhorus.env')
    }
    Move-Item -LiteralPath (Join-Path $extract 'postgres') -Destination $PgData
    New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
    $tlsExtract = Join-Path $extract 'config\tls'
    if (Test-Path -LiteralPath $tlsExtract) {
      $tlsDest = Join-Path $ConfigDir 'tls'
      if (Test-Path -LiteralPath $tlsDest) { Remove-Item -LiteralPath $tlsDest -Recurse -Force }
      Copy-Item -LiteralPath $tlsExtract -Destination $tlsDest -Recurse
    }
    Copy-Item -LiteralPath (Join-Path $extract 'config\eyeofhorus.env') `
      -Destination $ConfigFile -Force
    Set-RestrictedAcl $PgData -Directory
    Set-RestrictedAcl $ConfigFile
    Write-Host "Restored data+config from $archive"
    Write-Host "Previous data kept at $pre (delete it once the restore is verified)."
    if ($restart) {
      Invoke-Start
      Write-Host 'Restore verified: services healthy.'
    } else {
      Write-Host 'Start with: eyeofhorusctl.ps1 start'
    }
  } finally {
    if (Test-Path -LiteralPath $extract) {
      Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}

function Invoke-Upgrade {
  $setupExe = $Arg1
  if (-not $setupExe -or -not (Test-Path -LiteralPath $setupExe)) {
    Write-Host 'Usage: eyeofhorusctl.ps1 upgrade <eyeofhorus-*-windows-x64-setup.exe>' -ForegroundColor Red
    Write-Host 'Download/extract the new release installer first; it upgrades in'
    Write-Host 'place and keeps data/config/secrets/ports. No admin is re-asked.'
    exit 2
  }
  Write-Host "Running $setupExe (approve the administrator prompt)..."
  $proc = Start-Process -FilePath $setupExe -Verb RunAs -Wait -PassThru
  if ($proc.ExitCode -ne 0) {
    Write-Host "Upgrade installer exited with code $($proc.ExitCode)." -ForegroundColor Red
    exit $proc.ExitCode
  }
  Write-Host "Upgrade complete. Web UI: $Scheme`://localhost:$AppPort"
  Show-SetupHint
}

function Invoke-Doctor {
  $script:doctorFail = $false
  function Check([string]$Label, [bool]$Ok) {
    if ($Ok) { Write-Host "OK    $Label" }
    else { Write-Host "FAIL  $Label"; $script:doctorFail = $true }
  }
  Check "bundled Node present ($NodeExe)" (Test-Path -LiteralPath $NodeExe)
  Check 'bundled PostgreSQL present' (Test-Path -LiteralPath $PgExe)
  Check 'app build present' (Test-Path -LiteralPath (Join-Path $InstallDir 'app\dist\server.cjs'))
  Check 'web UI build present' (Test-Path -LiteralPath (Join-Path $InstallDir 'app\dist\index.html'))
  Check "database cluster present ($PgData)" (Test-Path -LiteralPath (Join-Path $PgData 'base'))
  if (Test-Path -LiteralPath $ConfigFile) {
    Check "config present ($ConfigFile)" $true
    Check 'config has DATABASE_URL' ([bool](Get-ConfigValue 'DATABASE_URL'))
    Check 'config has JWT_SECRET' ([bool](Get-ConfigValue 'JWT_SECRET'))
    if (Get-ConfigValue 'ADMIN_PASSWORD') {
      Write-Host 'WARN  config contains an ADMIN_PASSWORD seed line; the installer'
      Write-Host '      removes these on re-run (first admin is created in the web UI)'
    }
  } else {
    Check "config present ($ConfigFile)" $false
  }
  if ($Scheme -eq 'https') {
    Check "TLS certificate present ($TlsCertFile)" (Test-Path -LiteralPath $TlsCertFile)
    Check 'TLS pin recorded for health checks' ([bool]$TlsPin)
  } else {
    Write-Host 'INFO  TLS disabled (plain HTTP; re-run setup without -NoTls for HTTPS)'
  }
  Check "PostgreSQL service running (127.0.0.1:$PgPort)" ((Get-ServiceState $PgService) -eq 'running')
  Check "app healthy on $Scheme`://localhost:$AppPort" (Test-HttpOk '/api/health')
  if (Test-HttpOk '/api/health') {
    $setup = Get-SetupRequired
    if ($setup -eq $true) {
      Write-Host 'INFO  first-run setup required: open the web UI to create the first admin'
    } elseif ($setup -eq $false) {
      Write-Host 'INFO  first-run setup complete'
    }
  }
  $versionFile = Join-Path $InstallDir 'VERSION'
  if (Test-Path -LiteralPath $versionFile) {
    Write-Host "INFO  $(Get-Content -LiteralPath $versionFile -TotalCount 1)"
  }
  if (-not $script:doctorFail) {
    Write-Host 'Doctor: all checks passed.'
  } else {
    Write-Host 'Doctor: problems found. Re-running the installer repairs program'
    Write-Host 'files/config without touching data.'
    exit 1
  }
}

switch ($Command.ToLower()) {
  'start'   { Invoke-Start }
  'stop'    { Invoke-Stop }
  'restart' { Invoke-Stop; Invoke-Start }
  'status'  { Invoke-Status }
  'health'  { Invoke-Health }
  'version' {
    $versionFile = Join-Path $InstallDir 'VERSION'
    if (Test-Path -LiteralPath $versionFile) { Get-Content -LiteralPath $versionFile }
    else { Write-Host 'version unknown' }
  }
  'logs'    { Invoke-Logs }
  'backup'  { Invoke-Backup }
  'restore' { Invoke-Restore }
  'upgrade' { Invoke-Upgrade }
  'doctor'  { Invoke-Doctor }
  default {
    Write-Host 'Usage: eyeofhorusctl.ps1 {start|stop|restart|status|health|version|logs [app|postgres|all] [lines] [-Follow]|backup [file]|restore <file> [-Yes]|upgrade <setup.exe>|doctor}'
    exit 2
  }
}
