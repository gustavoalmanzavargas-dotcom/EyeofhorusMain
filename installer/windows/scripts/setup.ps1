<#
.SYNOPSIS
  Cyverax Horus Shield first-run / upgrade setup, invoked by the NSIS installer
  (elevated). Idempotent: re-running keeps existing data and secrets.

  - Creates %ProgramData%\Cyverax Horus Shield\{config,data\postgres,logs} with ACLs
    restricted to Administrators, SYSTEM and the service account.
  - Generates per-install DB password + JWT secret (first run only) into
    config\eyeofhorus.env.
  - Creates the unprivileged local service account EyeofhorusSvc
    (PostgreSQL refuses to run as an administrator) and grants it the
    "Log on as a service" right.
  - Initialises the bundled PostgreSQL cluster (127.0.0.1:55432,
    scram-sha-256, localhost only) on first run.
  - Registers PostgreSQL (pg_ctl register) and the app (WinSW) as
    auto-start Windows services, starts them, waits for /api/health.
  - Console HTTPS by default: a self-signed certificate is generated
    on-host with the bundled Node (no openssl) into config\tls, so the
    web UI is https://<lan-ip>:3000 out of the box (browser warning
    expected for the self-signed cert; agents pin the cert). The cert
    persists across upgrade/repair. -NoTls serves plain HTTP instead
    (remembered on upgrade); -RegenTlsCert mints a fresh cert.
  - No admin account is asked for or seeded, and there is no install
    token: when setup finishes, the operator opens the web UI and
    creates the first administrator in the first-run setup screen
    (open only while no admin exists, then closed permanently).
    Whoever opens an unconfigured console first can claim that
    account, so setup must be completed immediately and the console
    must not be exposed publicly before then. Stale ADMIN_EMAIL /
    ADMIN_PASSWORD seed lines from an older installer are stripped.
  - Upgrade/repair keeps existing data, secrets and ports (the ports
    in the existing config win unless -AppPort/-PgPort are given).

  Exit code 0 on success, 1 on failure (details in logs\install.log).
#>
[CmdletBinding()]
param(
  [string]$InstallDir = (Split-Path -Parent $PSScriptRoot),
  [string]$DataRoot   = (Join-Path $env:ProgramData 'Cyverax Horus Shield'),
  [int]$AppPort = 3000,
  [int]$PgPort  = 55432,
  [switch]$NoTls,
  [switch]$RegenTlsCert
)
$ErrorActionPreference = 'Stop'

$ServiceUser  = 'EyeofhorusSvc'
$PgService    = 'EyeofhorusPostgres'
$AppService   = 'Cyverax Horus Shield'
$ConfigDir    = Join-Path $DataRoot 'config'
$ConfigFile   = Join-Path $ConfigDir 'eyeofhorus.env'
$PgData       = Join-Path $DataRoot 'data\postgres'
$LogDir       = Join-Path $DataRoot 'logs'
$InstallLog   = Join-Path $LogDir 'install.log'
$NodeExe      = Join-Path $InstallDir 'runtime\node\node.exe'
$PgBin        = Join-Path $InstallDir 'runtime\postgres\bin'
$WinSwExe     = Join-Path $InstallDir 'service\EyeofhorusService.exe'
$WinSwXml     = Join-Path $InstallDir 'service\EyeofhorusService.xml'
$TlsDir       = Join-Path $ConfigDir 'tls'
$TlsCertFile  = Join-Path $TlsDir 'cert.pem'
$TlsKeyFile   = Join-Path $TlsDir 'key.pem'
$script:Scheme = 'https'
$script:TlsPin = ''
$script:TlsFingerprint = ''

function Log([string]$Message) {
  $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
  Write-Host $line
  try { Add-Content -LiteralPath $InstallLog -Value $line -Encoding UTF8 } catch { }
}
function New-Secret([int]$Bytes = 36) {
  $buf = New-Object byte[] $Bytes
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
  [Convert]::ToBase64String($buf).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}
function New-AlnumSecret([int]$Length = 40) {
  $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
  $buf = New-Object byte[] $Length
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
  -join ($buf | ForEach-Object { $chars[$_ % $chars.Length] })
}
function Invoke-Native([string]$Exe, [string[]]$Arguments, [switch]$AllowFail) {
  $shown = @(); $redactNext = $false
  foreach ($a in $Arguments) {
    if ($redactNext -or $a -match '^(password|secret)=') { $shown += '<redacted>'; $redactNext = $false }
    else { $shown += $a; if ($a -in @('-P', '-Password')) { $redactNext = $true } }
  }
  Log ("run: {0} {1}" -f $Exe, ($shown -join ' '))
  & $Exe @Arguments 2>&1 | ForEach-Object { Log "  $_" }
  if (-not $AllowFail -and $LASTEXITCODE -ne 0) {
    throw "$Exe exited with code $LASTEXITCODE"
  }
  return $LASTEXITCODE
}
function Set-RestrictedAcl([string]$Path, [switch]$Directory) {
  # Administrators + SYSTEM full, service account modify; nothing inherited,
  # no access for ordinary users (config holds the DB password + JWT secret).
  $inherit = if ($Directory) { '(OI)(CI)' } else { '' }
  & icacls.exe $Path /inheritance:r `
    /grant:r "BUILTIN\Administrators:${inherit}F" `
    /grant:r "NT AUTHORITY\SYSTEM:${inherit}F" `
    /grant:r "${env:COMPUTERNAME}\${ServiceUser}:${inherit}M" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path" }
}
function Grant-LogOnAsService([string]$Account) {
  # LsaAddAccountRights(SeServiceLogonRight) - no external tools needed.
  if (-not ('Eyeofhorus.Lsa' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace Cyverax Horus Shield {
  public static class Lsa {
    [StructLayout(LayoutKind.Sequential)]
    struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    struct LSA_OBJECT_ATTRIBUTES {
      public int Length; public IntPtr RootDirectory; public IntPtr ObjectName;
      public int Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService;
    }
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint LsaOpenPolicy(IntPtr systemName, ref LSA_OBJECT_ATTRIBUTES attrs, uint access, out IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint LsaAddAccountRights(IntPtr handle, IntPtr sid, LSA_UNICODE_STRING[] rights, uint count);
    [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr handle);
    [DllImport("advapi32.dll")] static extern uint LsaNtStatusToWinError(uint status);
    public static void Grant(string sidString, string right) {
      var sid = new System.Security.Principal.SecurityIdentifier(sidString);
      var sidBytes = new byte[sid.BinaryLength];
      sid.GetBinaryForm(sidBytes, 0);
      var sidPtr = Marshal.AllocHGlobal(sidBytes.Length);
      var attrs = new LSA_OBJECT_ATTRIBUTES();
      attrs.Length = Marshal.SizeOf(attrs);
      IntPtr policy;
      try {
        Marshal.Copy(sidBytes, 0, sidPtr, sidBytes.Length);
        uint status = LsaOpenPolicy(IntPtr.Zero, ref attrs, 0x00000810, out policy); // LOOKUP_NAMES|CREATE_ACCOUNT
        if (status != 0) throw new Exception("LsaOpenPolicy failed: " + LsaNtStatusToWinError(status));
        try {
          var rights = new LSA_UNICODE_STRING[1];
          rights[0].Buffer = Marshal.StringToHGlobalUni(right);
          rights[0].Length = (ushort)(right.Length * 2);
          rights[0].MaximumLength = (ushort)((right.Length + 1) * 2);
          status = LsaAddAccountRights(policy, sidPtr, rights, 1);
          Marshal.FreeHGlobal(rights[0].Buffer);
          if (status != 0) throw new Exception("LsaAddAccountRights failed: " + LsaNtStatusToWinError(status));
        } finally { LsaClose(policy); }
      } finally { Marshal.FreeHGlobal(sidPtr); }
    }
  }
}
'@
  }
  $sid = (New-Object System.Security.Principal.NTAccount($Account)).Translate(
    [System.Security.Principal.SecurityIdentifier]).Value
  [Eyeofhorus.Lsa]::Grant($sid, 'SeServiceLogonRight')
}
function Invoke-ConsoleGet([string]$Path) {
  # Pin-verified loopback probe via the bundled Node (console-get.js).
  $probe = Join-Path $InstallDir 'scripts\console-get.js'
  $trustFile = $TlsCertFile
  $rootCa = Join-Path $ConfigDir 'ca\root-ca.pem'
  if (-not $script:TlsPin -and (Test-Path $rootCa)) { $trustFile = $rootCa }
  $out = & $NodeExe $probe $AppPort $script:Scheme $script:TlsPin $trustFile $Path 2>$null
  if ($LASTEXITCODE -ne 0) { return $null }
  return ($out -join "`n")
}
function Wait-Health([int]$TimeoutSec = 120) {
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  while ((Get-Date) -lt $deadline) {
    if ($null -ne (Invoke-ConsoleGet '/api/health')) { return $true }
    Start-Sleep -Seconds 2
  }
  return $false
}
function Stop-ServiceIfExists([string]$Name) {
  $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status -ne 'Stopped') {
    Log "Stopping service $Name"
    Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
    try { $svc.WaitForStatus('Stopped', '00:01:00') } catch { }
  }
}

function Get-ConfigValue([string]$Key) {
  if (-not (Test-Path -LiteralPath $ConfigFile)) { return $null }
  $m = Select-String -LiteralPath $ConfigFile -Pattern "^$Key=(.*)$" |
    Select-Object -First 1
  if ($m) { return $m.Matches[0].Groups[1].Value }
  return $null
}
function Set-ConfigValue([string]$Key, [string]$Value) {
  $kept = @()
  if (Test-Path -LiteralPath $ConfigFile) {
    $kept = @(Get-Content -LiteralPath $ConfigFile |
      Where-Object { $_ -notmatch "^$Key=" })
  }
  Set-Content -LiteralPath $ConfigFile -Value ($kept + @("$Key=$Value")) -Encoding ASCII
  Set-RestrictedAcl $ConfigFile
}
function Get-SetupRequired {
  $body = Invoke-ConsoleGet '/api/auth/setup-status'
  if ($null -eq $body) { return $null }
  try { return [bool](ConvertFrom-Json $body).setupRequired } catch { return $null }
}
function Remove-ConfigValue([string]$Key) {
  if (-not (Test-Path -LiteralPath $ConfigFile)) { return }
  $kept = @(Get-Content -LiteralPath $ConfigFile |
    Where-Object { $_ -notmatch "^$Key=" })
  Set-Content -LiteralPath $ConfigFile -Value $kept -Encoding ASCII
  Set-RestrictedAcl $ConfigFile
}

try {
  foreach ($p in @($NodeExe, (Join-Path $PgBin 'postgres.exe'),
                   (Join-Path $PgBin 'initdb.exe'), $WinSwExe)) {
    if (-not (Test-Path -LiteralPath $p)) { throw "Bundle is incomplete: missing $p" }
  }
  New-Item -ItemType Directory -Force -Path $ConfigDir, $LogDir,
    (Join-Path $DataRoot 'data') | Out-Null
  # Upgrade/repair keeps the existing ports unless explicitly overridden,
  # so config, PostgreSQL and eyeofhorusctl.ps1 never disagree.
  if (Test-Path -LiteralPath $ConfigFile) {
    if (-not $PSBoundParameters.ContainsKey('AppPort')) {
      $existingPort = Get-ConfigValue 'PORT'
      if ($existingPort -match '^\d+$') { $AppPort = [int]$existingPort }
    }
    if (-not $PSBoundParameters.ContainsKey('PgPort')) {
      $existingUrl = Get-ConfigValue 'DATABASE_URL'
      if ($existingUrl -match '@127\.0\.0\.1:(\d+)/') { $PgPort = [int]$Matches[1] }
    }
  }
  if ($AppPort -eq $PgPort) { throw '-AppPort and -PgPort must differ.' }
  Log "Cyverax Horus Shield setup: install=$InstallDir data=$DataRoot appPort=$AppPort pgPort=$PgPort"

  # --- Service account -------------------------------------------------------
  # Password is reset on every install run and only ever handed to the SCM
  # (service registration); it is not stored in any file.
  $svcPassword = New-AlnumSecret 40
  $existing = Get-LocalUser -Name $ServiceUser -ErrorAction SilentlyContinue
  $secure = ConvertTo-SecureString $svcPassword -AsPlainText -Force
  if ($existing) {
    Set-LocalUser -Name $ServiceUser -Password $secure -PasswordNeverExpires $true `
      -UserMayChangePassword $false -Description 'Cyverax Horus Shield service account'
    Enable-LocalUser -Name $ServiceUser
    Log "Reset password for existing service account $ServiceUser"
  } else {
    New-LocalUser -Name $ServiceUser -Password $secure -PasswordNeverExpires `
      -UserMayNotChangePassword -AccountNeverExpires `
      -Description 'Cyverax Horus Shield service account' | Out-Null
    Log "Created service account $ServiceUser"
  }
  # Hide from the sign-in screen.
  $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
  New-Item -Path $winlogon -Force | Out-Null
  New-ItemProperty -Path $winlogon -Name $ServiceUser -Value 0 -PropertyType DWord -Force | Out-Null
  Grant-LogOnAsService "$env:COMPUTERNAME\$ServiceUser"
  Log "Granted SeServiceLogonRight to $ServiceUser"

  Set-RestrictedAcl $DataRoot -Directory
  Set-RestrictedAcl $ConfigDir -Directory
  Set-RestrictedAcl $LogDir -Directory
  Set-RestrictedAcl (Join-Path $DataRoot 'data') -Directory

  # --- Config + secrets (generated once, kept + repaired on upgrade) -------
  $freshCluster = -not (Test-Path -LiteralPath (Join-Path $PgData 'base'))
  $dbPassword = $null
  if (Test-Path -LiteralPath $ConfigFile) {
    Log "Keeping existing config/secrets in $ConfigFile"
    # The installer never seeds an admin: drop stale seed lines left by an
    # older installer. An existing admin lives in the database and is
    # unaffected; with no admin yet, web UI first-run setup creates it.
    $raw = @(Get-Content -LiteralPath $ConfigFile)
    $kept = @($raw | Where-Object { $_ -notmatch '^ADMIN_(EMAIL|PASSWORD)=' })
    if ($kept.Count -ne $raw.Count) {
      Set-Content -LiteralPath $ConfigFile -Value $kept -Encoding ASCII
      Log 'Removed stale ADMIN_EMAIL/ADMIN_PASSWORD seed lines from config'
    }
    Set-RestrictedAcl $ConfigFile
    # Repair missing keys without touching operator values.
    if (-not (Get-ConfigValue 'NODE_ENV')) { Set-ConfigValue 'NODE_ENV' 'production' }
    if (-not (Get-ConfigValue 'JWT_SECRET')) {
      Set-ConfigValue 'JWT_SECRET' (New-Secret 48)
      Log 'Repaired config: generated missing JWT_SECRET'
    }
    $url = Get-ConfigValue 'DATABASE_URL'
    if (-not $url) {
      if (-not $freshCluster) {
        throw "Config has no DATABASE_URL but a database cluster exists in $PgData. The database password cannot be recovered from the cluster; restore eyeofhorus.env from a backup (eyeofhorusctl.ps1 restore) and re-run."
      }
      $dbPassword = New-AlnumSecret 32
      Set-ConfigValue 'DATABASE_URL' "postgres://eyeofhorus:$dbPassword@127.0.0.1:$PgPort/eyeofhorus"
      Log 'Repaired config: generated DATABASE_URL for a fresh cluster'
    } else {
      if ($url -match '^postgres://eyeofhorus:([^@]+)@') { $dbPassword = $Matches[1] }
      # Keep DATABASE_URL's port in step with an explicit -PgPort change.
      if ($url -match '@127\.0\.0\.1:(\d+)/' -and [int]$Matches[1] -ne $PgPort) {
        Set-ConfigValue 'DATABASE_URL' ($url -replace '@127\.0\.0\.1:\d+/', "@127.0.0.1:$PgPort/")
        Log "Updated DATABASE_URL port to $PgPort"
      }
    }
    if ((Get-ConfigValue 'PORT') -ne "$AppPort") { Set-ConfigValue 'PORT' "$AppPort" }
  } else {
    if (-not $freshCluster) {
      throw "No config file, but a database cluster exists in $PgData. Refusing to invent new secrets that would not match the existing database. Restore eyeofhorus.env from a backup, or uninstall removing data and install fresh."
    }
    $dbPassword = New-AlnumSecret 32
    $lines = @(
      'NODE_ENV=production'
      "PORT=$AppPort"
      "DATABASE_URL=postgres://eyeofhorus:$dbPassword@127.0.0.1:$PgPort/eyeofhorus"
      "JWT_SECRET=$(New-Secret 48)"
    )
    Set-Content -LiteralPath $ConfigFile -Value $lines -Encoding ASCII
    Log "Generated per-install DB password + JWT secret in $ConfigFile"
    Set-RestrictedAcl $ConfigFile
  }
  if (-not $dbPassword) { $dbPassword = New-AlnumSecret 32 }

  # --- Console TLS + own Certificate Authority (phase 33) -------------
  # The console generates its own internal CA on first boot in
  # <config>\ca and issues the console TLS certificate from it.
  # Respect a previous -NoTls choice (marker in config); pre-HTTPS
  # installs upgrade to HTTPS. Cert/key persist in config\tls.
  $wantTls = -not $NoTls
  if (-not $PSBoundParameters.ContainsKey('NoTls') -and
      (Get-ConfigValue 'EYEOFHORUS_TLS_DISABLED') -eq '1') { $wantTls = $false }
  if ($RegenTlsCert) { $wantTls = $true }
  $CaDir = Join-Path $ConfigDir 'ca'
  New-Item -ItemType Directory -Force -Path $CaDir | Out-Null
  Set-RestrictedAcl $CaDir -Directory
  Set-ConfigValue 'EYEOFHORUS_CA_DIR' $CaDir
  if ($wantTls) {
    $script:Scheme = 'https'
    New-Item -ItemType Directory -Force -Path $TlsDir | Out-Null
    Set-RestrictedAcl $TlsDir -Directory
    if ($RegenTlsCert) {
      Remove-Item -LiteralPath $TlsCertFile, $TlsKeyFile -Force -ErrorAction SilentlyContinue
      Log "Console TLS certificate will be re-issued from the internal CA on start."
    }
    Set-ConfigValue 'EYEOFHORUS_TLS_CERT' $TlsCertFile
    Set-ConfigValue 'EYEOFHORUS_TLS_KEY' $TlsKeyFile
    Remove-ConfigValue 'EYEOFHORUS_TLS_PIN'
    Remove-ConfigValue 'EYEOFHORUS_TLS_DISABLED'
    Log "Console HTTPS enabled: certificate issued by the Cyverax Horus Shield internal CA ($CaDir)"
  } else {
    $script:Scheme = 'http'
    Remove-ConfigValue 'EYEOFHORUS_TLS_CERT'
    Remove-ConfigValue 'EYEOFHORUS_TLS_KEY'
    Remove-ConfigValue 'EYEOFHORUS_TLS_PIN'
    Set-ConfigValue 'EYEOFHORUS_TLS_DISABLED' '1'
    Log 'TLS disabled (-NoTls): console will serve plain HTTP.'
  }

  # --- PostgreSQL cluster ------------------------------------------------------
  if ($freshCluster) {
    Log "Initialising bundled PostgreSQL cluster in $PgData"
    New-Item -ItemType Directory -Force -Path $PgData | Out-Null
    Set-RestrictedAcl $PgData -Directory
    $pwFile = Join-Path $ConfigDir '.initdb-pw'
    [IO.File]::WriteAllText($pwFile, $dbPassword)
    Set-RestrictedAcl $pwFile
    # initdb/postgres must run as the unprivileged service account.
    $cred = New-Object System.Management.Automation.PSCredential(
      "$env:COMPUTERNAME\$ServiceUser", $secure)
    $initLog = Join-Path $LogDir 'initdb.log'
    $cmd = 'set "TEMP={4}" && set "TMP={4}" && "{0}" -D "{1}" -U eyeofhorus --auth-host=scram-sha-256 --auth-local=trust --pwfile="{2}" -E UTF8 --locale=C > "{3}" 2>&1' -f `
      (Join-Path $PgBin 'initdb.exe'), $PgData, $pwFile, $initLog, $LogDir
    $proc = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" `
      -ArgumentList '/c', $cmd -Credential $cred -WindowStyle Hidden `
      -WorkingDirectory $DataRoot -Wait -PassThru
    Remove-Item -LiteralPath $pwFile -Force -ErrorAction SilentlyContinue
    if ($proc.ExitCode -ne 0) {
      throw "initdb failed (exit $($proc.ExitCode)); see $initLog"
    }
    $conf = @"

# --- Cyverax Horus Shield bundled PostgreSQL (localhost only) ---
port = $PgPort
listen_addresses = '127.0.0.1'
logging_collector = on
log_directory = '$($LogDir -replace '\\','/')'
log_filename = 'postgresql.log'
log_truncate_on_rotation = on
log_rotation_age = 1d
log_rotation_size = 10MB
"@
    Add-Content -LiteralPath (Join-Path $PgData 'postgresql.conf') -Value $conf -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $PgData 'pg_hba.conf') -Encoding ASCII -Value @(
      '# Cyverax Horus Shield bundled PostgreSQL: localhost only, password auth over TCP.'
      'host    all             all             127.0.0.1/32            scram-sha-256'
      'host    all             all             ::1/128                 scram-sha-256'
    )
    Log 'PostgreSQL cluster initialised'
  } else {
    Log "Keeping existing PostgreSQL data in $PgData"
    # Repair managed settings (e.g. after an explicit -PgPort change);
    # operator lines are kept, stale managed values replaced.
    $pgConf = Join-Path $PgData 'postgresql.conf'
    if (Test-Path -LiteralPath $pgConf) {
      $keptConf = @(Get-Content -LiteralPath $pgConf | Where-Object {
        $_ -notmatch '^(port|listen_addresses)\s*=' -and
        $_ -notmatch '^# --- Cyverax Horus Shield bundled PostgreSQL'
      })
      Set-Content -LiteralPath $pgConf -Encoding ASCII -Value ($keptConf + @(
        ''
        '# --- Cyverax Horus Shield bundled PostgreSQL (localhost only) ---'
        "port = $PgPort"
        "listen_addresses = '127.0.0.1'"
      ))
    }
    $pgHba = Join-Path $PgData 'pg_hba.conf'
    if (Test-Path -LiteralPath $pgHba) {
      $hba = Get-Content -LiteralPath $pgHba -Raw
      if ($hba -notmatch '127\.0\.0\.1/32') {
        Add-Content -LiteralPath $pgHba -Encoding ASCII `
          -Value 'host    all             all             127.0.0.1/32            scram-sha-256'
      }
      if ($hba -notmatch '::1/128') {
        Add-Content -LiteralPath $pgHba -Encoding ASCII `
          -Value 'host    all             all             ::1/128                 scram-sha-256'
      }
    }
  }

  # --- Services ----------------------------------------------------------------
  Stop-ServiceIfExists $AppService
  Stop-ServiceIfExists $PgService

  # PostgreSQL via pg_ctl register (auto-start, service account).
  if (Get-Service -Name $PgService -ErrorAction SilentlyContinue) {
    Invoke-Native (Join-Path $PgBin 'pg_ctl.exe') @('unregister', '-N', $PgService) -AllowFail | Out-Null
    Start-Sleep -Seconds 2
  }
  Invoke-Native (Join-Path $PgBin 'pg_ctl.exe') @(
    'register', '-N', $PgService, '-D', $PgData, '-S', 'auto',
    '-U', "$env:COMPUTERNAME\$ServiceUser", '-P', $svcPassword) | Out-Null
  & sc.exe description $PgService 'Cyverax Horus Shield bundled PostgreSQL (127.0.0.1 only)' | Out-Null
  & sc.exe failure $PgService reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
  Log "Registered service $PgService (auto-start)"

  # App via WinSW. No secrets in the XML: run-app.ps1 reads the
  # ACL-restricted config file; the account password is set via sc.exe.
  $xml = @"
<service>
  <id>$AppService</id>
  <name>Cyverax Horus Shield</name>
  <description>Cyverax Horus Shield console ($script:Scheme`://localhost:$AppPort)</description>
  <executable>$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe</executable>
  <arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$InstallDir\scripts\run-app.ps1"</arguments>
  <workingdirectory>$InstallDir\app</workingdirectory>
  <depend>$PgService</depend>
  <startmode>Automatic</startmode>
  <onfailure action="restart" delay="5 sec"/>
  <onfailure action="restart" delay="10 sec"/>
  <onfailure action="restart" delay="30 sec"/>
  <resetfailure>1 day</resetfailure>
  <logpath>$LogDir</logpath>
  <log mode="roll-by-size">
    <sizeThreshold>10240</sizeThreshold>
    <keepFiles>4</keepFiles>
  </log>
  <stoptimeout>30 sec</stoptimeout>
  <stopparentprocessfirst>false</stopparentprocessfirst>
</service>
"@
  Set-Content -LiteralPath $WinSwXml -Value $xml -Encoding UTF8
  if (Get-Service -Name $AppService -ErrorAction SilentlyContinue) {
    Invoke-Native $WinSwExe @('uninstall') -AllowFail | Out-Null
    Start-Sleep -Seconds 2
  }
  Invoke-Native $WinSwExe @('install') | Out-Null
  & sc.exe config $AppService obj= "$env:COMPUTERNAME\$ServiceUser" password= $svcPassword | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "sc.exe config $AppService failed ($LASTEXITCODE)" }
  Log "Registered service $AppService (auto-start, depends on $PgService)"
  $svcPassword = $null

  # --- Start PostgreSQL, ensure app database, start app ------------------------
  Log "Starting $PgService"
  Start-Service -Name $PgService
  (Get-Service -Name $PgService).WaitForStatus('Running', '00:01:00')
  Invoke-Native $NodeExe @((Join-Path $InstallDir 'scripts\ensure-db.js'), $ConfigFile,
    (Join-Path $InstallDir 'app')) | Out-Null

  Log "Starting $AppService"
  Start-Service -Name $AppService
  if (-not (Wait-Health 120)) {
    throw "Cyverax Horus Shield did not become healthy on $script:Scheme`://127.0.0.1:$AppPort/api/health within 120s; see $LogDir\app.log"
  }
  Log 'Cyverax Horus Shield is healthy'

  $setupRequired = Get-SetupRequired
  $lanIp = $null
  try {
    $lanIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
      Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } |
      Select-Object -First 1).IPAddress
  } catch { }
  if ($lanIp) { Log "Setup complete. Web UI: $script:Scheme`://$lanIp`:$AppPort" }
  Log "Setup complete. Web UI: $script:Scheme`://localhost:$AppPort"
  if ($script:Scheme -eq 'https') {
    Log "The certificate is self-signed, so your browser will warn on first open -- that is expected."
    Log "Verify the SHA-256 fingerprint matches: $script:TlsFingerprint"
  }
  if ($setupRequired -eq $true) {
    Log 'Next: open the web UI and create the first administrator account there (email + password, click create).'
    Log 'Do this now: whoever opens the unconfigured console first can claim that account, so do not expose it publicly before setup is complete.'
  } elseif ($setupRequired -eq $false) {
    Log 'Sign in with your existing administrator account (first-run setup is closed; the account was kept).'
  } else {
    Log 'Open the web UI; if no administrator exists yet it shows first-run setup to create the first account. Complete that immediately and do not expose the console publicly before setup.'
  }
  exit 0
} catch {
  Log "ERROR: $($_.Exception.Message)"
  Write-Host "Cyverax Horus Shield setup failed: $($_.Exception.Message)" -ForegroundColor Red
  exit 1
}
