// Windows agent installer (phase 55): the PowerShell installer the
// console serves at /api/agent-installer.ps1 plus the personalized
// double-click launcher (.cmd) served at /api/agent-installer.cmd and
// by the client binding download. The user never opens PowerShell:
// download EyeofhorusAgentSetup.cmd, double-click, approve UAC.
// Extracted from agentChannel so masterLicensing can serve the same
// launcher without a circular import.
//
// Phase 55 fixes: TLS protocol set before ANY download; console
// downloads verify chain-to-embedded-root (CA-issued) or the exact
// LEAF fingerprint (legacy self-signed) -- never leaf-vs-root, which
// aborted every own-CA enrollment; every download lands in a unique
// .partial file, is size/hash verified, then renamed (a failed
// download can never execute a stale script); the service runs under
// the pinned WinSW wrapper (node.exe is not SCM-aware, so the old
// sc.exe service never really started); ClamAV + YARA auto-configure
// (winget with exit-code checks, PATH refresh, known-path verify,
// pinned ClamAV MSI fallback, freshclam via agent update-signatures)
// and the result is reported plainly -- degraded is never "protected".
import crypto from 'crypto';
import { agentTlsPin } from './tls';

export function installerPs1(): string {
  const pin = agentTlsPin();
  const embeddedPin = pin?.pinSha256 || '';
  const embeddedFingerprint = (pin?.fingerprint256 || '').replace(/:/g, '');
  const embeddedRootPem = pin?.caIssued ? pin.certPem : '';
  return `# Cyverax Horus Shield agent installer for Windows.
# Installs the real endpoint daemon as the EyeOfHorusAgent Windows service
# (WinSW wrapper), enrolls it, and auto-configures ClamAV/YARA signatures.
# Normally run for you by EyeofhorusAgentSetup.cmd (double-click); you do
# not need to open PowerShell yourself.
# NOTE: built/inspected on Linux; not yet live-tested on real Windows.
# Tamper lock: local uninstall/stop refused without console unlock token.
Param(
    [string]$Server = "http://localhost:3000",
    [string]$RegistrationKey = "",
    [string]$TlsPin = "",
    [string]$InstanceId = "",
    [string]$LicenseId = ""
)
$ErrorActionPreference = "Stop"
# TLS 1.2+ BEFORE any download (old Windows PowerShell defaults below
# TLS 1.2 fail against nodejs.org / github.com / the console).
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13 }
catch { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }
$Server = $Server.TrimEnd('/')
if (-not $RegistrationKey) { throw "RegistrationKey is required" }
if (-not $InstanceId) { $InstanceId = "$env:EOH_INSTANCE_ID" }
if (-not $LicenseId) { $LicenseId = "$env:EOH_LICENSE_ID" }
# Console TLS trust (embedded by the console; -TlsPin / EOH_TLS_PIN
# override). CA-issued console: the embedded certificate is the root
# CA -- downloads verify the chain to that root and the agent pins
# the root. Legacy self-signed: leaf fingerprint/pin.
$EmbeddedTlsPin = "${embeddedPin}"
$EmbeddedTlsFingerprint = "${embeddedFingerprint}"
$EmbeddedRootCaPem = @'
${embeddedRootPem}'@
$TlsPinValue = if ($TlsPin) { $TlsPin } elseif ($env:EOH_TLS_PIN) { $env:EOH_TLS_PIN } else { $EmbeddedTlsPin }
$TlsFingerprint = if ($TlsPinValue -match '^[0-9a-fA-F]{64}$') { $TlsPinValue.ToUpper() } elseif ($TlsPinValue -eq $EmbeddedTlsPin) { $EmbeddedTlsFingerprint } else { "" }
if ($TlsPinValue -and $Server -notmatch '^https://') { throw "A TLS pin is set but -Server is not https; refusing plaintext downgrade" }
if ($TlsPinValue -and -not $TlsFingerprint) { throw "TlsPin must be the console cert SHA-256 fingerprint (64 hex) or the pin embedded by the console" }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Administrator rights are required. Double-click EyeofhorusAgentSetup.cmd and approve the admin (UAC) prompt." }
$installDir = "$env:ProgramFiles\\EyeOfHorusAgent"
$configDir = "$env:ProgramData\\EyeOfHorusAgent"
New-Item -ItemType Directory -Force -Path "$installDir\\yara", "$configDir\\state", "$configDir\\logs" | Out-Null

# Fail-closed download: unique .partial file, non-empty check, SHA-256
# check when the server sends X-Content-SHA256 (or an expected hash is
# passed), rename into place only after verification. A failed or
# partial download never overwrites a live file and never executes.
function Download-EohFile {
    param([string]$Uri, [string]$Dest, [hashtable]$Headers = @{}, [string]$ExpectedSha256 = "")
    $partial = "$Dest.partial-$PID-$([guid]::NewGuid().ToString('N'))"
    try {
        $resp = Invoke-WebRequest -UseBasicParsing -Uri $Uri -Headers $Headers -OutFile $partial -PassThru
        if (-not (Test-Path $partial) -or (Get-Item $partial).Length -eq 0) { throw "downloaded file is empty: $Uri" }
        $expected = $ExpectedSha256
        if (-not $expected -and $resp -and $resp.Headers) {
            $h = $resp.Headers['X-Content-SHA256']
            if ($h) { $expected = (@($h) | Select-Object -First 1) }
        }
        if ($expected) {
            $actual = (Get-FileHash -Algorithm SHA256 $partial).Hash.ToLower()
            if ($actual -ne $expected.ToLower()) { throw "SHA-256 mismatch for $Uri (expected $expected, got $actual); refusing to use it" }
        }
        Move-Item -Force $partial $Dest
    } catch {
        Remove-Item -Force -ErrorAction SilentlyContinue $partial
        throw
    }
}
function Refresh-EohPath {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = (@($machine, $user) | Where-Object { $_ }) -join ';'
}
function Find-EohBinary {
    param([string]$Name, [string[]]$Candidates = @())
    $cmd = (Get-Command $Name -ErrorAction SilentlyContinue).Source
    if ($cmd -and (Test-Path $cmd)) { return $cmd }
    foreach ($c in $Candidates) { if ($c -and (Test-Path $c)) { return $c } }
    return ""
}
function Install-EohWinget {
    param([string]$Id)
    $winget = (Get-Command winget -ErrorAction SilentlyContinue).Source
    if (-not $winget) { Write-Warning "winget is not available on this machine; cannot auto-install $Id."; return $false }
    Write-Host "[+] Installing $Id via winget"
    & $winget install --id $Id -e --silent --accept-package-agreements --accept-source-agreements
    $code = $LASTEXITCODE
    Refresh-EohPath
    if ($code -ne 0) { Write-Warning "winget install $Id exited with code $code (verifying the binary directly next)." }
    return ($code -eq 0)
}

# Self-contained runtime: prefer a previously bundled runtime, then a
# system Node >= 18; otherwise download the pinned Node.js runtime from
# nodejs.org, verify its SHA-256 (official SHASUMS256.txt value pinned
# here), and install it under $installDir\\runtime.
$node = "$installDir\\runtime\\node\\node.exe"
if (-not (Test-Path $node)) {
    $sysNode = (Get-Command node -ErrorAction SilentlyContinue).Source
    if ($sysNode -and [int](& $sysNode -p "process.versions.node.split('.')[0]") -ge 18) {
        $node = $sysNode
    } else {
        $nodeVersion = "24.22.1"
        $nodeSha = "d2046d28c2c3dcd211ac5145c0bf30e2047ef9dfb306693c8c6e2eccd8b95fa5"
        Write-Host "[+] No Node.js >= 18 found; downloading pinned Node $nodeVersion (win-x64) runtime"
        $nodeZip = Join-Path $env:TEMP "node-v$nodeVersion-win-x64-$PID.zip"
        Download-EohFile -Uri "https://nodejs.org/dist/v$nodeVersion/node-v$nodeVersion-win-x64.zip" -Dest $nodeZip -ExpectedSha256 $nodeSha
        $nodeExtract = Join-Path $env:TEMP "eyeofhorus-node-extract-$PID"
        Expand-Archive -Force -Path $nodeZip -DestinationPath $nodeExtract
        New-Item -ItemType Directory -Force -Path "$installDir\\runtime\\node" | Out-Null
        Copy-Item "$nodeExtract\\node-v$nodeVersion-win-x64\\node.exe" "$installDir\\runtime\\node\\node.exe" -Force
        Copy-Item "$nodeExtract\\node-v$nodeVersion-win-x64\\LICENSE" "$installDir\\runtime\\node\\LICENSE" -Force
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $nodeExtract, $nodeZip
        $node = "$installDir\\runtime\\node\\node.exe"
        Write-Host "[+] Bundled Node runtime installed: $(& $node --version) at $node"
    }
}
if (-not (Test-Path $node)) { throw "Node.js runtime unavailable; install Node.js >= 18 from https://nodejs.org and re-run" }

Write-Host "[+] Downloading agent daemon from $Server"
$caCertFile = ""
if ($EmbeddedRootCaPem -match 'BEGIN CERTIFICATE') {
    $caCertFile = "$configDir\\root-ca.pem"
    Set-Content -Path $caCertFile -Value $EmbeddedRootCaPem -Encoding ASCII
    # Verify the console chain terminates at the embedded root CA
    # (signature chain built with the root as the only extra store;
    # the final element must be that exact root). No global bypass.
    $script:EohRootCaPem = $EmbeddedRootCaPem
    $script:EohRootFingerprint = $EmbeddedTlsFingerprint
    [Net.ServicePointManager]::ServerCertificateValidationCallback = {
        param($sender, $cert, $chain, $errors)
        try {
            $rootBytes = [Convert]::FromBase64String(($script:EohRootCaPem -replace '-----[^-]+-----','' -replace '\\s',''))
            $rootCert = New-Object Security.Cryptography.X509Certificates.X509Certificate2(,$rootBytes)
            $leaf = New-Object Security.Cryptography.X509Certificates.X509Certificate2(,$cert.RawData)
            $policy = New-Object Security.Cryptography.X509Certificates.X509Chain
            $policy.ChainPolicy.RevocationMode = 'NoCheck'
            $policy.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
            [void]$policy.ChainPolicy.ExtraStore.Add($rootCert)
            if (-not $policy.Build($leaf)) { return $false }
            $top = $policy.ChainElements[$policy.ChainElements.Count - 1].Certificate
            $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($top.RawData)
            return (([BitConverter]::ToString($hash)) -replace '-', '') -eq $script:EohRootFingerprint
        } catch { return $false }
    }
} elseif ($TlsFingerprint) {
    # Legacy self-signed console: the embedded fingerprint IS the leaf.
    $script:EohTlsFingerprint = $TlsFingerprint
    [Net.ServicePointManager]::ServerCertificateValidationCallback = {
        param($sender, $cert, $chain, $errors)
        $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($cert.RawData)
        (([BitConverter]::ToString($hash)) -replace '-', '') -eq $script:EohTlsFingerprint
    }
}
try {
    $keyHeader = @{ "x-agent-key" = $RegistrationKey }
    Download-EohFile -Uri "$Server/api/agent-bundle/eyeofhorus-agent.mjs" -Dest "$installDir\\eyeofhorus-agent.mjs" -Headers $keyHeader
    Download-EohFile -Uri "$Server/api/agent-bundle/yara/eyeofhorus.yar" -Dest "$installDir\\yara\\eyeofhorus.yar" -Headers $keyHeader
    # Native scan sidecar (Rust): optional accelerator, JS fallback.
    try {
        New-Item -ItemType Directory -Force -Path "$installDir\\native" | Out-Null
        Download-EohFile -Uri "$Server/api/agent-bundle/native/windows-x64/horus-scan.exe" -Dest "$installDir\\native\\horus-scan.exe" -Headers $keyHeader
        Write-Host "[+] Native scan sidecar installed (windows-x64)"
    } catch { Write-Warning "No native scan sidecar in console bundle; agent will use the JS scanner." }
    # Tray icon (user session, status only; cannot stop/uninstall the agent):
    # Horus logo at all times, registered under HKLM Run for every logon.
    try {
        Download-EohFile -Uri "$Server/api/agent-bundle/packaging/eyeofhorus-tray.ps1" -Dest "$installDir\\eyeofhorus-tray.ps1" -Headers $keyHeader
        New-Item -ItemType Directory -Force -Path "$installDir\\icons" | Out-Null
        foreach ($icon in @("eyeofhorus.ico","eyeofhorus-protected.ico","eyeofhorus-attention.ico","eyeofhorus-offline.ico","eyeofhorus.png","eyeofhorus-protected.png","eyeofhorus-attention.png","eyeofhorus-offline.png")) {
            Download-EohFile -Uri "$Server/api/agent-bundle/packaging/icons/$icon" -Dest "$installDir\\icons\$icon" -Headers $keyHeader
        }
        $trayCmd = 'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $installDir + '\\eyeofhorus-tray.ps1"'
        New-ItemProperty -Path "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" -Name "HorusSentinel" -Value $trayCmd -PropertyType String -Force | Out-Null
        Write-Host "[OK] Horus Sentinel registered (tray logo at logon; double-click opens the desktop app)"
    } catch { Write-Warning "Tray icon install failed; agent service is unaffected. Status UI: http://127.0.0.1:8917" }
} finally {
    # Public downloads below (ClamAV/YARA/WinSW) use normal public CA
    # verification; the console pin callback must not leak into them.
    [Net.ServicePointManager]::ServerCertificateValidationCallback = $null
}

# --- AV engines: ClamAV + YARA auto-configure (verify, never assume) ---
$clamCandidates = @("$env:ProgramFiles\\ClamAV\\clamscan.exe", "\${env:ProgramFiles(x86)}\\ClamAV\\clamscan.exe", "$installDir\\clamav\\clamscan.exe")
$clamscan = Find-EohBinary "clamscan" $clamCandidates
if (-not $clamscan) {
    [void](Install-EohWinget "Cisco.ClamAV")
    $clamscan = Find-EohBinary "clamscan" $clamCandidates
}
if (-not $clamscan) {
    # Pinned official ClamAV MSI fallback (Cisco-Talos release, SHA-256
    # pinned; a changed file fails verification and is not installed).
    try {
        $clamMsi = Join-Path $env:TEMP "clamav-1.5.5.win.x64-$PID.msi"
        Write-Host "[+] ClamAV still missing; downloading pinned official ClamAV 1.5.5 MSI"
        Download-EohFile -Uri "https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.win.x64.msi" -Dest $clamMsi -ExpectedSha256 "58876d43d212bef67c104c8d1a1caf59834e03bc3571a7bb418a27d196726d79"
        $msi = Start-Process msiexec.exe -ArgumentList "/i", $clamMsi, "/qn", "/norestart" -Wait -PassThru
        if ($msi.ExitCode -notin @(0, 3010)) { Write-Warning "ClamAV MSI install exited with code $($msi.ExitCode)." }
        Refresh-EohPath
        $clamscan = Find-EohBinary "clamscan" $clamCandidates
    } catch { Write-Warning "ClamAV MSI fallback failed: $($_.Exception.Message)" }
}
$yaraCandidates = @("$installDir\\yara-bin\\yara64.exe", "$installDir\\yara-bin\\yara.exe", "$env:ProgramFiles\\YARA\\yara64.exe", "$env:ProgramFiles\\YARA\\yara.exe")
$yaraBin = Find-EohBinary "yara64" $yaraCandidates
if (-not $yaraBin) { $yaraBin = Find-EohBinary "yara" $yaraCandidates }
if (-not $yaraBin) {
    [void](Install-EohWinget "VirusTotal.YARA")
    $yaraBin = Find-EohBinary "yara64" $yaraCandidates
    if (-not $yaraBin) { $yaraBin = Find-EohBinary "yara" $yaraCandidates }
    if (-not $yaraBin) {
        # winget ZIP packages land under WinGet\\Packages; find the real
        # binary and copy it where the SYSTEM service can always see it.
        $pkgRoot = "$env:LOCALAPPDATA\\Microsoft\\WinGet\\Packages"
        if (Test-Path $pkgRoot) {
            $found = Get-ChildItem -Path $pkgRoot -Recurse -Filter "yara64.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $found) { $found = Get-ChildItem -Path $pkgRoot -Recurse -Filter "yara.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 }
            if ($found) { $yaraBin = $found.FullName }
        }
    }
}
if ($yaraBin -and $yaraBin -notlike "$installDir\\yara-bin\\*") {
    try {
        New-Item -ItemType Directory -Force -Path "$installDir\\yara-bin" | Out-Null
        Copy-Item $yaraBin "$installDir\\yara-bin\$(Split-Path $yaraBin -Leaf)" -Force
        $yaraBin = "$installDir\\yara-bin\$(Split-Path $yaraBin -Leaf)"
    } catch { Write-Warning "Could not copy YARA into $installDir\\yara-bin; agent will use $yaraBin if reachable." }
}
$avNotes = @()
if ($clamscan) { $avNotes += "ClamAV found at $clamscan" } else { $avNotes += "ClamAV NOT installed (agent will report it missing; this host is not AV-protected yet)" }
if ($yaraBin) { $avNotes += "YARA found at $yaraBin" } else { $avNotes += "YARA NOT installed (agent will report it missing)" }
Write-Host "[+] AV engines: $($avNotes -join '; ')"

$config = @{ server = $Server; tlsPin = $TlsPinValue; caCertFile = $caCertFile; key = $RegistrationKey; instanceId = $InstanceId; licenseId = $LicenseId; updateServerUrl = "$env:EOH_UPDATE_SERVER"; installDir = $installDir; stateDir = "$configDir\\state" } | ConvertTo-Json
Set-Content -Path "$configDir\\config.json" -Value $config
# Restrict config (contains the agent key) to SYSTEM + Administrators.
icacls $configDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
Write-Host "[+] Enrolling with console (auto-promotes this host into Agents)"
& $node "$installDir\\eyeofhorus-agent.mjs" enroll --config "$configDir\\config.json"
if ($LASTEXITCODE -ne 0) { throw "Enrollment failed (exit $LASTEXITCODE). Check the server URL/key and network; nothing was registered as a service." }
Write-Host "[+] Updating AV signatures (freshclam + YARA rules; can take a few minutes)"
$sigOk = $false
try {
    $sigOut = & $node "$installDir\\eyeofhorus-agent.mjs" update-signatures --config "$configDir\\config.json"
    if ($LASTEXITCODE -eq 0) {
        $sig = ($sigOut -join [Environment]::NewLine) | ConvertFrom-Json
        $sigOk = [bool]($sig.clamav.ok -and $sig.yara.ok)
        Write-Host "[+] Signature update: clamav=$($sig.clamav.ok) yara=$($sig.yara.ok) hashIoc=$($sig.hashIoc.ok)"
    } else { Write-Warning "Signature update exited with code $LASTEXITCODE; the agent retries on its schedule and reports the real state." }
} catch { Write-Warning "Signature update did not complete: $($_.Exception.Message). The agent retries on its schedule and reports the real state." }

# --- Service via pinned WinSW wrapper (node.exe alone cannot talk to
# the Service Control Manager; the old sc.exe service never started) ---
$svcExe = "$installDir\\EyeOfHorusAgentService.exe"
if (-not (Test-Path $svcExe)) {
    Write-Host "[+] Downloading pinned WinSW 2.12.0 service wrapper"
    Download-EohFile -Uri "https://github.com/winsw/winsw/releases/download/v2.12.0/WinSW-x64.exe" -Dest $svcExe -ExpectedSha256 "05b82d46ad331cc16bdc00de5c6332c1ef818df8ceefcd49c726553209b3a0da"
}
$svcXml = @"
<service>
  <id>EyeOfHorusAgent</id>
  <name>Cyverax Horus Shield Endpoint Agent</name>
  <description>Cyverax Horus Shield endpoint agent (enroll, heartbeat, AV, tamper lock). Uninstall only from the web console.</description>
  <executable>$node</executable>
  <arguments>"$installDir\\eyeofhorus-agent.mjs" run --config "$configDir\\config.json"</arguments>
  <workingdirectory>$installDir</workingdirectory>
  <startmode>Automatic</startmode>
  <onfailure action="restart" delay="5 sec"/>
  <onfailure action="restart" delay="5 sec"/>
  <onfailure action="restart" delay="5 sec"/>
  <logpath>$configDir\\logs</logpath>
  <log mode="roll-by-size"><sizeThreshold>10240</sizeThreshold><keepFiles>4</keepFiles></log>
</service>
"@
Set-Content -Path "$installDir\\EyeOfHorusAgentService.xml" -Value $svcXml -Encoding UTF8
$existing = Get-Service -Name EyeOfHorusAgent -ErrorAction SilentlyContinue
if ($existing) {
    & $svcExe stop | Out-Null
    Start-Sleep -Seconds 2
    & $svcExe uninstall | Out-Null
    Start-Sleep -Seconds 2
}
& $svcExe install
if ($LASTEXITCODE -ne 0) { throw "Service install failed (WinSW exit $LASTEXITCODE). Logs: $configDir\\logs" }
& $svcExe start
if ($LASTEXITCODE -ne 0) { throw "Service start failed (WinSW exit $LASTEXITCODE). Logs: $configDir\\logs" }
# Success only when the service is RUNNING and the agent status
# endpoint answers (enrollment above already proved the console
# heartbeat path; this proves the daemon itself is up).
$deadline = (Get-Date).AddSeconds(60)
$up = $false
while ((Get-Date) -lt $deadline) {
    $svc = Get-Service -Name EyeOfHorusAgent -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') {
        try {
            $st = Invoke-RestMethod -UseBasicParsing -Uri "http://127.0.0.1:8917/api/status" -TimeoutSec 2
            if ($st) { $up = $true; break }
        } catch { }
    }
    Start-Sleep -Seconds 2
}
if (-not $up) { throw "EyeOfHorusAgent service did not come up within 60 seconds. Logs: $configDir\\logs" }
try { Start-Process powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',"$installDir\\eyeofhorus-tray.ps1" } catch { }
if ($clamscan -and $yaraBin -and $sigOk) {
    Write-Host "[OK] EyeOfHorus agent installed, enrolled, service running, ClamAV/YARA signatures updated. Status UI: http://127.0.0.1:8917"
} else {
    Write-Warning "[OK] EyeOfHorus agent installed, enrolled and service running, BUT AV protection is DEGRADED: $($avNotes -join '; '); signatures updated=$sigOk. The console shows the real per-engine state; do not treat this host as fully protected until ClamAV+YARA report fresh."
}
Write-Host "     Uninstall only from the web console (tamper lock)."
`;
}

export function installerPs1Sha256(): string {
  return crypto.createHash('sha256').update(installerPs1()).digest('hex');
}

function cmdSafe(value: string): string {
  // Values embedded in the .cmd must never break out of their set line.
  return String(value || '').replace(/["%\r\n^&|<>]/g, '').slice(0, 500);
}

/** Personalized double-click Windows launcher. Contains the enrollment
 *  credential: the UI tells the operator to delete it after install.
 *  Unsigned: SmartScreen/MOTW may prompt (More info -> Run anyway). */
export function installerCmd(opts: {
  server: string; key: string; instanceId?: string; licenseId?: string;
}): string {
  const pin = agentTlsPin();
  const server = cmdSafe(opts.server.replace(/\/+$/, ''));
  const key = cmdSafe(opts.key);
  const rootB64 = pin?.caIssued
    ? Buffer.from(pin.certPem, 'utf8').toString('base64') : '';
  const leafPin = pin?.leafPinSha256 || '';
  const ps1Hash = installerPs1Sha256();
  const lines = [
    '@echo off',
    'title Cyverax Horus Shield Agent Setup',
    'rem Cyverax Horus Shield agent installer - double-click, approve the admin prompt.',
    'rem This file contains your enrollment key: delete it after install.',
    'net session >nul 2>&1',
    'if %errorlevel% neq 0 (',
    '  echo Requesting administrator rights...',
    '  powershell -NoProfile -Command "Start-Process -FilePath \'%~f0\' -Verb RunAs"',
    '  exit /b',
    ')',
    'setlocal EnableExtensions',
    `set "EOH_SERVER=${server}"`,
    `set "EOH_KEY=${key}"`,
    `set "EOH_INSTANCE_ID=${cmdSafe(opts.instanceId || '')}"`,
    `set "EOH_LICENSE_ID=${cmdSafe(opts.licenseId || '')}"`,
    'set "EOH_TMP=%TEMP%\\eoh-agent-%RANDOM%-%RANDOM%"',
    'mkdir "%EOH_TMP%" 2>nul',
    'if not exist "%EOH_TMP%" ( echo Could not create a temp folder. & pause & exit /b 1 )',
    'where curl.exe >nul 2>&1',
    'if %errorlevel% neq 0 ( echo curl.exe is missing ^(Windows 10 1803+ ships it^). Update Windows and retry. & pause & exit /b 1 )',
  ];
  if (rootB64) {
    lines.push(
      `echo ${rootB64}> "%EOH_TMP%\\root-ca.b64"`,
      'certutil -decode "%EOH_TMP%\\root-ca.b64" "%EOH_TMP%\\root-ca.pem" >nul',
      'if %errorlevel% neq 0 ( echo Could not decode the console root CA. & pause & exit /b 1 )',
      // Chain-to-embedded-root verification (never leaf-vs-root).
      'curl.exe --cacert "%EOH_TMP%\\root-ca.pem" --tlsv1.2 -fS --retry 3 -H "x-agent-key: %EOH_KEY%" -o "%EOH_TMP%\\installer.partial" "%EOH_SERVER%/api/agent-installer.ps1"',
    );
    if (leafPin) {
      lines.push(
        'if %errorlevel% neq 0 (',
        '  echo Root-CA download failed; retrying with the pinned console certificate...',
        // SAN-mismatch fallback only: still pinned to the exact leaf key.
        `  curl.exe -k --pinnedpubkey "sha256//${leafPin}" --tlsv1.2 -fS --retry 3 -H "x-agent-key: %EOH_KEY%" -o "%EOH_TMP%\\installer.partial" "%EOH_SERVER%/api/agent-installer.ps1"`,
        ')',
      );
    }
  } else if (leafPin) {
    lines.push(
      `curl.exe -k --pinnedpubkey "sha256//${leafPin}" --tlsv1.2 -fS --retry 3 -H "x-agent-key: %EOH_KEY%" -o "%EOH_TMP%\\installer.partial" "%EOH_SERVER%/api/agent-installer.ps1"`,
    );
  } else {
    lines.push(
      'curl.exe --tlsv1.2 -fS --retry 3 -H "x-agent-key: %EOH_KEY%" -o "%EOH_TMP%\\installer.partial" "%EOH_SERVER%/api/agent-installer.ps1"',
    );
  }
  lines.push(
    'if %errorlevel% neq 0 ( echo Download failed. Nothing was installed and no old script was run. Check the console address/network and retry. & pause & exit /b 1 )',
    'for %%A in ("%EOH_TMP%\\installer.partial") do set "EOH_SIZE=%%~zA"',
    'if "%EOH_SIZE%"=="0" ( echo Downloaded installer is empty. Nothing was run. & pause & exit /b 1 )',
    `powershell -NoProfile -Command "if ((Get-FileHash -Algorithm SHA256 '%EOH_TMP%\\installer.partial').Hash -ne '${ps1Hash}') { exit 1 }"`,
    'if %errorlevel% neq 0 ( echo Installer checksum mismatch. Nothing was run. & pause & exit /b 1 )',
    'set "EOH_PS1=%EOH_TMP%\\installer-%RANDOM%.ps1"',
    'move /y "%EOH_TMP%\\installer.partial" "%EOH_PS1%" >nul',
    'powershell -NoProfile -ExecutionPolicy Bypass -File "%EOH_PS1%" -Server "%EOH_SERVER%" -RegistrationKey "%EOH_KEY%" -InstanceId "%EOH_INSTANCE_ID%" -LicenseId "%EOH_LICENSE_ID%"',
    'set "EOH_RC=%ERRORLEVEL%"',
    'rmdir /s /q "%EOH_TMP%" 2>nul',
    'if %EOH_RC% neq 0 ( echo. & echo Install FAILED ^(exit %EOH_RC%^). See the message above. & pause & exit /b %EOH_RC% )',
    'echo.',
    'echo Done. The agent is enrolled and running; check Agents in the console.',
    'echo Delete this setup file now - it contains your enrollment key.',
    'pause',
    '',
  );
  return lines.join('\r\n');
}
