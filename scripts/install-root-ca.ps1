# Install the Cyverax Horus Shield root CA certificate into the Windows
# Local Machine Trusted Root store, so browsers/tools trust the
# console's CA-issued TLS certificate without warnings. Download
# the root first from the console: System Configuration ->
# Certificate Authority -> "Download root CA certificate"
# (public certificate only).
#
#   Right-click PowerShell -> Run as Administrator, then:
#   .\install-root-ca.ps1 .\eyeofhorus-root-ca.pem
#
# Agents do NOT need this -- the Deploy Agent installer embeds the
# root and pins it automatically.
Param([string]$CertPath = ".\eyeofhorus-root-ca.pem")
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Run PowerShell as Administrator (Local Machine trust store)." }
if (-not (Test-Path $CertPath)) { throw "Root CA certificate not found: $CertPath" }
$content = Get-Content -Raw $CertPath
if ($content -match 'PRIVATE KEY') {
    throw "Refusing: file contains a private key. Only install the public root certificate."
}
if ($content -notmatch 'BEGIN CERTIFICATE') { throw "Not a PEM certificate: $CertPath" }

# Preferred: Import-Certificate into the machine root store.
try {
    Import-Certificate -FilePath $CertPath -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
} catch {
    # Fallback for older PowerShell: certutil.
    & certutil.exe -addstore -f Root $CertPath
    if ($LASTEXITCODE -ne 0) { throw "certutil failed to install the root CA." }
}
Write-Host "Cyverax Horus Shield root CA installed in Local Machine Trusted Root. Restart the browser to pick it up."
