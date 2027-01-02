<#
.SYNOPSIS
  Service entry point for the Cyverax Horus Shield app (launched by WinSW as the
  EyeofhorusSvc account). Loads %ProgramData%\Cyverax Horus Shield\config\eyeofhorus.env
  into the environment, then runs the bundled Node.js server in the
  foreground, appending output to logs\app.log. Exits with Node's exit
  code so WinSW can restart on failure.
#>
$ErrorActionPreference = 'Stop'
$InstallDir = Split-Path -Parent $PSScriptRoot
$DataRoot = if ($env:EYEOFHORUS_DATA_ROOT) { $env:EYEOFHORUS_DATA_ROOT }
            else { Join-Path $env:ProgramData 'Cyverax Horus Shield' }
$ConfigFile = Join-Path $DataRoot 'config\eyeofhorus.env'
$LogFile = Join-Path $DataRoot 'logs\app.log'
$NodeExe = Join-Path $InstallDir 'runtime\node\node.exe'

# Clear any inherited admin-seed variables first: the installed console is
# never seeded from the service environment. An operator who deliberately
# puts ADMIN_* in the config file still gets them via the load below.
foreach ($name in @('ADMIN_EMAIL', 'ADMIN_PASSWORD', 'ADMIN_NAME')) {
  [Environment]::SetEnvironmentVariable($name, $null, 'Process')
}
foreach ($line in Get-Content -LiteralPath $ConfigFile) {
  if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {
    [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
  }
}
Set-Location (Join-Path $InstallDir 'app')
"$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') starting Cyverax Horus Shield (node dist\server.cjs)" |
  Add-Content -LiteralPath $LogFile -Encoding UTF8
# cmd.exe redirection keeps Node's stdout/stderr byte-exact in the log
# (PowerShell pipelines would re-encode and wrap it).
$cmd = '"{0}" dist\server.cjs >> "{1}" 2>&1' -f $NodeExe, $LogFile
& "$env:SystemRoot\System32\cmd.exe" /c $cmd
exit $LASTEXITCODE
