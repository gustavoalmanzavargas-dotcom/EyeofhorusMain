# Cyverax Horus Shield — Windows one-click installer

A single self-contained `eyeofhorus-<version>-windows-x64-setup.exe`.
Everything is bundled inside — no prerequisites and no downloads at
install time:

- **Node.js 24.22.1** runtime (official nodejs.org win-x64 zip, SHA-256
  verified against the official `SHASUMS256.txt` at build time)
- **PostgreSQL 17.6-1** server binaries (EnterpriseDB official Windows
  x64 binaries zip, SHA-256 pinned in `build.sh`) — always installed
  with the app, localhost-only
- **WinSW 2.12.0** service wrapper (MIT licence, `WinSW-LICENSE.txt`) —
  runs the Node app as a real Windows service; `node.exe` alone cannot
  talk to the Service Control Manager
- The built Cyverax Horus Shield app + production dependencies (PostgreSQL driver
  only; the argon2 native module is the official Windows x64 prebuild)

Requires 64-bit Windows 10 / Windows Server 2019 or newer and an
administrator account (the installer elevates via UAC). No Node,
PostgreSQL, Docker, or network access needed on the target.

## Install

Double-click the setup `.exe` and follow the wizard. It does **not** ask
for or seed an admin account, and there is no install token. It:

1. Installs program files to `C:\Program Files\Cyverax Horus Shield`.
2. Creates `C:\ProgramData\Cyverax Horus Shield\{config,data,logs}` with ACLs
   restricted to Administrators, SYSTEM and the service account.
3. Generates a per-install database password and JWT secret into
   `config\eyeofhorus.env` (never shipped, never shared between installs).
4. Creates the unprivileged local service account `EyeofhorusSvc`
   (PostgreSQL refuses to run as an administrator), hidden from the
   sign-in screen, with the "Log on as a service" right. Its password is
   generated at install time, handed only to the Service Control
   Manager, and reset on every installer run — it is stored in no file.
5. Initialises the bundled PostgreSQL cluster on `127.0.0.1:55432`
   (localhost only, `scram-sha-256` password auth).
6. Registers two auto-start Windows services and starts them:
   `EyeofhorusPostgres` (via `pg_ctl register`) and `Cyverax Horus Shield`
   (WinSW, depends on the PostgreSQL service, restarts on failure).
7. Adds Desktop and Start Menu shortcuts to <https://localhost:3000>.

**Then open the web UI and create the first administrator account there**
(email + password, click create, you are in). That first-run setup
screen exists only while no admin account exists and closes permanently
once the first admin is created; the account lives in the database,
argon2-hashed, and no admin credentials are ever written to the config
file. Complete setup immediately: whoever opens an unconfigured console
first can claim that account, so do not expose it publicly before setup
is done.

Re-running the installer upgrades/repairs in place: services are
stopped, program files replaced, and existing data, config, secrets,
admin account and ports are kept. Stale `ADMIN_EMAIL`/`ADMIN_PASSWORD`
seed lines from an older installer are removed from the config.

Silent install needs no credentials:

```powershell
.\eyeofhorus-<version>-windows-x64-setup.exe /S
```

After a silent first install, open <https://localhost:3000> and complete
the first-run setup immediately (same first-opener warning as above).

## Layout

| | |
|---|---|
| Program | `C:\Program Files\Cyverax Horus Shield` (`app\`, `runtime\node`, `runtime\postgres`, `service\`, `scripts\`) |
| Data (PostgreSQL) | `C:\ProgramData\Cyverax Horus Shield\data\postgres` |
| Config + secrets | `C:\ProgramData\Cyverax Horus Shield\config\eyeofhorus.env` (ACL-restricted) |
| Logs | `C:\ProgramData\Cyverax Horus Shield\logs` (`install.log`, `app.log`, `postgresql.log`, WinSW logs) |
| Web UI | <https://localhost:3000> |
| PostgreSQL | `127.0.0.1:55432`, database/user `eyeofhorus` (password in the config file) |

## Control

```powershell
# Same commands as the Linux/macOS eyeofhorusctl where feasible
# (start/stop/backup/restore/upgrade need an elevated PowerShell):
& 'C:\Program Files\Cyverax Horus Shield\scripts\eyeofhorusctl.ps1' status
& 'C:\Program Files\Cyverax Horus Shield\scripts\eyeofhorusctl.ps1' health
& 'C:\Program Files\Cyverax Horus Shield\scripts\eyeofhorusctl.ps1' restart
& 'C:\Program Files\Cyverax Horus Shield\scripts\eyeofhorusctl.ps1' logs app 50
& 'C:\Program Files\Cyverax Horus Shield\scripts\eyeofhorusctl.ps1' backup
& 'C:\Program Files\Cyverax Horus Shield\scripts\eyeofhorusctl.ps1' restore <backup.zip> -Yes
& 'C:\Program Files\Cyverax Horus Shield\scripts\eyeofhorusctl.ps1' upgrade <new-setup.exe>
& 'C:\Program Files\Cyverax Horus Shield\scripts\eyeofhorusctl.ps1' doctor
& 'C:\Program Files\Cyverax Horus Shield\scripts\eyeofhorusctl.ps1' version
# Or directly:
Get-Service Cyverax Horus Shield, EyeofhorusPostgres
Restart-Service Cyverax Horus Shield
Get-Content C:\ProgramData\Cyverax Horus Shield\logs\app.log -Tail 50
```

`status` also reports whether first-run setup is still required.
Backup/restore are cold snapshots (`.zip` with manifest + config +
PostgreSQL cluster; contain secrets, ACL-restricted) that stop the
services and restart them if they were running.

Both services auto-start on boot; the app service depends on the
PostgreSQL service and restarts on failure.

## Uninstall

Settings → Apps → Cyverax Horus Shield, or `C:\Program Files\Cyverax Horus Shield\Uninstall.exe`.
The uninstaller stops and deletes both services and the program files,
then asks whether to keep or permanently delete the data, config and
logs in `C:\ProgramData\Cyverax Horus Shield` (deleting also removes the
`EyeofhorusSvc` account). Silent uninstall (`/S`) keeps the data.

## Building the installer

On a Linux build host with Node.js, npm, curl, unzip and NSIS
(`sudo apt install nsis`):

```bash
installer/windows/build.sh [output-dir]   # default: dist-installer/
```

Downloads the pinned Node/PostgreSQL/WinSW artifacts (SHA-256 verified;
the cache directory can be set with `BUILD_CACHE`), builds the app
(`npm ci && npm run build`), installs production dependencies resolved
for Windows x64 (`npm ci --omit=dev --os=win32 --cpu=x64
--ignore-scripts`), prunes the non-PostgreSQL dialect drivers, verifies
every remaining native module is a Windows x64 PE binary, and produces
`eyeofhorus-<version>-windows-x64-setup.exe` plus a `.sha256` file.
Binaries are never committed to git.

Note: the installer is unsigned, so Windows SmartScreen will warn on
first run ("More info" → "Run anyway") until it is code-signed. It is
built and contents-inspected on Linux and has **not yet been run on a
real Windows machine**.
