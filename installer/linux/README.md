# Cyverax Horus Shield — Linux one-click installer

A single self-contained tarball. Everything is bundled inside — no
prerequisites and no downloads at install time:

- **Node.js 24.22.1** runtime (official nodejs.org tarball, SHA-256 verified at build time)
- **PostgreSQL 17.6** server binaries (zonky embedded-postgres binaries from
  Maven Central, SHA-256 verified at build time) — always installed with the
  app, localhost-only
- The built Cyverax Horus Shield app + production dependencies (PostgreSQL driver only)

Requires Linux x86_64 with glibc (any mainstream distro from the last several
years). No Node, PostgreSQL, Docker, or network access needed on the target.

## Install

System install (recommended; creates a service user and systemd units that
auto-start on boot and restart on failure):

```bash
tar -xzf eyeofhorus-<version>-linux-x64.tar.gz
cd eyeofhorus-<version>-linux-x64
sudo ./install.sh
```

User install (no root, everything under one directory):

```bash
./install.sh --prefix ~/eyeofhorus
```

The installer does **not** ask for or seed an admin account, and there is
no install token. It generates a per-install database password and JWT
secret, initialises the bundled PostgreSQL cluster, starts everything,
and prints the web UI URL (default <https://localhost:3000>). **Then open
the web UI and create the first administrator account there** (email +
password, click create, you are in). That first-run setup screen exists
only while no admin account exists and closes permanently once the first
admin is created. Complete it immediately: whoever opens an unconfigured
console first can claim that account, so do not expose the console
publicly before setup is done.

Options: `--port N` (web UI, default 3000), `--pg-port N` (bundled
PostgreSQL, default 55432, binds 127.0.0.1 only), `--no-start`,
`--no-systemd`, `--no-backup`, `--tls` (default: HTTPS with a
self-signed cert generated on-host into `<config>/tls/`, SANs for
localhost/hostname/LAN addresses, persists across upgrade/repair;
browser warning expected), `--no-tls` (plain HTTP, remembered on
upgrade), `--regen-tls-cert` (fresh cert; redeploy agents after). Re-running the installer upgrades/repairs
in place: existing data, config, secrets, admin account and ports are
kept (ports change only with explicit `--port`/`--pg-port`), a cold
pre-upgrade backup of data+config is taken first, program files are
staged and swapped, and a failed upgrade rolls back to the previous
program files and config. Stale `ADMIN_EMAIL`/`ADMIN_PASSWORD` seed
lines from an older installer are removed from the config.

## Layout

| | System install | `--prefix DIR` |
|---|---|---|
| Program | `/opt/eyeofhorus` | `DIR` |
| Data (PostgreSQL) | `/var/lib/eyeofhorus` | `DIR/data` |
| Config + secrets | `/etc/eyeofhorus/eyeofhorus.env` (mode 600) | `DIR/etc/eyeofhorus.env` (mode 600) |
| Logs | `/var/log/eyeofhorus` | `DIR/logs` |

The admin account lives in the database (argon2-hashed); no admin
credentials are ever written to the config file by the installer.
Backups (pre-upgrade and `eyeofhorusctl backup`) are cold snapshots in
`data/backups/` (mode 600; they contain secrets, store them safely).

## Control

```bash
/opt/eyeofhorus/bin/eyeofhorusctl status   # or DIR/bin/eyeofhorusctl
/opt/eyeofhorus/bin/eyeofhorusctl health
/opt/eyeofhorus/bin/eyeofhorusctl restart
/opt/eyeofhorus/bin/eyeofhorusctl logs [app|postgres|all] [lines] [--follow]
/opt/eyeofhorus/bin/eyeofhorusctl backup [output.tar.gz]
/opt/eyeofhorus/bin/eyeofhorusctl restore <backup.tar.gz> [--yes]
/opt/eyeofhorus/bin/eyeofhorusctl upgrade <extracted-bundle-dir>
/opt/eyeofhorus/bin/eyeofhorusctl doctor
/opt/eyeofhorus/bin/eyeofhorusctl version
# systemd installs also: systemctl status eyeofhorus eyeofhorus-postgres
```

`status` also reports whether first-run setup is still required.
Backup/restore stop the services for a consistent cold snapshot and
restart them if they were running; restore validates the archive first
and keeps the previous data beside it for rollback.

Without systemd (containers, WSL, prefix installs) services run directly and
do not auto-start on boot — start them with `eyeofhorusctl start`.

## Uninstall

```bash
sudo /opt/eyeofhorus/uninstall.sh                 # asks keep/remove data
sudo /opt/eyeofhorus/uninstall.sh --keep-data --yes
sudo /opt/eyeofhorus/uninstall.sh --remove-data --yes
```

`--keep-data` removes program files + systemd units but keeps the database
and config, so reinstalling into the same location picks up where you left off.

## Building the tarball

```bash
installer/linux/build.sh [output-dir]   # default: dist-installer/
```

Downloads the pinned Node/PostgreSQL artifacts (checksum-verified), builds
the app (`npm ci && npm run build`), prunes to production dependencies, and
produces `eyeofhorus-<version>-linux-x64.tar.gz` plus a `.sha256` file.
Binaries/tarballs are never committed to git.
