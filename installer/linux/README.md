# Eyeofhorus — Linux one-click installer

A single self-contained tarball. Everything is bundled inside — no
prerequisites and no downloads at install time:

- **Node.js 24.22.1** runtime (official nodejs.org tarball, SHA-256 verified at build time)
- **PostgreSQL 17.6** server binaries (zonky embedded-postgres binaries from
  Maven Central, SHA-256 verified at build time) — always installed with the
  app, localhost-only
- The built Eyeofhorus app + production dependencies (PostgreSQL driver only)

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

The installer asks for the first admin email/password (or take them from
`EYEOFHORUS_ADMIN_EMAIL` / `EYEOFHORUS_ADMIN_PASSWORD`; with
`--non-interactive` and no password set, one is generated and printed once).
It generates a per-install database password and JWT secret, initialises the
bundled PostgreSQL cluster, starts everything, and prints the web UI URL
(default <http://localhost:3000>).

Options: `--port N` (web UI, default 3000), `--pg-port N` (bundled
PostgreSQL, default 55432, binds 127.0.0.1 only), `--no-start`,
`--no-systemd`. Re-running the installer upgrades in place and keeps existing
data and secrets.

## Layout

| | System install | `--prefix DIR` |
|---|---|---|
| Program | `/opt/eyeofhorus` | `DIR` |
| Data (PostgreSQL) | `/var/lib/eyeofhorus` | `DIR/data` |
| Config + secrets | `/etc/eyeofhorus/eyeofhorus.env` (mode 600) | `DIR/etc/eyeofhorus.env` (mode 600) |
| Logs | `/var/log/eyeofhorus` | `DIR/logs` |

Admin seed credentials are removed from the config file after first boot; the
admin account lives in the database (argon2-hashed).

## Control

```bash
/opt/eyeofhorus/bin/eyeofhorusctl status   # or DIR/bin/eyeofhorusctl
/opt/eyeofhorus/bin/eyeofhorusctl restart
/opt/eyeofhorus/bin/eyeofhorusctl logs
# systemd installs also: systemctl status eyeofhorus eyeofhorus-postgres
```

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
