# Eyeofhorus — macOS one-click installer

Self-contained bundles for Apple Silicon and Intel. Everything is inside —
no prerequisites and no downloads at install time:

- **Node.js 24.22.1** runtime (official nodejs.org tarball, SHA-256 verified at build time)
- **PostgreSQL 17.6** server binaries (zonky embedded-postgres binaries from
  Maven Central, SHA-256 verified at build time) — **always installed with
  the app**, localhost-only (127.0.0.1:55432)
- The built Eyeofhorus app + production dependencies (PostgreSQL driver only)

> **Honest verification status:** these bundles are built and inspected
> (Mach-O architecture, plist validity, contents, checksums) on Linux.
> They have **not yet been run on a real Mac**. They are also **unsigned
> and un-notarized** — distribution needs an Apple Developer ID Installer
> certificate plus notarization (`xcrun notarytool` + `stapler`), which
> requires an Apple Developer account. Until then Gatekeeper will warn or
> block on first open; the tarball flow below (with the quarantine-clearing
> step the installer performs) is the supported path, and the `.pkg` can
> be built on a Mac as described under Building.

## Install (tarball)

Download the bundle for your Mac (`arm64` = Apple Silicon M1/M2/M3/M4,
`x64` = Intel), then:

> Intel note: upstream `argon2` ships no darwin-x64 prebuild, so the
> Intel bundle must be built on an Intel Mac (it compiles argon2 from
> source there) and cannot be cross-built from Linux/Apple Silicon.
> The Apple Silicon bundle is the one built/inspected for releases
> until an Intel Mac build is available.

```bash
tar -xzf eyeofhorus-<version>-macos-arm64.tar.gz
cd eyeofhorus-<version>-macos-arm64
sudo ./install.sh            # system install + launchd daemons
# or, without admin:  ./install.sh --prefix ~/eyeofhorus
```

The installer asks for the first admin email/password (or take them from
`EYEOFHORUS_ADMIN_EMAIL` / `EYEOFHORUS_ADMIN_PASSWORD`; with
`--non-interactive` and no password set, one is generated, printed once,
and written to `FIRST-RUN-ADMIN.txt` mode 600 — delete it after sign-in).
It creates a hidden `_eyeofhorus` service user, generates a per-install
database password and JWT secret, initialises the bundled PostgreSQL
cluster, installs launchd daemons (`com.eyeofhorus.postgres`,
`com.eyeofhorus.console`, auto-start on boot, restart on failure), starts
everything, and prints the web UI URL (default <http://localhost:3000>).

Options: `--port N` (web UI, default 3000), `--pg-port N` (bundled
PostgreSQL, default 55432, binds 127.0.0.1 only), `--no-start`,
`--no-launchd` (system mode without daemons), `--launch-agent` (prefix
mode with per-user LaunchAgents). Re-running upgrades in place and keeps
existing data and secrets.

If Gatekeeper blocks the downloaded binaries before the installer can
clear quarantine, run once from Terminal:

```bash
xattr -dr com.apple.quarantine eyeofhorus-<version>-macos-arm64
```

## Install (.pkg)

On a Mac, `installer/macos/build.sh` also produces
`eyeofhorus-<version>-macos-<arch>.pkg` (pkgbuild + productbuild): double-
click, approve the administrator prompt, and finish. There is no terminal
prompt in a `.pkg` install, so the first admin is `admin@localhost` with a
generated password in
`/Library/Application Support/Eyeofhorus/etc/FIRST-RUN-ADMIN.txt`
(mode 600; read it with `sudo cat`, sign in, then delete the file).
The tarball also carries the pkg scripts + `Distribution.xml` under `pkg/` for inspection.

## Layout

| | System install | `--prefix DIR` |
|---|---|---|
| Program | `/Library/Eyeofhorus` | `DIR` |
| Data (PostgreSQL) | `/Library/Application Support/Eyeofhorus/data` | `DIR/data` |
| Config + secrets | `/Library/Application Support/Eyeofhorus/etc/eyeofhorus.env` (mode 600) | `DIR/etc/eyeofhorus.env` (mode 600) |
| Logs | `/Library/Logs/Eyeofhorus` | `DIR/logs` |
| Services | `/Library/LaunchDaemons/com.eyeofhorus.*.plist` | none (or `~/Library/LaunchAgents` with `--launch-agent`) |

Admin seed credentials are removed from the config file after first boot;
the admin account lives in the database (argon2-hashed). Secrets never go
into the launchd plists (world-readable) — the console daemon runs a
launcher script that sources the mode-600 config.

## Control

```bash
sudo /Library/Eyeofhorus/bin/eyeofhorusctl status
sudo /Library/Eyeofhorus/bin/eyeofhorusctl restart
sudo /Library/Eyeofhorus/bin/eyeofhorusctl logs
# launchd directly: sudo launchctl print system/com.eyeofhorus.console
```

Prefix installs: `DIR/bin/eyeofhorusctl …` (no sudo). Without launchd,
services run directly and do not auto-start on boot.

## Uninstall

```bash
sudo /Library/Eyeofhorus/uninstall.sh                 # asks keep/remove data
sudo /Library/Eyeofhorus/uninstall.sh --keep-data --yes
sudo /Library/Eyeofhorus/uninstall.sh --remove-data --yes
```

`--keep-data` removes program files + launchd daemons but keeps the
database and config, so reinstalling into the same location picks up where
you left off. `--remove-data` also deletes data/config/logs, the
`_eyeofhorus` service user, and forgets the `.pkg` receipt.

## Building

```bash
installer/macos/build.sh [output-dir]   # default: dist-installer/
ARCHES=arm64 installer/macos/build.sh   # one arch only
```

Downloads the pinned Node/PostgreSQL artifacts (checksum-verified), builds
the app (`npm ci && npm run build`), prunes to production dependencies per
arch (native modules verified as Mach-O for the target arch), and produces
`eyeofhorus-<version>-macos-<arch>.tar.gz` + `.sha256` per arch. On macOS
with Xcode command-line tools it additionally builds the `.pkg`; set
`DEVELOPER_ID_INSTALLER="Developer ID Installer: Your Name (TEAMID)"` to
sign it, then notarize + staple before distribution. Binaries/tarballs/
packages are never committed to git.
