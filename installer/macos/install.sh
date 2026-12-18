#!/bin/bash
# Eyeofhorus one-click installer for macOS (Apple Silicon arm64 / Intel x64).
#
# Everything is bundled: Node.js runtime, PostgreSQL server binaries
# (always installed with the app, localhost-only), the built app and its
# production dependencies. No prerequisites, no downloads at install time.
#
#   sudo ./install.sh                  # system install + launchd daemons
#   ./install.sh --prefix ~/eyeofhorus # user install, no admin needed
#
# Options:
#   --prefix DIR        Install everything under DIR (data/config inside DIR)
#   --port N            Web UI port (default 3000)
#   --pg-port N         Bundled PostgreSQL port, localhost only (default 55432)
#   --admin-email E     First admin email (or EYEOFHORUS_ADMIN_EMAIL)
#   --non-interactive   Never prompt (admin password from
#                       EYEOFHORUS_ADMIN_PASSWORD; generated if unset and
#                       written to FIRST-RUN-ADMIN.txt, mode 600)
#   --no-start          Install files + database but do not start services
#   --no-launchd        Do not install launchd daemons (system mode)
#   --launch-agent      Prefix mode: also install per-user LaunchAgents
#   --already-installed Internal: program files are already in place
#                       (.pkg postinstall); only set up data/services.
#   --from-pkg          Internal: run from .pkg postinstall (no terminal;
#                       generated admin password goes to a 600 file only)
#
# Re-running is safe: existing data and generated secrets are kept.
#
# HONEST STATUS: built and inspected on Linux; NOT yet run on a real Mac.
# The bundle is unsigned and un-notarized (needs an Apple Developer ID
# Installer certificate + notarization), so Gatekeeper will warn/block on
# first use until then. See README-MACOS.md.
set -eu

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"

PREFIX=""
APP_PORT="${EYEOFHORUS_PORT:-3000}"
PG_PORT="${EYEOFHORUS_PG_PORT:-55432}"
ADMIN_EMAIL="${EYEOFHORUS_ADMIN_EMAIL:-${ADMIN_EMAIL:-}}"
ADMIN_PASSWORD="${EYEOFHORUS_ADMIN_PASSWORD:-${ADMIN_PASSWORD:-}}"
NON_INTERACTIVE=0
NO_START=0
WANT_LAUNCHD=1
WANT_LAUNCH_AGENT=0
ALREADY_INSTALLED=0
FROM_PKG=0

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --port) APP_PORT="$2"; shift 2 ;;
    --pg-port) PG_PORT="$2"; shift 2 ;;
    --admin-email) ADMIN_EMAIL="$2"; shift 2 ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    --no-start) NO_START=1; shift ;;
    --no-launchd) WANT_LAUNCHD=0; shift ;;
    --launch-agent) WANT_LAUNCH_AGENT=1; shift ;;
    --already-installed) ALREADY_INSTALLED=1; shift ;;
    --from-pkg) FROM_PKG=1; NON_INTERACTIVE=1; shift ;;
    -h|--help) sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
done

if [ "$(uname -s)" != "Darwin" ]; then
  echo "This bundle is for macOS; this machine is $(uname -s). Use the Linux/Windows installer instead." >&2
  exit 1
fi
HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
  arm64) BUNDLE_ARCH="arm64" ;;
  x86_64) BUNDLE_ARCH="x64" ;;
  *) echo "Unsupported Mac architecture: $HOST_ARCH" >&2; exit 1 ;;
esac
# Refuse the wrong-arch bundle instead of failing later with exec errors.
if [ -f "$SRC_DIR/VERSION" ]; then
  WANT_ARCH="$(sed -n 's/^arch=//p' "$SRC_DIR/VERSION" | head -n 1)"
  if [ -n "$WANT_ARCH" ] && [ "$WANT_ARCH" != "$BUNDLE_ARCH" ]; then
    echo "This bundle is macos-$WANT_ARCH but this Mac is $HOST_ARCH. Download the macos-$BUNDLE_ARCH bundle." >&2
    exit 1
  fi
fi

# In --already-installed mode SRC_DIR is the install dir itself.
BUNDLE_DIR="$SRC_DIR"
for f in app/dist/server.cjs app/dist/index.html runtime/node/bin/node \
         runtime/postgres/bin/postgres runtime/postgres/bin/initdb \
         runtime/postgres/bin/pg_ctl; do
  [ -e "$BUNDLE_DIR/$f" ] || { echo "Bundle is incomplete: missing $f" >&2; exit 1; }
done

# --- Layout -----------------------------------------------------------------
if [ -n "$PREFIX" ]; then
  if [ "$(id -u)" = "0" ]; then
    echo "PostgreSQL cannot run as root. Run the --prefix install as a regular user," >&2
    echo "or omit --prefix for a system install (which creates a service user)." >&2
    exit 1
  fi
  MODE="prefix"
  INSTALL_DIR="$(mkdir -p "$PREFIX" && cd "$PREFIX" && pwd)"
  DATA_DIR="$INSTALL_DIR/data"
  CONFIG_DIR="$INSTALL_DIR/etc"
  LOG_DIR="$INSTALL_DIR/logs"
  SERVICE_USER="$(id -un)"
  if [ "$WANT_LAUNCH_AGENT" = "1" ]; then USE_LAUNCHD="agent"; else USE_LAUNCHD="none"; fi
else
  MODE="system"
  if [ "$(id -u)" != "0" ]; then
    echo "System install needs administrator rights. Re-run with sudo, or use --prefix DIR for a user install." >&2
    exit 1
  fi
  INSTALL_DIR="/Library/Eyeofhorus"
  DATA_DIR="/Library/Application Support/Eyeofhorus/data"
  CONFIG_DIR="/Library/Application Support/Eyeofhorus/etc"
  LOG_DIR="/Library/Logs/Eyeofhorus"
  SERVICE_USER="_eyeofhorus"
  if [ "$WANT_LAUNCHD" = "1" ]; then USE_LAUNCHD="system"; else USE_LAUNCHD="none"; fi
fi
RUN_DIR="$DATA_DIR/run"
PGDATA="$DATA_DIR/postgres"
CONFIG_FILE="$CONFIG_DIR/eyeofhorus.env"
NODE_BIN="$INSTALL_DIR/runtime/node/bin/node"
PG_BIN="$INSTALL_DIR/runtime/postgres/bin"

echo "Installing Eyeofhorus ($MODE mode, macos-$BUNDLE_ARCH)"
echo "  install : $INSTALL_DIR"
echo "  data    : $DATA_DIR"
echo "  config  : $CONFIG_FILE"
echo "  web UI  : http://localhost:$APP_PORT"
echo "  postgres: 127.0.0.1:$PG_PORT (bundled, localhost only)"

# --- Service user (system mode, via dscl) ------------------------------------
if [ "$MODE" = "system" ] && ! id "$SERVICE_USER" >/dev/null 2>&1; then
  # Pick a free uid/gid in the macOS system range (< 500).
  NEW_UID=200
  while dscl . -list /Users UniqueID 2>/dev/null | awk '{print $2}' | grep -qx "$NEW_UID"; do
    NEW_UID=$((NEW_UID + 1))
    [ "$NEW_UID" -lt 500 ] || { echo "No free system uid for $SERVICE_USER" >&2; exit 1; }
  done
  NEW_GID="$NEW_UID"
  while dscl . -list /Groups PrimaryGroupID 2>/dev/null | awk '{print $2}' | grep -qx "$NEW_GID"; do
    NEW_GID=$((NEW_GID + 1))
    [ "$NEW_GID" -lt 500 ] || { echo "No free system gid for $SERVICE_USER" >&2; exit 1; }
  done
  dscl . -create "/Groups/$SERVICE_USER"
  dscl . -create "/Groups/$SERVICE_USER" PrimaryGroupID "$NEW_GID"
  dscl . -create "/Groups/$SERVICE_USER" RealName "Eyeofhorus"
  dscl . -create "/Users/$SERVICE_USER"
  dscl . -create "/Users/$SERVICE_USER" UniqueID "$NEW_UID"
  dscl . -create "/Users/$SERVICE_USER" PrimaryGroupID "$NEW_GID"
  dscl . -create "/Users/$SERVICE_USER" UserShell /usr/bin/false
  dscl . -create "/Users/$SERVICE_USER" NFSHomeDirectory "$DATA_DIR"
  dscl . -create "/Users/$SERVICE_USER" RealName "Eyeofhorus"
  dscl . -create "/Users/$SERVICE_USER" IsHidden 1
  echo "Created service user $SERVICE_USER (uid $NEW_UID)"
fi

as_service_user() {
  if [ "$(id -u)" = "0" ] && [ "$SERVICE_USER" != "root" ]; then
    /usr/bin/sudo -n -u "$SERVICE_USER" -- "$@"
  else
    "$@"
  fi
}

# Stop a previous install before replacing binaries (data is untouched).
if [ "$ALREADY_INSTALLED" = "0" ] && [ -x "$INSTALL_DIR/bin/eyeofhorusctl" ] \
   && [ -f "$INSTALL_DIR/.install.conf" ]; then
  echo "Existing install found; stopping services for upgrade (data kept)..."
  "$INSTALL_DIR/bin/eyeofhorusctl" stop >/dev/null 2>&1 || true
fi

# --- Copy bundle --------------------------------------------------------------
mkdir -p "$INSTALL_DIR" "$DATA_DIR" "$CONFIG_DIR" "$LOG_DIR" "$RUN_DIR"
if [ "$ALREADY_INSTALLED" = "0" ]; then
  # Replace app + runtime wholesale; never touch data/config here.
  rm -rf "$INSTALL_DIR/app" "$INSTALL_DIR/runtime" "$INSTALL_DIR/bin"
  cp -Rp "$BUNDLE_DIR/app" "$INSTALL_DIR/app"
  cp -Rp "$BUNDLE_DIR/runtime" "$INSTALL_DIR/runtime"
  mkdir -p "$INSTALL_DIR/bin"
  cp -p "$BUNDLE_DIR/eyeofhorusctl.sh" "$INSTALL_DIR/bin/eyeofhorusctl"
  cp -p "$BUNDLE_DIR/uninstall.sh" "$INSTALL_DIR/uninstall.sh"
  cp -p "$BUNDLE_DIR/install.sh" "$INSTALL_DIR/install.sh"
  [ -f "$BUNDLE_DIR/VERSION" ] && cp -p "$BUNDLE_DIR/VERSION" "$INSTALL_DIR/VERSION"
  [ -f "$BUNDLE_DIR/README-MACOS.md" ] && cp -p "$BUNDLE_DIR/README-MACOS.md" "$INSTALL_DIR/README-MACOS.md"
else
  mkdir -p "$INSTALL_DIR/bin"
  [ -f "$INSTALL_DIR/eyeofhorusctl.sh" ] && cp -p "$INSTALL_DIR/eyeofhorusctl.sh" "$INSTALL_DIR/bin/eyeofhorusctl"
fi
# Console launcher: sources the 600 config, then execs bundled Node. Keeps
# secrets out of the (world-readable) launchd plist.
cat > "$INSTALL_DIR/bin/run-console.sh" <<EOF
#!/bin/bash
# Eyeofhorus console launcher (launchd/direct). Config holds secrets.
set -a
. "$CONFIG_FILE"
set +a
cd "$INSTALL_DIR/app"
exec "$NODE_BIN" dist/server.cjs
EOF
chmod 755 "$INSTALL_DIR/bin/run-console.sh" "$INSTALL_DIR/bin/eyeofhorusctl" \
  "$INSTALL_DIR/uninstall.sh" "$INSTALL_DIR/install.sh" "$NODE_BIN" 2>/dev/null || true
chmod 755 "$PG_BIN"/* 2>/dev/null || true
# Unsigned bundle: clear quarantine so Gatekeeper does not block the
# bundled binaries outright. (Proper fix: Developer ID + notarization.)
if command -v xattr >/dev/null 2>&1; then
  xattr -dr com.apple.quarantine "$INSTALL_DIR" >/dev/null 2>&1 || true
fi
touch "$INSTALL_DIR/.eyeofhorus-install"

cat > "$INSTALL_DIR/.install.conf" <<EOF
# Written by install.sh -- paths for eyeofhorusctl/uninstall. No secrets here.
MODE=$MODE
INSTALL_DIR="$INSTALL_DIR"
DATA_DIR="$DATA_DIR"
PGDATA="$PGDATA"
CONFIG_DIR="$CONFIG_DIR"
CONFIG_FILE="$CONFIG_FILE"
LOG_DIR="$LOG_DIR"
RUN_DIR="$RUN_DIR"
APP_PORT=$APP_PORT
PG_PORT=$PG_PORT
SERVICE_USER=$SERVICE_USER
USE_LAUNCHD=$USE_LAUNCHD
ADMIN_EMAIL=$ADMIN_EMAIL
EOF
chmod 644 "$INSTALL_DIR/.install.conf"

# --- Secrets + config (generated once, kept on re-run) -----------------------
gen_secret() { # bytes -> base64
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 "$1" | tr -d '\n'
  else
    head -c "$1" /dev/urandom | base64 | tr -d '\n'
  fi
}

if [ -f "$CONFIG_FILE" ]; then
  echo "Keeping existing config/secrets in $CONFIG_FILE"
  DB_PASSWORD="$(sed -n 's|^DATABASE_URL=postgres://eyeofhorus:\([^@]*\)@.*|\1|p' "$CONFIG_FILE" | head -n 1)"
  [ -n "$DB_PASSWORD" ] || DB_PASSWORD="$(gen_secret 24 | tr -dc 'A-Za-z0-9' | head -c 32)"
else
  DB_PASSWORD="$(gen_secret 24 | tr -dc 'A-Za-z0-9' | head -c 32)"
  JWT_SECRET="$(gen_secret 48)"
  umask 077
  cat > "$CONFIG_FILE" <<EOF
NODE_ENV=production
PORT=$APP_PORT
DATABASE_URL=postgres://eyeofhorus:$DB_PASSWORD@127.0.0.1:$PG_PORT/eyeofhorus
JWT_SECRET=$JWT_SECRET
EOF
  chmod 600 "$CONFIG_FILE"
  echo "Generated per-install DB password + JWT secret in $CONFIG_FILE (mode 600)"
fi

# --- First admin ---------------------------------------------------------------
# Seeded by the app on first boot from ADMIN_EMAIL/ADMIN_PASSWORD, then the
# installer removes both from the config file (the account lives in the DB).
NEED_ADMIN_SEED=0
[ -d "$PGDATA/base" ] || NEED_ADMIN_SEED=1
GENERATED_ADMIN_PASSWORD=""
if [ "$NEED_ADMIN_SEED" = "1" ]; then
  if [ -z "$ADMIN_EMAIL" ]; then
    if [ "$NON_INTERACTIVE" = "0" ] && [ -t 0 ]; then
      printf "First admin email [admin@localhost]: "
      read -r ADMIN_EMAIL || true
      ADMIN_EMAIL="${ADMIN_EMAIL:-admin@localhost}"
    else
      ADMIN_EMAIL="admin@localhost"
    fi
  fi
  if [ -z "$ADMIN_PASSWORD" ]; then
    if [ "$NON_INTERACTIVE" = "0" ] && [ -t 0 ]; then
      while true; do
        printf "First admin password (min 12 chars): "
        read -rs ADMIN_PASSWORD; echo
        printf "Repeat password: "
        read -rs ADMIN_PASSWORD2; echo
        [ "$ADMIN_PASSWORD" = "$ADMIN_PASSWORD2" ] || { echo "Passwords do not match."; continue; }
        [ "${#ADMIN_PASSWORD}" -ge 12 ] || { echo "Use at least 12 characters."; continue; }
        break
      done
    else
      ADMIN_PASSWORD="$(gen_secret 18 | tr -dc 'A-Za-z0-9' | head -c 20)"
      GENERATED_ADMIN_PASSWORD="$ADMIN_PASSWORD"
    fi
  fi
  grep -v '^ADMIN_EMAIL=\|^ADMIN_PASSWORD=' "$CONFIG_FILE" > "$CONFIG_FILE.tmp" || true
  printf 'ADMIN_EMAIL=%s\nADMIN_PASSWORD=%s\n' "$ADMIN_EMAIL" "$ADMIN_PASSWORD" >> "$CONFIG_FILE.tmp"
  mv "$CONFIG_FILE.tmp" "$CONFIG_FILE"
  chmod 600 "$CONFIG_FILE"
  grep -v '^ADMIN_EMAIL=' "$INSTALL_DIR/.install.conf" > "$INSTALL_DIR/.install.conf.tmp" || true
  printf 'ADMIN_EMAIL=%s\n' "$ADMIN_EMAIL" >> "$INSTALL_DIR/.install.conf.tmp"
  mv "$INSTALL_DIR/.install.conf.tmp" "$INSTALL_DIR/.install.conf"
  chmod 644 "$INSTALL_DIR/.install.conf"
fi

# --- Ownership ------------------------------------------------------------------
if [ "$MODE" = "system" ]; then
  chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR" "$CONFIG_DIR" "$LOG_DIR"
  chmod 700 "$DATA_DIR" "$CONFIG_DIR"
  chmod 600 "$CONFIG_FILE"
fi

# --- PostgreSQL cluster -----------------------------------------------------------
if [ -d "$PGDATA/base" ]; then
  echo "Keeping existing PostgreSQL data in $PGDATA"
else
  echo "Initialising bundled PostgreSQL cluster in $PGDATA ..."
  mkdir -p "$PGDATA"
  [ "$MODE" = "system" ] && chown "$SERVICE_USER:$SERVICE_USER" "$PGDATA"
  chmod 700 "$PGDATA"
  PWFILE="$(mktemp /tmp/eyeofhorus-pw.XXXXXX)"
  printf '%s' "$DB_PASSWORD" > "$PWFILE"
  chmod 600 "$PWFILE"
  [ "$MODE" = "system" ] && chown "$SERVICE_USER:$SERVICE_USER" "$PWFILE"
  # initdb creates superuser "eyeofhorus". Locale: macOS has no C.UTF-8.
  as_service_user "$PG_BIN/initdb" -D "$PGDATA" -U eyeofhorus \
    --auth-host=scram-sha-256 --auth-local=trust \
    --pwfile="$PWFILE" -E UTF8 --locale=en_US.UTF-8 >/dev/null 2>&1 \
  || as_service_user "$PG_BIN/initdb" -D "$PGDATA" -U eyeofhorus \
    --auth-host=scram-sha-256 --auth-local=trust \
    --pwfile="$PWFILE" -E UTF8 --locale=C
  rm -f "$PWFILE"
  cat >> "$PGDATA/postgresql.conf" <<EOF

# --- Eyeofhorus bundled PostgreSQL (localhost only) ---
port = $PG_PORT
listen_addresses = '127.0.0.1'
unix_socket_directories = '$RUN_DIR'
EOF
  cat > "$PGDATA/pg_hba.conf" <<EOF
# Eyeofhorus bundled PostgreSQL: localhost only, password auth over TCP.
local   all             all                                     trust
host    all             all             127.0.0.1/32            scram-sha-256
host    all             all             ::1/128                 scram-sha-256
EOF
  [ "$MODE" = "system" ] && chown "$SERVICE_USER:$SERVICE_USER" \
    "$PGDATA/postgresql.conf" "$PGDATA/pg_hba.conf"
fi

# --- launchd daemons/agents ---------------------------------------------------------
write_plists() { # $1 = plist dir, $2 = include UserName (1/0)
  mkdir -p "$1"
  USER_KEY=""
  if [ "$2" = "1" ]; then
    USER_KEY="  <key>UserName</key><string>$SERVICE_USER</string>
  <key>GroupName</key><string>$SERVICE_USER</string>"
  fi
  cat > "$1/com.eyeofhorus.postgres.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.eyeofhorus.postgres</string>
  <key>ProgramArguments</key><array>
    <string>$PG_BIN/postgres</string>
    <string>-D</string><string>$PGDATA</string>
  </array>
$USER_KEY
  <key>WorkingDirectory</key><string>$DATA_DIR</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardOutPath</key><string>$LOG_DIR/postgresql.log</string>
  <key>StandardErrorPath</key><string>$LOG_DIR/postgresql.log</string>
</dict></plist>
EOF
  cat > "$1/com.eyeofhorus.console.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.eyeofhorus.console</string>
  <key>ProgramArguments</key><array>
    <string>/bin/bash</string>
    <string>$INSTALL_DIR/bin/run-console.sh</string>
  </array>
$USER_KEY
  <key>WorkingDirectory</key><string>$INSTALL_DIR/app</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardOutPath</key><string>$LOG_DIR/eyeofhorus.log</string>
  <key>StandardErrorPath</key><string>$LOG_DIR/eyeofhorus.log</string>
</dict></plist>
EOF
  chmod 644 "$1/com.eyeofhorus.postgres.plist" "$1/com.eyeofhorus.console.plist"
  if [ "$MODE" = "system" ]; then
    chown root:wheel "$1/com.eyeofhorus.postgres.plist" "$1/com.eyeofhorus.console.plist"
  fi
}

case "$USE_LAUNCHD" in
  system)
    write_plists "/Library/LaunchDaemons" 1
    echo "Installed launchd daemons: com.eyeofhorus.postgres, com.eyeofhorus.console"
    ;;
  agent)
    write_plists "$HOME/Library/LaunchAgents" 0
    echo "Installed LaunchAgents: com.eyeofhorus.postgres, com.eyeofhorus.console"
    ;;
  *)
    if [ "$MODE" = "system" ]; then
      echo "Note: launchd daemons skipped (--no-launchd); services run directly and"
      echo "      do not auto-start on boot. Control: $INSTALL_DIR/bin/eyeofhorusctl"
    fi
    ;;
esac

# --- Ensure application database exists ---------------------------------------------
# initdb creates only postgres/template databases. Create "eyeofhorus" using
# the bundled Node + the app's pg driver (no psql needed).
"$INSTALL_DIR/bin/eyeofhorusctl" start-postgres
as_service_user "$NODE_BIN" -e '
  const fs = require("fs");
  const cfg = fs.readFileSync(process.argv[1], "utf8");
  const url = (cfg.match(/^DATABASE_URL=(.+)$/m) || [])[1];
  if (!url) { console.error("DATABASE_URL missing from config"); process.exit(1); }
  const admin = new URL(url); admin.pathname = "/postgres";
  const { Client } = require(process.argv[2] + "/node_modules/pg");
  (async () => {
    for (let i = 0; i < 30; i++) {
      const c = new Client({ connectionString: admin.toString() });
      try {
        await c.connect();
        const r = await c.query("SELECT 1 FROM pg_database WHERE datname = $1", ["eyeofhorus"]);
        if (!r.rows.length) { await c.query("CREATE DATABASE eyeofhorus OWNER eyeofhorus"); console.log("Created database eyeofhorus"); }
        await c.end();
        return;
      } catch (e) {
        try { await c.end(); } catch {}
        if (i === 29) { console.error("Could not create database:", e.message); process.exit(1); }
        await new Promise(r => setTimeout(r, 1000));
      }
    }
  })();
' "$CONFIG_FILE" "$INSTALL_DIR/app"

# --- Start + verify -------------------------------------------------------------------
if [ "$NO_START" = "1" ]; then
  "$INSTALL_DIR/bin/eyeofhorusctl" stop >/dev/null 2>&1 || true
  echo "Installed (not started). Start with: $INSTALL_DIR/bin/eyeofhorusctl start"
  exit 0
fi

"$INSTALL_DIR/bin/eyeofhorusctl" start

# First boot succeeded: admin is seeded in the DB. Remove the plaintext seed
# credentials from the config file (both must go; app requires both or neither).
if [ "$NEED_ADMIN_SEED" = "1" ]; then
  grep -v '^ADMIN_EMAIL=\|^ADMIN_PASSWORD=' "$CONFIG_FILE" > "$CONFIG_FILE.tmp" || true
  mv "$CONFIG_FILE.tmp" "$CONFIG_FILE"
  chmod 600 "$CONFIG_FILE"
  [ "$MODE" = "system" ] && chown "$SERVICE_USER:$SERVICE_USER" "$CONFIG_FILE"
  echo "Admin account seeded; removed seed credentials from $CONFIG_FILE"
fi

# Generated admin password: always leave a 600 first-run file so .pkg
# installs (no terminal) are usable; delete it after first sign-in.
FIRST_RUN_FILE=""
if [ -n "$GENERATED_ADMIN_PASSWORD" ]; then
  FIRST_RUN_FILE="$CONFIG_DIR/FIRST-RUN-ADMIN.txt"
  umask 077
  cat > "$FIRST_RUN_FILE" <<EOF
Eyeofhorus first admin (generated at install; delete this file after sign-in)
Web UI:   http://localhost:$APP_PORT
Email:    $ADMIN_EMAIL
Password: $GENERATED_ADMIN_PASSWORD
EOF
  chmod 600 "$FIRST_RUN_FILE"
fi

echo
echo "Eyeofhorus is installed and running."
echo "  Web UI : http://localhost:$APP_PORT"
[ -n "$ADMIN_EMAIL" ] && echo "  Admin  : $ADMIN_EMAIL"
if [ -n "$GENERATED_ADMIN_PASSWORD" ] && [ "$FROM_PKG" = "0" ]; then
  echo "  Admin password (generated, shown once): $GENERATED_ADMIN_PASSWORD"
fi
[ -n "$FIRST_RUN_FILE" ] && echo "  First-run admin file (mode 600, delete after sign-in): $FIRST_RUN_FILE"
echo "  Control: $INSTALL_DIR/bin/eyeofhorusctl {start|stop|restart|status|logs}"
echo "  Remove : $INSTALL_DIR/uninstall.sh"
if [ "$USE_LAUNCHD" = "none" ]; then
  echo "  Note   : no launchd service; Eyeofhorus will not auto-start on boot."
fi
