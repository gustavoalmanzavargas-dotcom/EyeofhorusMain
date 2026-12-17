#!/usr/bin/env bash
# Eyeofhorus one-click installer for Linux (x86_64).
#
# Everything is bundled in this tarball: Node.js runtime, PostgreSQL server
# binaries, the built app and its production dependencies. No prerequisites
# and no downloads at install time.
#
#   sudo ./install.sh                 # system install + systemd units
#   ./install.sh --prefix ~/eyeofhorus  # user install, no root needed
#
# Options:
#   --prefix DIR        Install everything under DIR (data/config inside DIR)
#   --port N            Web UI port (default 3000)
#   --pg-port N         Bundled PostgreSQL port, localhost only (default 55432)
#   --admin-email E     First admin email (or EYEOFHORUS_ADMIN_EMAIL)
#   --non-interactive   Never prompt (admin password from
#                       EYEOFHORUS_ADMIN_PASSWORD; generated + printed if unset)
#   --no-start          Install files + database but do not start services
#   --no-systemd        Do not install systemd units (system mode)
#
# Re-running is safe: existing data and generated secrets are kept.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PREFIX=""
APP_PORT="${EYEOFHORUS_PORT:-3000}"
PG_PORT="${EYEOFHORUS_PG_PORT:-55432}"
ADMIN_EMAIL="${EYEOFHORUS_ADMIN_EMAIL:-${ADMIN_EMAIL:-}}"
ADMIN_PASSWORD="${EYEOFHORUS_ADMIN_PASSWORD:-${ADMIN_PASSWORD:-}}"
NON_INTERACTIVE=0
NO_START=0
WANT_SYSTEMD=1

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --port) APP_PORT="$2"; shift 2 ;;
    --pg-port) PG_PORT="$2"; shift 2 ;;
    --admin-email) ADMIN_EMAIL="$2"; shift 2 ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    --no-start) NO_START=1; shift ;;
    --no-systemd) WANT_SYSTEMD=0; shift ;;
    -h|--help) sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
done

case "$(uname -m)" in
  x86_64|amd64) ;;
  *) echo "This bundle is for Linux x86_64; this machine is $(uname -m)." >&2; exit 1 ;;
esac

for f in app/dist/server.cjs app/dist/index.html runtime/node/bin/node runtime/postgres/bin/postgres runtime/postgres/bin/initdb runtime/postgres/bin/pg_ctl; do
  [ -e "$SRC_DIR/$f" ] || { echo "Bundle is incomplete: missing $f" >&2; exit 1; }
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
  RUN_DIR="$INSTALL_DIR/run"
  SERVICE_USER="$(id -un)"
  USE_SYSTEMD=0
else
  MODE="system"
  if [ "$(id -u)" != "0" ]; then
    echo "System install needs root. Re-run with sudo, or use --prefix DIR for a user install." >&2
    exit 1
  fi
  INSTALL_DIR="/opt/eyeofhorus"
  DATA_DIR="/var/lib/eyeofhorus"
  CONFIG_DIR="/etc/eyeofhorus"
  LOG_DIR="/var/log/eyeofhorus"
  RUN_DIR="/run/eyeofhorus"
  SERVICE_USER="eyeofhorus"
  USE_SYSTEMD=0
  if [ "$WANT_SYSTEMD" = "1" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    USE_SYSTEMD=1
  fi
fi
PGDATA="$DATA_DIR/postgres"
CONFIG_FILE="$CONFIG_DIR/eyeofhorus.env"
NODE_BIN="$INSTALL_DIR/runtime/node/bin/node"
PG_BIN="$INSTALL_DIR/runtime/postgres/bin"

echo "Installing Eyeofhorus ($MODE mode)"
echo "  install : $INSTALL_DIR"
echo "  data    : $DATA_DIR"
echo "  config  : $CONFIG_FILE"
echo "  web UI  : http://localhost:$APP_PORT"
echo "  postgres: 127.0.0.1:$PG_PORT (bundled, localhost only)"

# --- Service user (system mode) ---------------------------------------------
if [ "$MODE" = "system" ] && ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER" 2>/dev/null \
    || useradd --system --home-dir "$DATA_DIR" --shell /sbin/nologin "$SERVICE_USER"
  echo "Created system user $SERVICE_USER"
fi

as_service_user() {
  if [ "$(id -u)" = "0" ] && [ "$SERVICE_USER" != "root" ]; then
    runuser -u "$SERVICE_USER" -- "$@"
  else
    "$@"
  fi
}

# Stop a previous install before replacing binaries (data is untouched).
if [ -x "$INSTALL_DIR/bin/eyeofhorusctl" ] && [ -f "$INSTALL_DIR/.install.conf" ]; then
  echo "Existing install found; stopping services for upgrade (data kept)..."
  "$INSTALL_DIR/bin/eyeofhorusctl" stop >/dev/null 2>&1 || true
fi

# --- Copy bundle --------------------------------------------------------------
mkdir -p "$INSTALL_DIR" "$DATA_DIR" "$CONFIG_DIR" "$LOG_DIR" "$RUN_DIR"
# Replace app + runtime wholesale; never touch data/config here.
rm -rf "$INSTALL_DIR/app" "$INSTALL_DIR/runtime" "$INSTALL_DIR/bin"
cp -R --preserve=mode,timestamps "$SRC_DIR/app" "$INSTALL_DIR/app"
cp -R --preserve=mode,timestamps "$SRC_DIR/runtime" "$INSTALL_DIR/runtime"
mkdir -p "$INSTALL_DIR/bin"
cp -R --preserve=mode,timestamps "$SRC_DIR/eyeofhorusctl.sh" "$INSTALL_DIR/bin/eyeofhorusctl"
cp -R --preserve=mode,timestamps "$SRC_DIR/uninstall.sh" "$INSTALL_DIR/uninstall.sh"
[ -f "$SRC_DIR/VERSION" ] && cp -R --preserve=mode,timestamps "$SRC_DIR/VERSION" "$INSTALL_DIR/VERSION"
[ -f "$SRC_DIR/README-LINUX.md" ] && cp -R --preserve=mode,timestamps "$SRC_DIR/README-LINUX.md" "$INSTALL_DIR/README-LINUX.md"
chmod +x "$INSTALL_DIR/bin/eyeofhorusctl" "$INSTALL_DIR/uninstall.sh" \
  "$NODE_BIN" "$PG_BIN"/* 2>/dev/null || true
touch "$INSTALL_DIR/.eyeofhorus-install"

cat > "$INSTALL_DIR/.install.conf" <<EOF
# Written by install.sh -- paths for eyeofhorusctl/uninstall. No secrets here.
MODE=$MODE
INSTALL_DIR=$INSTALL_DIR
DATA_DIR=$DATA_DIR
PGDATA=$PGDATA
CONFIG_DIR=$CONFIG_DIR
CONFIG_FILE=$CONFIG_FILE
LOG_DIR=$LOG_DIR
RUN_DIR=$RUN_DIR
APP_PORT=$APP_PORT
PG_PORT=$PG_PORT
SERVICE_USER=$SERVICE_USER
USE_SYSTEMD=$USE_SYSTEMD
ADMIN_EMAIL=$ADMIN_EMAIL
EOF
chmod 644 "$INSTALL_DIR/.install.conf"

# --- Secrets + config (generated once, kept on re-run) -----------------------
gen_secret() { # bytes -> base64, no shell-hostile chars
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 "$1" | tr -d '\n'
  else
    head -c "$1" /dev/urandom | base64 | tr -d '\n'
  fi
}

FRESH_CONFIG=0
if [ -f "$CONFIG_FILE" ]; then
  echo "Keeping existing config/secrets in $CONFIG_FILE"
  # Recover the DB password so a fresh cluster (data wiped manually) matches.
  DB_PASSWORD="$(sed -n 's|^DATABASE_URL=postgres://eyeofhorus:\([^@]*\)@.*|\1|p' "$CONFIG_FILE" | head -n1)"
  [ -n "$DB_PASSWORD" ] || DB_PASSWORD="$(gen_secret 24 | tr -dc 'A-Za-z0-9' | head -c 32)"
else
  FRESH_CONFIG=1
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
if [ ! -d "$PGDATA/base" ]; then
  NEED_ADMIN_SEED=1
fi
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
  # Append seed credentials (removed after first successful boot).
  grep -v '^ADMIN_EMAIL=\|^ADMIN_PASSWORD=' "$CONFIG_FILE" > "$CONFIG_FILE.tmp" || true
  printf 'ADMIN_EMAIL=%s\nADMIN_PASSWORD=%s\n' "$ADMIN_EMAIL" "$ADMIN_PASSWORD" >> "$CONFIG_FILE.tmp"
  mv "$CONFIG_FILE.tmp" "$CONFIG_FILE"
  chmod 600 "$CONFIG_FILE"
  sed -i "s|^ADMIN_EMAIL=.*|ADMIN_EMAIL=$ADMIN_EMAIL|" "$INSTALL_DIR/.install.conf"
fi

# --- Ownership ------------------------------------------------------------------
if [ "$MODE" = "system" ]; then
  chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR" "$LOG_DIR" "$RUN_DIR"
  chown -R "$SERVICE_USER:$SERVICE_USER" "$CONFIG_DIR"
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
  PWFILE="$(mktemp)"
  printf '%s' "$DB_PASSWORD" > "$PWFILE"
  chmod 600 "$PWFILE"
  [ "$MODE" = "system" ] && chown "$SERVICE_USER:$SERVICE_USER" "$PWFILE"
  # initdb creates superuser "eyeofhorus" and a database of the same name.
  as_service_user "$PG_BIN/initdb" -D "$PGDATA" -U eyeofhorus \
    --auth-host=scram-sha-256 --auth-local=trust \
    --pwfile="$PWFILE" -E UTF8 --locale=C.UTF-8 >/dev/null 2>&1 \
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
  [ "$MODE" = "system" ] && chown "$SERVICE_USER:$SERVICE_USER" "$PGDATA/postgresql.conf" "$PGDATA/pg_hba.conf"
fi

# --- systemd units ------------------------------------------------------------------
if [ "$USE_SYSTEMD" = "1" ]; then
  cat > /etc/systemd/system/eyeofhorus-postgres.service <<EOF
[Unit]
Description=Eyeofhorus bundled PostgreSQL
After=network.target

[Service]
Type=forking
User=$SERVICE_USER
Group=$SERVICE_USER
ExecStart=$PG_BIN/pg_ctl -D $PGDATA -l $LOG_DIR/postgresql.log -w -t 60 start
ExecStop=$PG_BIN/pg_ctl -D $PGDATA -m fast -w stop
Restart=on-failure
RestartSec=5
RuntimeDirectory=eyeofhorus
RuntimeDirectoryMode=0755

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/eyeofhorus.service <<EOF
[Unit]
Description=Eyeofhorus console
After=network.target eyeofhorus-postgres.service
Requires=eyeofhorus-postgres.service

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$INSTALL_DIR/app
EnvironmentFile=$CONFIG_FILE
ExecStart=$NODE_BIN dist/server.cjs
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable eyeofhorus-postgres.service eyeofhorus.service >/dev/null
  echo "Installed + enabled systemd units: eyeofhorus-postgres, eyeofhorus"
elif [ "$MODE" = "system" ]; then
  echo "Note: systemd not detected; services will run directly."
  echo "      Start/stop with: $INSTALL_DIR/bin/eyeofhorusctl start|stop"
fi

# --- Ensure application database exists ---------------------------------------------
# initdb creates only postgres/template databases. Create "eyeofhorus" using
# the bundled Node + the app's pg driver (no psql in the bundle).
ensure_database() {
  # Start PostgreSQL alone first.
  if [ "$USE_SYSTEMD" = "1" ]; then
    systemctl start eyeofhorus-postgres.service
  else
    as_service_user "$PG_BIN/pg_ctl" -D "$PGDATA" -l "$LOG_DIR/postgresql.log" -w -t 60 start >/dev/null 2>&1 || true
  fi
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
}

# --- Start + verify -------------------------------------------------------------------
ensure_database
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

echo
echo "Eyeofhorus is installed and running."
echo "  Web UI : http://localhost:$APP_PORT"
[ -n "$ADMIN_EMAIL" ] && echo "  Admin  : $ADMIN_EMAIL"
if [ -n "$GENERATED_ADMIN_PASSWORD" ]; then
  echo "  Admin password (generated, shown once): $GENERATED_ADMIN_PASSWORD"
fi
echo "  Control: $INSTALL_DIR/bin/eyeofhorusctl {start|stop|restart|status|logs}"
echo "  Remove : $INSTALL_DIR/uninstall.sh"
