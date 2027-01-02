#!/usr/bin/env bash
# Cyverax Horus Shield one-click installer for Linux (x86_64).
#
# Everything is bundled in this tarball: Node.js runtime, PostgreSQL server
# binaries, the built app and its production dependencies. No prerequisites
# and no downloads at install time (fully offline install + run).
#
#   sudo ./install.sh                 # system install + systemd units
#   ./install.sh --prefix ~/eyeofhorus  # user install, no root needed
#
# Options:
#   --prefix DIR        Install everything under DIR (data/config inside DIR)
#   --port N            Web UI port (default 3000; existing install's port
#                       is kept on upgrade/repair unless --port is given)
#   --pg-port N         Bundled PostgreSQL port, localhost only (default
#                       55432; existing port kept on upgrade/repair)
#   --non-interactive   Never prompt (the installer never prompts for an
#                       admin account; see below)
#   --no-start          Install files + database but do not start services
#   --no-systemd        Do not install systemd units (system mode)
#   --no-backup         Skip the pre-upgrade data backup (not recommended)
#   --tls               Serve the console over HTTPS with a certificate
#                       issued by Cyverax Horus Shield's own internal CA (DEFAULT;
#                       https://<lan-ip>:<port>). The CA is generated on
#                       first boot in <config>/ca and persists across
#                       upgrade/repair; install its root certificate on
#                       operator workstations for a warning-free browser
#                       (docs/CA.md). Agents trust it automatically.
#   --oracle-ai=MODE    Oracle AI: auto|basic|gpu|ram (default auto:
#                       GPU if VRAM fits, else RAM, else basic)
#   --oracle-model=ID   Catalog model (qwen3-4b default; also qwen3-8b,
#                       llama-3.2-3b, mistral-7b, gemma-3-4b,
#                       phi-4-mini, smollm3-3b)
#   --oracle-download   Download the selected model on first boot
#                       (pinned + SHA-256 verified; failure = basic)
#   --oracle-accept-license=ID  Accept Llama/Gemma terms for that model
#   --no-tls            Serve plain HTTP instead (e.g. behind your own
#                       TLS reverse proxy). Remembered on upgrade.
#   --regen-tls-cert    Re-issue the console TLS certificate from the
#                       internal CA on next start (root CA unchanged,
#                       agents keep working)
#   --upgrade/--repair  Accepted for clarity: re-running the installer is
#                       always an in-place upgrade/repair that keeps data,
#                       config and secrets and restores missing/broken
#                       program files.
#
# First account: the installer does NOT ask for or seed an admin. When the
# install finishes, open the web UI and create the first administrator
# account there (email + password, click create, you are in). That setup
# screen exists only while no admin account exists and closes permanently
# once the first admin is created. Because whoever opens an unconfigured
# console first can claim that account, complete setup immediately after
# installing and do not expose the console publicly before setup is done.
#
# Upgrade/repair: existing data, config and secrets are preserved, a cold
# backup of data+config is taken first (unless --no-backup), program files
# are staged and swapped, and a failed upgrade rolls back to the previous
# program files and config.
set -euo pipefail
umask 022

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PREFIX=""
APP_PORT="${EYEOFHORUS_PORT:-3000}"
PG_PORT="${EYEOFHORUS_PG_PORT:-55432}"
PORT_EXPLICIT=0; [ -n "${EYEOFHORUS_PORT:-}" ] && PORT_EXPLICIT=1
PG_PORT_EXPLICIT=0; [ -n "${EYEOFHORUS_PG_PORT:-}" ] && PG_PORT_EXPLICIT=1
NON_INTERACTIVE=0
NO_START=0
WANT_SYSTEMD=1
NO_BACKUP=0
WANT_TLS=1
TLS_EXPLICIT=0
REGEN_TLS_CERT=0
ORACLE_AI="${ORACLE_AI_MODE:-}"
ORACLE_MODEL="${ORACLE_AI_MODEL:-}"
ORACLE_DOWNLOAD=0
ORACLE_ACCEPT_LICENSE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --port) APP_PORT="$2"; PORT_EXPLICIT=1; shift 2 ;;
    --pg-port) PG_PORT="$2"; PG_PORT_EXPLICIT=1; shift 2 ;;
    --admin-email)
      echo "Note: --admin-email is ignored. The installer does not seed an admin;" >&2
      echo "      create the first account in the web UI after install." >&2
      shift 2 ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    --no-start) NO_START=1; shift ;;
    --no-systemd) WANT_SYSTEMD=0; shift ;;
    --no-backup) NO_BACKUP=1; shift ;;
    --tls) WANT_TLS=1; TLS_EXPLICIT=1; shift ;;
    --no-tls) WANT_TLS=0; TLS_EXPLICIT=1; shift ;;
    --regen-tls-cert) REGEN_TLS_CERT=1; WANT_TLS=1; TLS_EXPLICIT=1; shift ;;
    --oracle-ai=*) ORACLE_AI="${1#--oracle-ai=}"; shift ;;
    --oracle-ai) ORACLE_AI="$2"; shift 2 ;;
    --oracle-model=*) ORACLE_MODEL="${1#--oracle-model=}"; shift ;;
    --oracle-model) ORACLE_MODEL="$2"; shift 2 ;;
    --oracle-download) ORACLE_DOWNLOAD=1; shift ;;
    --oracle-accept-license=*) ORACLE_ACCEPT_LICENSE="${1#--oracle-accept-license=}"; shift ;;
    --upgrade|--repair) shift ;;
    -h|--help) sed -n '2,42p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
done
export NON_INTERACTIVE

valid_port() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
valid_port "$APP_PORT" || { echo "Invalid --port: $APP_PORT" >&2; exit 2; }
valid_port "$PG_PORT" || { echo "Invalid --pg-port: $PG_PORT" >&2; exit 2; }
[ "$APP_PORT" != "$PG_PORT" ] || { echo "--port and --pg-port must differ." >&2; exit 2; }

case "$(uname -m)" in
  x86_64|amd64) ;;
  *) echo "This bundle is for Linux x86_64; this machine is $(uname -m)." >&2; exit 1 ;;
esac

for f in app/dist/server.cjs app/dist/index.html runtime/node/bin/node \
         runtime/postgres/bin/postgres runtime/postgres/bin/initdb \
         runtime/postgres/bin/pg_ctl eyeofhorusctl.sh uninstall.sh \
         gen-self-signed-cert.cjs; do
  [ -e "$SRC_DIR/$f" ] || { echo "Bundle is incomplete: missing $f" >&2; exit 1; }
done
SRC_NODE="$SRC_DIR/runtime/node/bin/node"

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
BACKUP_DIR="$DATA_DIR/backups"

if [ "$SRC_DIR" = "$INSTALL_DIR" ]; then
  echo "Do not run the installer from inside the install directory." >&2
  echo "Extract the bundle elsewhere and re-run; data/config are kept." >&2
  exit 1
fi

# Read one KEY=value from an existing .install.conf / env file without
# sourcing it (values may be quoted; the file is data, not code).
conf_get() { # file key
  [ -f "$1" ] || return 0
  sed -n "s/^$2=//p" "$1" | head -n 1 | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//"
}

EXISTING=0
[ -f "$INSTALL_DIR/.install.conf" ] && EXISTING=1
[ -d "$PGDATA/base" ] && EXISTING=1
OLD_VERSION=""
[ -f "$INSTALL_DIR/VERSION" ] && OLD_VERSION="$(head -n 1 "$INSTALL_DIR/VERSION")"
NEW_VERSION=""
[ -f "$SRC_DIR/VERSION" ] && NEW_VERSION="$(head -n 1 "$SRC_DIR/VERSION")"

# Upgrade/repair keeps the existing ports unless explicitly overridden, so
# config, PostgreSQL and eyeofhorusctl never disagree after a re-run.
if [ "$EXISTING" = "1" ]; then
  if [ "$PORT_EXPLICIT" = "0" ]; then
    _p="$(conf_get "$INSTALL_DIR/.install.conf" APP_PORT)"
    [ -n "$_p" ] || _p="$(conf_get "$CONFIG_FILE" PORT)"
    if valid_port "${_p:-}"; then APP_PORT="$_p"; fi
  fi
  if [ "$PG_PORT_EXPLICIT" = "0" ]; then
    _p="$(conf_get "$INSTALL_DIR/.install.conf" PG_PORT)"
    if valid_port "${_p:-}"; then PG_PORT="$_p"; fi
  fi
fi

if [ "$EXISTING" = "1" ] && [ "$TLS_EXPLICIT" = "0" ]; then
  _tls="$(conf_get "$INSTALL_DIR/.install.conf" TLS_ENABLED)"
  if [ "$_tls" = "0" ]; then WANT_TLS=0; fi
fi
SCHEME="http"; [ "$WANT_TLS" = "1" ] && SCHEME="https"
LAN_IP="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -v '^127\.' | head -n 1 || true)"

if [ "$EXISTING" = "1" ]; then
  echo "Upgrading/repairing existing Cyverax Horus Shield install ($MODE mode)${OLD_VERSION:+: $OLD_VERSION}${NEW_VERSION:+ -> $NEW_VERSION}"
else
  echo "Installing Cyverax Horus Shield ($MODE mode)${NEW_VERSION:+: $NEW_VERSION}"
fi
echo "  install : $INSTALL_DIR"
echo "  data    : $DATA_DIR"
echo "  config  : $CONFIG_FILE"
echo "  web UI  : $SCHEME://localhost:$APP_PORT${LAN_IP:+  ($SCHEME://$LAN_IP:$APP_PORT)}"
echo "  postgres: 127.0.0.1:$PG_PORT (bundled, localhost only)"

# --- Service user (system mode) ---------------------------------------------
if [ "$MODE" = "system" ] && ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER" 2>/dev/null \
    || useradd --system --home-dir "$DATA_DIR" --shell /sbin/nologin "$SERVICE_USER"
  echo "Created system user $SERVICE_USER"
fi

as_service_user() {
  if [ "$(id -u)" = "0" ] && [ "$SERVICE_USER" != "root" ]; then
    # Run from / : the operator cwd (e.g. /root or a 0770 home) may be
    # untraversable by the service user, which breaks node -e package
    # lookup (EACCES walking up for package.json). All callers pass
    # absolute paths.
    ( cd / && runuser -u "$SERVICE_USER" -- "$@" )
  else
    "$@"
  fi
}
# v0.24.1 hotfix: bundles built under a restrictive umask shipped 0770
# root-owned directories; preserving those modes left the service user
# unable to traverse to initdb ("runuser: ... Permission denied").
# Normalize program-file modes explicitly (dirs/executables 755, files
# 644; secrets live in $CONFIG_DIR, never in the program tree), then
# prove the service user can execute the binaries before initdb runs.
normalize_modes() { # dir
  find "$1" -type d -exec chmod g-s {} + -exec chmod 755 {} +
  find "$1" -type f -perm /111 -exec chmod 755 {} +
  find "$1" -type f ! -perm /111 -exec chmod 644 {} +
}
verify_service_user_can_execute() { # program-root
  for _bin in "$1/runtime/postgres/bin/initdb" \
              "$1/runtime/postgres/bin/postgres" \
              "$1/runtime/postgres/bin/pg_ctl" \
              "$1/runtime/node/bin/node"; do
    if ! as_service_user test -x "$_bin"; then
      echo "Service user $SERVICE_USER cannot execute $_bin" >&2
      ls -ld "$INSTALL_DIR" "$1" "$1/runtime" "$1/runtime/postgres" \
             "$1/runtime/postgres/bin" "$_bin" >&2 2>/dev/null || true
      echo "Check directory traversal permissions on the path above." >&2
      exit 1
    fi
  done
  if ! as_service_user test -r "$1/app/dist/server.cjs"; then
    echo "Service user $SERVICE_USER cannot read $1/app/dist/server.cjs" >&2
    exit 1
  fi
}

# Is a pid really our app/postgres? Guards against killing a recycled pid.
pid_is_ours() {
  [ -n "${1:-}" ] && [ -r "/proc/$1/cmdline" ] || return 1
  tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q "server.cjs"
}
pg_is_ours() {
  [ -n "${1:-}" ] && [ -r "/proc/$1/cmdline" ] || return 1
  tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -qF "$PGDATA"
}

WAS_RUNNING=0
if [ -f "$RUN_DIR/app.pid" ] && pid_is_ours "$(cat "$RUN_DIR/app.pid" 2>/dev/null)"; then
  WAS_RUNNING=1
fi
if [ -f "$PGDATA/postmaster.pid" ] && pg_is_ours "$(head -n 1 "$PGDATA/postmaster.pid" 2>/dev/null)"; then
  WAS_RUNNING=1
fi

SUCCESS=0
SWAPPED=0
STOPPED_EXISTING=0
STAGE_DIR="$INSTALL_DIR/.stage-$$"
PREV_DIR="$INSTALL_DIR/.previous-$$"

restart_old_if_needed() {
  if [ "$WAS_RUNNING" = "1" ] && [ -x "$INSTALL_DIR/bin/eyeofhorusctl" ]; then
    echo "Restarting previous install..." >&2
    "$INSTALL_DIR/bin/eyeofhorusctl" start >/dev/null 2>&1 || true
  fi
}

rollback() {
  [ "$SUCCESS" = "1" ] && return 0
  set +e
  echo "Install failed; rolling back to the previous program files/config." >&2
  if [ -x "$INSTALL_DIR/bin/eyeofhorusctl" ]; then
    "$INSTALL_DIR/bin/eyeofhorusctl" stop >/dev/null 2>&1
  fi
  if [ "$SWAPPED" = "1" ] && [ -d "$PREV_DIR" ]; then
    rm -rf "$INSTALL_DIR/app" "$INSTALL_DIR/runtime" "$INSTALL_DIR/bin"
    for d in app runtime bin; do
      [ -e "$PREV_DIR/$d" ] && mv "$PREV_DIR/$d" "$INSTALL_DIR/$d"
    done
    for f in uninstall.sh VERSION README-LINUX.md; do
      [ -e "$PREV_DIR/$f" ] && mv "$PREV_DIR/$f" "$INSTALL_DIR/$f"
    done
    [ -f "$PREV_DIR/.install.conf.bak" ] && cp "$PREV_DIR/.install.conf.bak" "$INSTALL_DIR/.install.conf"
    if [ -f "$PREV_DIR/eyeofhorus.env.bak" ]; then
      mkdir -p "$CONFIG_DIR"
      cp "$PREV_DIR/eyeofhorus.env.bak" "$CONFIG_FILE"; chmod 600 "$CONFIG_FILE"
    fi
    if [ -f "$PREV_DIR/postgresql.conf.bak" ] && [ -d "$PGDATA" ]; then
      cp "$PREV_DIR/postgresql.conf.bak" "$PGDATA/postgresql.conf"
    fi
    rm -rf "$PREV_DIR"
  fi
  rm -rf "$STAGE_DIR"
  if [ "$STOPPED_EXISTING" = "1" ]; then restart_old_if_needed; fi
  set -e
}
trap rollback EXIT

# --- Stop a previous install before replacing binaries -----------------------
stop_existing() {
  if [ -x "$INSTALL_DIR/bin/eyeofhorusctl" ] && [ -f "$INSTALL_DIR/.install.conf" ]; then
    "$INSTALL_DIR/bin/eyeofhorusctl" stop >/dev/null 2>&1 || true
  fi
  if [ -f /etc/systemd/system/eyeofhorus.service ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop eyeofhorus.service eyeofhorus-postgres.service >/dev/null 2>&1 || true
  fi
  # Direct fallbacks for a broken/missing ctl (repair case).
  if [ -f "$RUN_DIR/app.pid" ]; then
    _pid="$(cat "$RUN_DIR/app.pid" 2>/dev/null || true)"
    if pid_is_ours "$_pid"; then
      kill "$_pid" 2>/dev/null || true
      for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        kill -0 "$_pid" 2>/dev/null || break; sleep 1
      done
      kill -9 "$_pid" 2>/dev/null || true
    fi
    rm -f "$RUN_DIR/app.pid"
  fi
  if [ -d "$PGDATA/base" ] && [ -x "$PG_BIN/pg_ctl" ]; then
    as_service_user "$PG_BIN/pg_ctl" -D "$PGDATA" -m fast -w -t 30 stop >/dev/null 2>&1 || true
  fi
  if [ -f "$PGDATA/postmaster.pid" ]; then
    _pid="$(head -n 1 "$PGDATA/postmaster.pid" 2>/dev/null || true)"
    if pg_is_ours "$_pid"; then
      kill "$_pid" 2>/dev/null || true
      for _i in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$_pid" 2>/dev/null || break; sleep 1
      done
    fi
  fi
}
if [ "$EXISTING" = "1" ]; then
  echo "Existing install found; stopping services (data kept)..."
  stop_existing
  STOPPED_EXISTING=1
  if [ -f "$PGDATA/postmaster.pid" ] && pg_is_ours "$(head -n 1 "$PGDATA/postmaster.pid" 2>/dev/null)"; then
    echo "Could not stop the existing PostgreSQL; aborting before changing anything." >&2
    exit 1
  fi
fi

# --- Port conflicts (a stranger on our ports must fail before the swap) -----
port_listening() {
  "$SRC_NODE" -e '
    const net = require("net");
    const s = net.connect(Number(process.argv[1]), "127.0.0.1");
    s.setTimeout(1500);
    s.on("connect", () => { s.end(); process.exit(0); });
    s.on("timeout", () => { s.destroy(); process.exit(1); });
    s.on("error", () => process.exit(1));
  ' "$1" >/dev/null 2>&1
}
for _p in "$APP_PORT" "$PG_PORT"; do
  if port_listening "$_p"; then
    echo "Port $_p is already in use by another process; aborting." >&2
    echo "Free the port or re-run with --port/--pg-port." >&2
    exit 1
  fi
done

# --- Pre-upgrade cold backup (data + config, services stopped) --------------
# The bundled PostgreSQL ships no pg_dump, so backups are a stopped-cluster
# snapshot: manifest.txt + config/eyeofhorus.env + postgres/ (the cluster).
# The archive contains secrets: mode 600, treat it like the database.
make_backup() { # output-file label
  _out="$1"
  mkdir -p "$BACKUP_DIR"
  _tmp="$(mktemp -d "$BACKUP_DIR/.tmp-XXXXXX")"
  mkdir -p "$_tmp/config"
  {
    echo "format=1"
    echo "label=$2"
    echo "created=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "version=${OLD_VERSION:-unknown}"
    echo "app_port=$APP_PORT"
    echo "pg_port=$PG_PORT"
  } > "$_tmp/manifest.txt"
  [ -f "$CONFIG_FILE" ] && cp "$CONFIG_FILE" "$_tmp/config/eyeofhorus.env"
  [ -d "$CONFIG_DIR/tls" ] && cp -R "$CONFIG_DIR/tls" "$_tmp/config/tls"
  [ -d "$CONFIG_DIR/ca" ] && cp -R "$CONFIG_DIR/ca" "$_tmp/config/ca"
  ( umask 077; tar -czf "$_out.tmp" -C "$_tmp" manifest.txt config -C "$DATA_DIR" postgres )
  mv "$_out.tmp" "$_out"
  chmod 600 "$_out"
  rm -rf "$_tmp"
}
if [ "$EXISTING" = "1" ] && [ -d "$PGDATA/base" ] && [ "$NO_BACKUP" = "0" ]; then
  _bk="$BACKUP_DIR/pre-upgrade-$(date +%Y%m%d-%H%M%S).tar.gz"
  echo "Backing up existing data+config to $_bk ..."
  if ! make_backup "$_bk" pre-upgrade; then
    echo "Pre-upgrade backup failed; aborting before changing program files." >&2
    echo "Fix the cause, or re-run with --no-backup to proceed without one." >&2
    exit 1
  fi
  # Keep the newest 5 pre-upgrade backups.
  ls -t "$BACKUP_DIR"/pre-upgrade-*.tar.gz 2>/dev/null | tail -n +6 | while read -r _old; do
    rm -f "$_old"
  done
fi

# --- Stage + swap program files (data/config untouched here) -----------------
mkdir -p "$INSTALL_DIR" "$DATA_DIR" "$CONFIG_DIR" "$LOG_DIR" "$RUN_DIR"
rm -rf "$STAGE_DIR" "$PREV_DIR"
mkdir -p "$STAGE_DIR/bin" "$PREV_DIR"
cp -R --preserve=mode,timestamps "$SRC_DIR/app" "$STAGE_DIR/app"
cp -R --preserve=mode,timestamps "$SRC_DIR/runtime" "$STAGE_DIR/runtime"
cp --preserve=mode,timestamps "$SRC_DIR/eyeofhorusctl.sh" "$STAGE_DIR/bin/eyeofhorusctl"
cp --preserve=mode,timestamps "$SRC_DIR/gen-self-signed-cert.cjs" "$STAGE_DIR/bin/gen-self-signed-cert.cjs"
cp --preserve=mode,timestamps "$SRC_DIR/uninstall.sh" "$STAGE_DIR/uninstall.sh"
[ -f "$SRC_DIR/VERSION" ] && cp --preserve=mode,timestamps "$SRC_DIR/VERSION" "$STAGE_DIR/VERSION"
[ -f "$SRC_DIR/README-LINUX.md" ] && cp --preserve=mode,timestamps "$SRC_DIR/README-LINUX.md" "$STAGE_DIR/README-LINUX.md"
chmod 755 "$STAGE_DIR/bin/eyeofhorusctl" "$STAGE_DIR/uninstall.sh" \
  "$STAGE_DIR/runtime/node/bin/node" "$STAGE_DIR/runtime/postgres/bin"/* 2>/dev/null || true
normalize_modes "$STAGE_DIR"
# The install dir itself may pre-exist as 0770 from a failed restrictive-
# umask install (rollback emptied it); the service user must traverse it.
chmod 755 "$INSTALL_DIR"
verify_service_user_can_execute "$STAGE_DIR"
# Verify the staged copy before it replaces anything (repair + upgrade).
for f in app/dist/server.cjs app/dist/index.html runtime/node/bin/node \
         runtime/postgres/bin/postgres bin/eyeofhorusctl uninstall.sh; do
  [ -e "$STAGE_DIR/$f" ] || { echo "Staged copy is incomplete: missing $f" >&2; exit 1; }
done
# Save copies the rollback needs.
[ -f "$INSTALL_DIR/.install.conf" ] && cp "$INSTALL_DIR/.install.conf" "$PREV_DIR/.install.conf.bak"
[ -f "$CONFIG_FILE" ] && cp "$CONFIG_FILE" "$PREV_DIR/eyeofhorus.env.bak"
[ -f "$PGDATA/postgresql.conf" ] && cp "$PGDATA/postgresql.conf" "$PREV_DIR/postgresql.conf.bak"
for d in app runtime bin; do
  [ -e "$INSTALL_DIR/$d" ] && mv "$INSTALL_DIR/$d" "$PREV_DIR/$d"
done
for f in uninstall.sh VERSION README-LINUX.md; do
  [ -e "$INSTALL_DIR/$f" ] && mv "$INSTALL_DIR/$f" "$PREV_DIR/$f"
done
SWAPPED=1
for d in app runtime bin; do mv "$STAGE_DIR/$d" "$INSTALL_DIR/$d"; done
for f in uninstall.sh VERSION README-LINUX.md; do
  [ -e "$STAGE_DIR/$f" ] && mv "$STAGE_DIR/$f" "$INSTALL_DIR/$f"
done
rm -rf "$STAGE_DIR"
touch "$INSTALL_DIR/.eyeofhorus-install"

# .install.conf: paths for eyeofhorusctl/uninstall. No secrets. Values are
# shell-quoted so install paths containing spaces survive sourcing.
{
  echo "# Written by install.sh -- paths for eyeofhorusctl/uninstall. No secrets here."
  printf 'MODE=%q\n' "$MODE"
  printf 'INSTALL_DIR=%q\n' "$INSTALL_DIR"
  printf 'DATA_DIR=%q\n' "$DATA_DIR"
  printf 'PGDATA=%q\n' "$PGDATA"
  printf 'CONFIG_DIR=%q\n' "$CONFIG_DIR"
  printf 'CONFIG_FILE=%q\n' "$CONFIG_FILE"
  printf 'LOG_DIR=%q\n' "$LOG_DIR"
  printf 'RUN_DIR=%q\n' "$RUN_DIR"
  printf 'APP_PORT=%q\n' "$APP_PORT"
  printf 'PG_PORT=%q\n' "$PG_PORT"
  printf 'SERVICE_USER=%q\n' "$SERVICE_USER"
  printf 'USE_SYSTEMD=%q\n' "$USE_SYSTEMD"
  printf 'TLS_ENABLED=%q\n' "$WANT_TLS"
  printf 'TLS_CERT_FILE=%q\n' "$CONFIG_DIR/tls/cert.pem"
  printf 'TLS_PIN=%q\n' ""
} > "$INSTALL_DIR/.install.conf"
chmod 644 "$INSTALL_DIR/.install.conf"

# --- Secrets + config (generated once, kept + repaired on re-run) ------------
gen_secret() { # bytes -> url-safe base64, no shell/URL-hostile chars
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 "$1" | tr '+/' '-_' | tr -d '=\n'
  else
    head -c "$1" /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
  fi
}
config_set() { # key value -- replace or append in CONFIG_FILE
  _tmp="$CONFIG_FILE.tmp.$$"
  grep -v "^$1=" "$CONFIG_FILE" > "$_tmp" 2>/dev/null || true
  printf '%s=%s\n' "$1" "$2" >> "$_tmp"
  mv "$_tmp" "$CONFIG_FILE"
  chmod 600 "$CONFIG_FILE"
}

DB_PW=""
if [ -f "$CONFIG_FILE" ]; then
  echo "Keeping existing config/secrets in $CONFIG_FILE"
  # The installer never seeds an admin: drop any stale seed lines left by
  # an older installer or a manual edit. An existing admin account lives
  # in the database and is unaffected; with no admin yet, the web UI
  # first-run setup creates it.
  if grep -q '^ADMIN_EMAIL=\|^ADMIN_PASSWORD=' "$CONFIG_FILE"; then
    grep -v '^ADMIN_EMAIL=\|^ADMIN_PASSWORD=' "$CONFIG_FILE" > "$CONFIG_FILE.tmp.$$" || true
    mv "$CONFIG_FILE.tmp.$$" "$CONFIG_FILE"
    echo "Removed stale ADMIN_EMAIL/ADMIN_PASSWORD seed lines from config."
  fi
  chmod 600 "$CONFIG_FILE"
  # Repair missing keys without touching operator values.
  [ -n "$(conf_get "$CONFIG_FILE" NODE_ENV)" ] || config_set NODE_ENV production
  if [ -z "$(conf_get "$CONFIG_FILE" JWT_SECRET)" ]; then
    config_set JWT_SECRET "$(gen_secret 48)"
    echo "Repaired config: generated missing JWT_SECRET."
  fi
  _url="$(conf_get "$CONFIG_FILE" DATABASE_URL)"
  if [ -z "$_url" ]; then
    if [ -d "$PGDATA/base" ]; then
      echo "Config has no DATABASE_URL but a database cluster exists in $PGDATA." >&2
      echo "The database password cannot be recovered from the cluster; restore" >&2
      echo "eyeofhorus.env from a backup (eyeofhorusctl restore) and re-run." >&2
      exit 1
    fi
    DB_PW="$(gen_secret 24)"
    config_set DATABASE_URL "postgres://eyeofhorus:$DB_PW@127.0.0.1:$PG_PORT/eyeofhorus"
    echo "Repaired config: generated DATABASE_URL for a fresh cluster."
  else
    DB_PW="$(printf '%s' "$_url" | sed -n 's|^postgres://eyeofhorus:\([^@]*\)@.*|\1|p')"
    # Keep DATABASE_URL's port in step with an explicit --pg-port change.
    _url_port="$(printf '%s' "$_url" | sed -n 's|^postgres://[^@]*@127\.0\.0\.1:\([0-9]*\)/.*|\1|p')"
    if [ -n "$_url_port" ] && [ "$_url_port" != "$PG_PORT" ]; then
      config_set DATABASE_URL "$(printf '%s' "$_url" | sed "s|@127\.0\.0\.1:$_url_port/|@127.0.0.1:$PG_PORT/|")"
      echo "Updated DATABASE_URL port $_url_port -> $PG_PORT."
    fi
  fi
  if [ "$(conf_get "$CONFIG_FILE" PORT)" != "$APP_PORT" ]; then
    config_set PORT "$APP_PORT"
  fi
else
  if [ -d "$PGDATA/base" ]; then
    echo "No config file, but a database cluster exists in $PGDATA." >&2
    echo "Refusing to invent new secrets that would not match the existing" >&2
    echo "database. Restore eyeofhorus.env from a backup, or uninstall with" >&2
    echo "--remove-data and install fresh." >&2
    exit 1
  fi
  DB_PW="$(gen_secret 24)"
  JWT_VALUE="$(gen_secret 48)"
  ( umask 077; cat > "$CONFIG_FILE" <<EOF
NODE_ENV=production
PORT=$APP_PORT
DATABASE_URL=postgres://eyeofhorus:$DB_PW@127.0.0.1:$PG_PORT/eyeofhorus
JWT_SECRET=$JWT_VALUE
EOF
  )
  chmod 600 "$CONFIG_FILE"
  echo "Generated per-install DB password + JWT secret in $CONFIG_FILE (mode 600)"
fi
[ -n "$DB_PW" ] || DB_PW="$(gen_secret 24)"

# --- Oracle AI (phase 67): basic always; local model optional --------------
# Detection only here: the model itself downloads from the console
# (pinned revision + SHA-256, license shown) or on first boot when
# --oracle-download is given. Restricted-license models (Llama/Gemma)
# additionally need --oracle-accept-license=<model-id>.
case "$ORACLE_AI" in ''|auto|basic|gpu|ram) ;; *)
  echo "Invalid --oracle-ai: $ORACLE_AI (auto|basic|gpu|ram)" >&2; exit 2 ;; esac
mkdir -p "$DATA_DIR/oracle-models"
config_set ORACLE_MODEL_DIR "$DATA_DIR/oracle-models"
config_set ORACLE_LLAMA_DIR "$INSTALL_DIR/runtime/llama"
[ -n "$ORACLE_AI" ] && config_set ORACLE_AI_MODE "$ORACLE_AI"
[ -n "$ORACLE_MODEL" ] && config_set ORACLE_AI_MODEL "$ORACLE_MODEL"
[ "$ORACLE_DOWNLOAD" = 1 ] && config_set ORACLE_AI_DOWNLOAD 1
[ -n "$ORACLE_ACCEPT_LICENSE" ] && config_set ORACLE_AI_ACCEPT_LICENSE "$ORACLE_ACCEPT_LICENSE"
_ram_gib=$(awk '/MemTotal/{printf "%.1f", $2/1048576}' /proc/meminfo 2>/dev/null || echo '?')
_gpu_line=$(nvidia-smi --query-gpu=name,memory.free --format=csv,noheader 2>/dev/null | head -1 || true)
echo "Oracle AI: mode=${ORACLE_AI:-auto} model=${ORACLE_MODEL:-qwen3-4b} RAM=${_ram_gib}GiB GPU=${_gpu_line:-none detected}"
echo "Oracle basic works immediately. Advanced local model: pick/download in Oracle view (license + checksum pinned), or re-run with --oracle-download."

# --- Console TLS + own Certificate Authority (phase 33) ----------------------
# The console generates its own internal CA (root + issuing) on first
# boot in $CONFIG_DIR/ca and issues the console TLS certificate from
# it; SANs cover localhost, 127.0.0.1, ::1, the hostname, LAN
# addresses and any configured public hostname, so
# https://<lan-ip>:$APP_PORT works out of the box. The installer only
# records the paths -- no self-signed cert is minted here anymore.
# Agents embed + pin the root automatically; operator browsers trust
# it after installing the root certificate (docs/CA.md). A legacy
# self-signed cert from a pre-0.33 install is backed up and replaced
# by the console at first boot.
TLS_PIN=""
TLS_FINGERPRINT=""
config_set EYEOFHORUS_CA_DIR "$CONFIG_DIR/ca"
mkdir -p "$CONFIG_DIR/ca"
chmod 700 "$CONFIG_DIR/ca" || true
if [ "$WANT_TLS" = "1" ]; then
  mkdir -p "$CONFIG_DIR/tls"
  if [ "$REGEN_TLS_CERT" = "1" ]; then
    rm -f "$CONFIG_DIR/tls/cert.pem" "$CONFIG_DIR/tls/key.pem"
    echo "Console TLS certificate will be re-issued from the internal CA on start."
  fi
  config_set EYEOFHORUS_TLS_CERT "$CONFIG_DIR/tls/cert.pem"
  config_set EYEOFHORUS_TLS_KEY "$CONFIG_DIR/tls/key.pem"
  echo "Console HTTPS enabled: certificate issued by the Cyverax Horus Shield internal CA"
  echo "  CA directory: $CONFIG_DIR/ca (generated on first boot if absent)"
else
  # Plain HTTP by operator choice: drop TLS env (CA + cert files are
  # kept so a later --tls run reuses the same CA).
  if [ -f "$CONFIG_FILE" ] && grep -q '^EYEOFHORUS_TLS_' "$CONFIG_FILE"; then
    grep -v '^EYEOFHORUS_TLS_' "$CONFIG_FILE" > "$CONFIG_FILE.tmp.$$" || true
    mv "$CONFIG_FILE.tmp.$$" "$CONFIG_FILE"; chmod 600 "$CONFIG_FILE"
  fi
  echo "TLS disabled (--no-tls): console will serve plain HTTP."
fi
# eyeofhorusctl health checks verify against the CA-issued cert
# file / root CA; no leaf pin is recorded anymore (phase 33).
{
  grep -v '^TLS_PIN=' "$INSTALL_DIR/.install.conf" || true
  printf 'TLS_PIN=%q\n' "$TLS_PIN"
} > "$INSTALL_DIR/.install.conf.tmp.$$"
mv "$INSTALL_DIR/.install.conf.tmp.$$" "$INSTALL_DIR/.install.conf"
chmod 644 "$INSTALL_DIR/.install.conf"

# --- Ownership ------------------------------------------------------------------
if [ "$MODE" = "system" ]; then
  chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR" "$LOG_DIR" "$RUN_DIR" "$CONFIG_DIR"
  chmod 700 "$DATA_DIR" "$CONFIG_DIR"
  chmod 600 "$CONFIG_FILE"
fi

# Final traversal check on the installed tree before initdb (v0.24.1).
normalize_modes "$INSTALL_DIR/app"
normalize_modes "$INSTALL_DIR/runtime"
normalize_modes "$INSTALL_DIR/bin"
chmod 755 "$INSTALL_DIR" "$INSTALL_DIR/uninstall.sh" 2>/dev/null || true
chmod 644 "$INSTALL_DIR/.install.conf" 2>/dev/null || true
verify_service_user_can_execute "$INSTALL_DIR"

# --- Syslog privileged port (phase 25) ---------------------------------------
# The syslog listener defaults to UDP/TCP 514 (<1024), which the
# unprivileged service user cannot bind without CAP_NET_BIND_SERVICE.
# systemd installs get it via AmbientCapabilities in the unit below.
# Direct/container installs (no systemd) get it as a file capability
# on the bundled Node binary -- applied here, AFTER the final
# normalize_modes/chmod pass above (chmod clears file capabilities).
# If setcap is unavailable or refused, the app falls back to syslog
# port 5514 and reports it honestly in status/logs; install continues.
SYSLOG_CAP="none"
if [ "$USE_SYSTEMD" = "1" ]; then
  SYSLOG_CAP="systemd AmbientCapabilities=CAP_NET_BIND_SERVICE"
elif command -v setcap >/dev/null 2>&1; then
  if setcap 'cap_net_bind_service=+ep' "$NODE_BIN" 2>/dev/null; then
    # Prove the grant actually works for the service user: a file
    # capability is still bounded by the container's capability
    # bounding set, so setcap can succeed while bind(514) is still
    # refused. Probe it; EADDRINUSE also proves the privilege (the
    # running instance holds the port on upgrade).
    _probe="$(as_service_user "$NODE_BIN" -e '
      const s = require("dgram").createSocket("udp4");
      s.once("error", (e) => { console.log(e.code || "error"); process.exit(0); });
      s.bind(514, "0.0.0.0", () => { console.log("ok"); s.close(); });
    ' 2>/dev/null || echo error)"
    case "$_probe" in
      ok|EADDRINUSE) SYSLOG_CAP="setcap cap_net_bind_service on bundled node (bind verified)" ;;
      *) echo "Note: setcap applied but bind(514) still refused for $SERVICE_USER"
         echo "      (container capability bounding set?); syslog will use fallback 5514." ;;
    esac
  fi
fi
if [ "$SYSLOG_CAP" = "none" ]; then
  echo "Note: could not grant CAP_NET_BIND_SERVICE (no systemd, setcap unavailable/refused)."
  echo "      Syslog will listen on fallback port 5514 instead of 514;"
  echo "      point senders there, or set a syslog port >=1024 in System Config."
else
  echo "Syslog port 514 enabled via $SYSLOG_CAP."
fi

# --- PostgreSQL cluster -----------------------------------------------------------
repair_pg_conf() {
  # Idempotently enforce the managed settings; operator lines are kept,
  # stale managed values are replaced (last value wins in postgresql.conf,
  # so strip ours and re-append).
  _conf="$PGDATA/postgresql.conf"
  [ -f "$_conf" ] || : > "$_conf"
  grep -v -E '^(port|listen_addresses|unix_socket_directories)[[:space:]]*=' "$_conf" \
    | grep -v '^# --- Cyverax Horus Shield bundled PostgreSQL' > "$_conf.tmp.$$" || true
  cat >> "$_conf.tmp.$$" <<EOF

# --- Cyverax Horus Shield bundled PostgreSQL (localhost only) ---
port = $PG_PORT
listen_addresses = '127.0.0.1'
unix_socket_directories = '$RUN_DIR'
EOF
  mv "$_conf.tmp.$$" "$_conf"
  _hba="$PGDATA/pg_hba.conf"
  [ -f "$_hba" ] || : > "$_hba"
  grep -q '^local[[:space:]]' "$_hba" || \
    echo "local   all             all                                     trust" >> "$_hba"
  grep -q '127\.0\.0\.1/32' "$_hba" || \
    echo "host    all             all             127.0.0.1/32            scram-sha-256" >> "$_hba"
  grep -q '::1/128' "$_hba" || \
    echo "host    all             all             ::1/128                 scram-sha-256" >> "$_hba"
  if [ "$MODE" = "system" ]; then
    chown "$SERVICE_USER:$SERVICE_USER" "$_conf" "$_hba"
  fi
}

if [ -d "$PGDATA/base" ]; then
  echo "Keeping existing PostgreSQL data in $PGDATA"
  repair_pg_conf
else
  echo "Initialising bundled PostgreSQL cluster in $PGDATA ..."
  mkdir -p "$PGDATA"
  [ "$MODE" = "system" ] && chown "$SERVICE_USER:$SERVICE_USER" "$PGDATA"
  chmod 700 "$PGDATA"
  PWFILE="$(mktemp)"
  printf '%s' "$DB_PW" > "$PWFILE"
  chmod 600 "$PWFILE"
  [ "$MODE" = "system" ] && chown "$SERVICE_USER:$SERVICE_USER" "$PWFILE"
  as_service_user "$PG_BIN/initdb" -D "$PGDATA" -U eyeofhorus \
    --auth-host=scram-sha-256 --auth-local=trust \
    --pwfile="$PWFILE" -E UTF8 --locale=C.UTF-8 >/dev/null 2>&1 \
  || as_service_user "$PG_BIN/initdb" -D "$PGDATA" -U eyeofhorus \
    --auth-host=scram-sha-256 --auth-local=trust \
    --pwfile="$PWFILE" -E UTF8 --locale=C
  rm -f "$PWFILE"
  repair_pg_conf
fi

# --- systemd units ------------------------------------------------------------------
if [ "$USE_SYSTEMD" = "1" ]; then
  cat > /etc/systemd/system/eyeofhorus-postgres.service <<EOF
[Unit]
Description=Cyverax Horus Shield bundled PostgreSQL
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
Description=Cyverax Horus Shield console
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
# Syslog UDP/TCP 514 is a privileged port: grant exactly
# CAP_NET_BIND_SERVICE to the unprivileged service user (phase 25).
# NoNewPrivileges is deliberately NOT set: it makes the kernel clear
# ambient capabilities on exec, which would break the grant.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable eyeofhorus-postgres.service eyeofhorus.service >/dev/null
  echo "Installed + enabled systemd units: eyeofhorus-postgres, eyeofhorus"
elif [ "$MODE" = "system" ]; then
  # Repair: a previous systemd install re-run with --no-systemd (or systemd
  # gone) must not leave enabled units pointing at this install.
  if [ -f /etc/systemd/system/eyeofhorus.service ] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now eyeofhorus.service eyeofhorus-postgres.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/eyeofhorus.service /etc/systemd/system/eyeofhorus-postgres.service
    systemctl daemon-reload >/dev/null 2>&1 || true
    echo "Removed systemd units (--no-systemd / systemd unavailable)."
  fi
  echo "Note: services run directly and do not auto-start on boot."
  echo "      Start/stop with: $INSTALL_DIR/bin/eyeofhorusctl start|stop"
fi

# --- Ensure application database exists ---------------------------------------------
ensure_database() {
  if [ "$USE_SYSTEMD" = "1" ]; then
    systemctl start eyeofhorus-postgres.service
  else
    as_service_user "$PG_BIN/pg_ctl" -D "$PGDATA" -l "$LOG_DIR/postgresql.log" -w -t 60 start >/dev/null 2>&1 || true
  fi
  as_service_user "$NODE_BIN" -e '
    const fs = require("fs");
    const cfg = (() => { const fs = require("fs"); const fd = fs.openSync(process.argv[1], "r"); try { const chunks = []; let total = 0; for (;;) { const want = Math.min(65536, 1048577 - total); if (want <= 0) break; const buf = Buffer.alloc(want); const n = fs.readSync(fd, buf, 0, want, null); if (n === 0) break; chunks.push(buf.subarray(0, n)); total += n; if (total > 1048576) break; } if (total > 1048576) throw new Error("file exceeds 1 MiB read cap"); return Buffer.concat(chunks, total); } finally { fs.closeSync(fd); } })().toString("utf8"); /* phase 42: 1 MiB capped config read */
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

setup_required() { # prints true/false/unknown
  "$NODE_BIN" -e '
    const [port, scheme, certFile] = process.argv.slice(1);
    const opts = {};
    if (scheme === "https") {
      try { opts.ca = (() => { const fs = require("fs"); const fd = fs.openSync(certFile, "r"); try { const chunks = []; let total = 0; for (;;) { const want = Math.min(65536, 1048577 - total); if (want <= 0) break; const buf = Buffer.alloc(want); const n = fs.readSync(fd, buf, 0, want, null); if (n === 0) break; chunks.push(buf.subarray(0, n)); total += n; if (total > 1048576) break; } if (total > 1048576) throw new Error("file exceeds 1 MiB read cap"); return Buffer.concat(chunks, total); } finally { fs.closeSync(fd); } })(); } /* phase 42: 1 MiB capped cert read */
      catch { opts.rejectUnauthorized = false; } // loopback probe only
    }
    const lib = scheme === "https" ? require("https") : require("http");
    const req = lib.get({ host: "127.0.0.1", port: Number(port),
      path: "/api/auth/setup-status", ...opts, timeout: 5000 }, (res) => {
      let body = "";
      res.on("data", (c) => { body += c; });
      res.on("end", () => {
        try { console.log(JSON.parse(body).setupRequired ? "true" : "false"); }
        catch { console.log("unknown"); }
      });
    });
    req.on("error", () => console.log("unknown"));
    req.on("timeout", () => { req.destroy(); console.log("unknown"); });
  ' "$APP_PORT" "$SCHEME" "$([ -f "$CONFIG_DIR/ca/root-ca.pem" ] && echo "$CONFIG_DIR/ca/root-ca.pem" || echo "$CONFIG_DIR/tls/cert.pem")" 2>/dev/null || echo unknown
}

print_done() {
  echo
  echo "Cyverax Horus Shield is installed${1:- and running}."
  if [ -n "$LAN_IP" ]; then
    echo "  Web UI : $SCHEME://$LAN_IP:$APP_PORT"
    echo "           $SCHEME://localhost:$APP_PORT"
  else
    echo "  Web UI : $SCHEME://localhost:$APP_PORT"
  fi
  if [ "$WANT_TLS" = "1" ]; then
    _root_fp="$("$NODE_BIN" -e '
      try {
        const c = new (require("crypto").X509Certificate)(
          (() => { const fs = require("fs"); const fd = fs.openSync(process.argv[1], "r"); try { const chunks = []; let total = 0; for (;;) { const want = Math.min(65536, 1048577 - total); if (want <= 0) break; const buf = Buffer.alloc(want); const n = fs.readSync(fd, buf, 0, want, null); if (n === 0) break; chunks.push(buf.subarray(0, n)); total += n; if (total > 1048576) break; } if (total > 1048576) throw new Error("file exceeds 1 MiB read cap"); return Buffer.concat(chunks, total); } finally { fs.closeSync(fd); } })().toString("utf8"));
        console.log(c.fingerprint256);
      } catch { console.log(""); }
    ' "$CONFIG_DIR/ca/root-ca.pem" 2>/dev/null || true)"
    echo "  Note   : HTTPS certificate issued by your own Cyverax Horus Shield CA."
    echo "           Browsers warn until the root CA certificate is"
    echo "           installed (System Configuration -> Certificate"
    echo "           Authority -> Download root CA certificate)."
    [ -n "$_root_fp" ] && echo "           Root CA SHA-256 fingerprint: $_root_fp"
  fi
  case "$(setup_required)" in
    true)
      echo "  Next   : open the web UI and create the first administrator"
      echo "           account there (email + password, click create)."
      echo "           Do this now: whoever opens the unconfigured console"
      echo "           first can claim that account, so do not expose it"
      echo "           publicly before setup is complete."
      ;;
    false)
      echo "  Next   : sign in with your existing administrator account."
      echo "           (First-run setup is closed; the account was kept.)"
      ;;
    *)
      echo "  Next   : open the web UI; if no administrator exists yet it"
      echo "           shows first-run setup to create the first account."
      ;;
  esac
  echo "  Control: $INSTALL_DIR/bin/eyeofhorusctl {start|stop|restart|status|health|logs|backup|restore|doctor}"
  echo "  Remove : $INSTALL_DIR/uninstall.sh"
}

ensure_database
if [ "$NO_START" = "1" ]; then
  "$INSTALL_DIR/bin/eyeofhorusctl" stop >/dev/null 2>&1 || true
  SUCCESS=1
  rm -rf "$PREV_DIR"
  echo "Installed (not started). Start with: $INSTALL_DIR/bin/eyeofhorusctl start"
  echo "Then open $SCHEME://${LAN_IP:-localhost}:$APP_PORT and create the first administrator"
  echo "account in the web UI if none exists yet. Do not expose the console"
  echo "publicly before that setup is complete."
  exit 0
fi

"$INSTALL_DIR/bin/eyeofhorusctl" start
SUCCESS=1
rm -rf "$PREV_DIR"
print_done ""
