#!/bin/bash
# Cyverax Horus Shield one-click installer for macOS (Apple Silicon arm64 / Intel x64).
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
#   --port N            Web UI port (default 3000; existing install's port
#                       is kept on upgrade/repair unless --port is given)
#   --pg-port N         Bundled PostgreSQL port, localhost only (default
#                       55432; existing port kept on upgrade/repair)
#   --non-interactive   Never prompt (the installer never prompts for an
#                       admin account; see below)
#   --no-start          Install files + database but do not start services
#   --no-launchd        Do not install launchd daemons (system mode)
#   --launch-agent      Prefix mode: also install per-user LaunchAgents
#   --tls               HTTPS with a self-signed cert generated at
#                       install time (DEFAULT; https://<lan-ip>:<port>,
#                       browser warning expected). Cert persists in
#                       <config>/tls across upgrade/repair.
#   --no-tls            Plain HTTP instead (remembered on upgrade)
#   --regen-tls-cert    Fresh self-signed cert (redeploy agents after)
#   --already-installed Internal: program files are already in place
#                       (.pkg postinstall); only set up data/services.
#   --from-pkg          Internal: run from .pkg postinstall (no terminal)
#
# First account: the installer does NOT ask for or seed an admin. When the
# install finishes, open the web UI and create the first administrator
# account there (email + password, click create, you are in). That setup
# screen exists only while no admin account exists and closes permanently
# once the first admin is created. Because whoever opens an unconfigured
# console first can claim that account, complete setup immediately after
# installing and do not expose the console publicly before setup is done.
#
# Re-running is safe: it upgrades/repairs in place, keeping existing data,
# config, secrets and ports, and restores missing/broken program files.
#
# HONEST STATUS: built and inspected on Linux; NOT yet run on a real Mac.
# The bundle is unsigned and un-notarized (needs an Apple Developer ID
# Installer certificate + notarization), so Gatekeeper will warn/block on
# first use until then. See README-MACOS.md.
set -eu
umask 022

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"

PREFIX=""
APP_PORT="${EYEOFHORUS_PORT:-3000}"
PG_PORT="${EYEOFHORUS_PG_PORT:-55432}"
PORT_EXPLICIT=0; [ -n "${EYEOFHORUS_PORT:-}" ] && PORT_EXPLICIT=1
PG_PORT_EXPLICIT=0; [ -n "${EYEOFHORUS_PG_PORT:-}" ] && PG_PORT_EXPLICIT=1
NON_INTERACTIVE=0
NO_START=0
WANT_LAUNCHD=1
WANT_LAUNCH_AGENT=0
WANT_TLS=1
TLS_EXPLICIT=0
REGEN_TLS_CERT=0
ALREADY_INSTALLED=0
FROM_PKG=0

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
    --no-launchd) WANT_LAUNCHD=0; shift ;;
    --launch-agent) WANT_LAUNCH_AGENT=1; shift ;;
    --tls) WANT_TLS=1; TLS_EXPLICIT=1; shift ;;
    --no-tls) WANT_TLS=0; TLS_EXPLICIT=1; shift ;;
    --regen-tls-cert) REGEN_TLS_CERT=1; WANT_TLS=1; TLS_EXPLICIT=1; shift ;;
    --already-installed) ALREADY_INSTALLED=1; shift ;;
    --from-pkg) FROM_PKG=1; NON_INTERACTIVE=1; shift ;;
    -h|--help) sed -n '2,42p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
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
         runtime/postgres/bin/pg_ctl gen-self-signed-cert.cjs; do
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

valid_port() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
valid_port "$APP_PORT" || { echo "Invalid --port: $APP_PORT" >&2; exit 2; }
valid_port "$PG_PORT" || { echo "Invalid --pg-port: $PG_PORT" >&2; exit 2; }
[ "$APP_PORT" != "$PG_PORT" ] || { echo "--port and --pg-port must differ." >&2; exit 2; }

# Read one KEY=value from an existing .install.conf / env file without
# sourcing it (values may be quoted; the file is data, not code).
conf_get() { # file key
  [ -f "$1" ] || return 0
  sed -n "s/^$2=//p" "$1" | head -n 1 | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//"
}

# Upgrade/repair keeps the existing ports unless explicitly overridden, so
# config, PostgreSQL and eyeofhorusctl never disagree after a re-run.
if [ -f "$INSTALL_DIR/.install.conf" ] || [ -d "$PGDATA/base" ]; then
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

# Respect a previous --no-tls choice; pre-HTTPS installs upgrade to HTTPS.
if [ "$TLS_EXPLICIT" = "0" ] && [ -f "$INSTALL_DIR/.install.conf" ]; then
  [ "$(conf_get "$INSTALL_DIR/.install.conf" TLS_ENABLED)" = "0" ] && WANT_TLS=0
fi
SCHEME="http"; [ "$WANT_TLS" = "1" ] && SCHEME="https"
LAN_IP="$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true)"

echo "Installing Cyverax Horus Shield ($MODE mode, macos-$BUNDLE_ARCH)"
echo "  install : $INSTALL_DIR"
echo "  data    : $DATA_DIR"
echo "  config  : $CONFIG_FILE"
echo "  web UI  : $SCHEME://localhost:$APP_PORT${LAN_IP:+  ($SCHEME://$LAN_IP:$APP_PORT)}"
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
  dscl . -create "/Groups/$SERVICE_USER" RealName "Cyverax Horus Shield"
  dscl . -create "/Users/$SERVICE_USER"
  dscl . -create "/Users/$SERVICE_USER" UniqueID "$NEW_UID"
  dscl . -create "/Users/$SERVICE_USER" PrimaryGroupID "$NEW_GID"
  dscl . -create "/Users/$SERVICE_USER" UserShell /usr/bin/false
  dscl . -create "/Users/$SERVICE_USER" NFSHomeDirectory "$DATA_DIR"
  dscl . -create "/Users/$SERVICE_USER" RealName "Cyverax Horus Shield"
  dscl . -create "/Users/$SERVICE_USER" IsHidden 1
  echo "Created service user $SERVICE_USER (uid $NEW_UID)"
fi

as_service_user() {
  if [ "$(id -u)" = "0" ] && [ "$SERVICE_USER" != "root" ]; then
    # Run from / : the operator cwd (e.g. /root or a 0770 home) may be
    # untraversable by the service user, which breaks node -e package
    # lookup (EACCES walking up for package.json). All callers pass
    # absolute paths.
    ( cd / && /usr/bin/sudo -n -u "$SERVICE_USER" -- "$@" )
  else
    "$@"
  fi
}
# v0.24.1 hotfix: bundles built under a restrictive umask shipped 0770
# root-owned directories; preserving those modes left the service user
# unable to traverse to initdb ("Permission denied").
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
  cp -p "$BUNDLE_DIR/gen-self-signed-cert.cjs" "$INSTALL_DIR/bin/gen-self-signed-cert.cjs"
  cp -p "$BUNDLE_DIR/gen-self-signed-cert.cjs" "$INSTALL_DIR/gen-self-signed-cert.cjs"
  [ -f "$BUNDLE_DIR/VERSION" ] && cp -p "$BUNDLE_DIR/VERSION" "$INSTALL_DIR/VERSION"
  [ -f "$BUNDLE_DIR/README-MACOS.md" ] && cp -p "$BUNDLE_DIR/README-MACOS.md" "$INSTALL_DIR/README-MACOS.md"
else
  mkdir -p "$INSTALL_DIR/bin"
  [ -f "$INSTALL_DIR/eyeofhorusctl.sh" ] && cp -p "$INSTALL_DIR/eyeofhorusctl.sh" "$INSTALL_DIR/bin/eyeofhorusctl"
  [ -f "$INSTALL_DIR/gen-self-signed-cert.cjs" ] && cp -p "$INSTALL_DIR/gen-self-signed-cert.cjs" "$INSTALL_DIR/bin/gen-self-signed-cert.cjs"
fi
# Console launcher: sources the 600 config, then execs bundled Node. Keeps
# secrets out of the (world-readable) launchd plist.
cat > "$INSTALL_DIR/bin/run-console.sh" <<EOF
#!/bin/bash
# Cyverax Horus Shield console launcher (launchd/direct). Config holds secrets.
# Unset any inherited admin-seed variables first: the installed console is
# never seeded from the caller's environment. An operator who deliberately
# puts ADMIN_* in the config file still gets them via the source below.
unset ADMIN_EMAIL ADMIN_PASSWORD ADMIN_NAME
set -a
. "$CONFIG_FILE"
set +a
cd "$INSTALL_DIR/app"
exec "$NODE_BIN" dist/server.cjs
EOF
chmod 755 "$INSTALL_DIR/bin/run-console.sh" "$INSTALL_DIR/bin/eyeofhorusctl" \
  "$INSTALL_DIR/uninstall.sh" "$INSTALL_DIR/install.sh" "$NODE_BIN" 2>/dev/null || true
chmod 755 "$PG_BIN"/* 2>/dev/null || true
normalize_modes "$INSTALL_DIR/app"
normalize_modes "$INSTALL_DIR/runtime"
normalize_modes "$INSTALL_DIR/bin"
chmod 755 "$INSTALL_DIR" "$INSTALL_DIR/uninstall.sh" "$INSTALL_DIR/install.sh" 2>/dev/null || true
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
TLS_ENABLED=$WANT_TLS
TLS_CERT_FILE="$CONFIG_DIR/tls/cert.pem"
TLS_PIN=""
EOF
chmod 644 "$INSTALL_DIR/.install.conf"

# --- Secrets + config (generated once, kept + repaired on re-run) ------------
gen_secret() { # bytes -> base64
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 "$1" | tr -d '\n'
  else
    head -c "$1" /dev/urandom | base64 | tr -d '\n'
  fi
}
config_set() { # key value -- replace or append in CONFIG_FILE
  _tmp="$CONFIG_FILE.tmp.$$"
  grep -v "^$1=" "$CONFIG_FILE" > "$_tmp" 2>/dev/null || true
  printf '%s=%s\n' "$1" "$2" >> "$_tmp"
  mv "$_tmp" "$CONFIG_FILE"
  chmod 600 "$CONFIG_FILE"
}

DB_PASSWORD=""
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
    DB_PASSWORD="$(gen_secret 24 | tr -dc 'A-Za-z0-9' | head -c 32)"
    config_set DATABASE_URL "postgres://eyeofhorus:$DB_PASSWORD@127.0.0.1:$PG_PORT/eyeofhorus"
    echo "Repaired config: generated DATABASE_URL for a fresh cluster."
  else
    DB_PASSWORD="$(printf '%s' "$_url" | sed -n 's|^postgres://eyeofhorus:\([^@]*\)@.*|\1|p')"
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
[ -n "$DB_PASSWORD" ] || DB_PASSWORD="$(gen_secret 24 | tr -dc 'A-Za-z0-9' | head -c 32)"

# --- Console TLS + own Certificate Authority (phase 33) ----------------------
# The console generates its own internal CA on first boot in
# $CONFIG_DIR/ca and issues the console TLS certificate from it
# (SANs: localhost, 127.0.0.1, ::1, hostname, LAN addresses). The
# installer only records the paths; no self-signed cert is minted.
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
  echo "Console HTTPS enabled: certificate issued by the Cyverax Horus Shield internal CA ($CONFIG_DIR/ca)"
else
  if [ -f "$CONFIG_FILE" ] && grep -q '^EYEOFHORUS_TLS_' "$CONFIG_FILE"; then
    grep -v '^EYEOFHORUS_TLS_' "$CONFIG_FILE" > "$CONFIG_FILE.tmp.$$" || true
    mv "$CONFIG_FILE.tmp.$$" "$CONFIG_FILE"; chmod 600 "$CONFIG_FILE"
  fi
  echo "TLS disabled (--no-tls): console will serve plain HTTP."
fi
{
  grep -v '^TLS_PIN=' "$INSTALL_DIR/.install.conf" || true
  printf 'TLS_PIN="%s"\n' "$TLS_PIN"
} > "$INSTALL_DIR/.install.conf.tmp.$$"
mv "$INSTALL_DIR/.install.conf.tmp.$$" "$INSTALL_DIR/.install.conf"
chmod 644 "$INSTALL_DIR/.install.conf"

# --- Ownership ------------------------------------------------------------------
if [ "$MODE" = "system" ]; then
  chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR" "$CONFIG_DIR" "$LOG_DIR"
  chmod 700 "$DATA_DIR" "$CONFIG_DIR"
  chmod 600 "$CONFIG_FILE"
fi

# Final traversal check on the installed tree before initdb (v0.24.1).
verify_service_user_can_execute "$INSTALL_DIR"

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
  repair_pg_conf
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

# --- Start + verify -------------------------------------------------------------------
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

print_next_steps() {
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
      echo "           Complete that immediately and do not expose the"
      echo "           console publicly before setup: whoever opens an"
      echo "           unconfigured console first can claim the account."
      ;;
  esac
}

if [ "$NO_START" = "1" ]; then
  "$INSTALL_DIR/bin/eyeofhorusctl" stop >/dev/null 2>&1 || true
  echo "Installed (not started). Start with: $INSTALL_DIR/bin/eyeofhorusctl start"
  echo "Then open $SCHEME://${LAN_IP:-localhost}:$APP_PORT and create the first administrator"
  echo "account in the web UI if none exists yet. Do not expose the console"
  echo "publicly before that setup is complete: whoever opens an unconfigured"
  echo "console first can claim that account."
  exit 0
fi

"$INSTALL_DIR/bin/eyeofhorusctl" start

echo
echo "Cyverax Horus Shield is installed and running."
if [ -n "$LAN_IP" ]; then
  echo "  Web UI : $SCHEME://$LAN_IP:$APP_PORT"
  echo "           $SCHEME://localhost:$APP_PORT"
else
  echo "  Web UI : $SCHEME://localhost:$APP_PORT"
fi
if [ "$WANT_TLS" = "1" ]; then
  echo "  Note   : the certificate is self-signed, so your browser will"
  echo "           warn on first open -- that is expected. Verify the"
  echo "           SHA-256 fingerprint matches: $TLS_FINGERPRINT"
fi
print_next_steps
echo "  Control: $INSTALL_DIR/bin/eyeofhorusctl {start|stop|restart|status|health|logs|backup|restore|doctor}"
echo "  Remove : $INSTALL_DIR/uninstall.sh"
if [ "$USE_LAUNCHD" = "none" ]; then
  echo "  Note   : no launchd service; Cyverax Horus Shield will not auto-start on boot."
fi
