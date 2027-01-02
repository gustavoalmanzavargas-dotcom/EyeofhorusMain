#!/usr/bin/env bash
# Cyverax Horus Shield control script (installed as <install>/bin/eyeofhorusctl).
# Starts/stops the bundled PostgreSQL + app (systemd when the installer set
# that up, otherwise directly), and provides status/health/logs/backup/
# restore/upgrade/doctor. Everything runs offline with bundled runtimes.
#
#   eyeofhorusctl start|stop|restart
#   eyeofhorusctl status          # exit 0 = app+postgres up and healthy, 3 otherwise
#   eyeofhorusctl health          # exit 0 = /api/health + /api/ready OK
#   eyeofhorusctl version
#   eyeofhorusctl logs [app|postgres|all] [lines] [--follow]
#   eyeofhorusctl backup [output.tar.gz]
#   eyeofhorusctl restore <backup.tar.gz> [--yes]
#   eyeofhorusctl upgrade <extracted-bundle-dir> [--no-backup]
#   eyeofhorusctl doctor          # read-only checks, no secrets printed
#
# Backup/restore are cold snapshots (the bundled PostgreSQL ships no
# pg_dump): services are stopped, data+config are archived, services are
# restarted if they were running. Archives contain secrets (mode 600).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$SCRIPT_DIR/../.install.conf" ]; then
  INSTALL_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
elif [ -f "$SCRIPT_DIR/.install.conf" ]; then
  INSTALL_DIR="$SCRIPT_DIR"
else
  echo "eyeofhorusctl: cannot find .install.conf (is Cyverax Horus Shield installed?)" >&2
  exit 1
fi
# shellcheck disable=SC1091
. "$INSTALL_DIR/.install.conf"

# Console TLS (phase 23): installer defaults to HTTPS with a self-signed
# cert; .install.conf records it plus the public cert pin.
TLS_ENABLED="${TLS_ENABLED:-0}"
TLS_PIN="${TLS_PIN:-}"
TLS_CERT_FILE="${TLS_CERT_FILE:-$CONFIG_DIR/tls/cert.pem}"
# Phase 34: own-CA chain does not terminate at the leaf; trust the root.
if [ -z "$TLS_PIN" ] && [ -f "$CONFIG_DIR/ca/root-ca.pem" ]; then TLS_CERT_FILE="$CONFIG_DIR/ca/root-ca.pem"; fi
SCHEME="http"; [ "$TLS_ENABLED" = "1" ] && SCHEME="https"

NODE_BIN="$INSTALL_DIR/runtime/node/bin/node"
PG_BIN="$INSTALL_DIR/runtime/postgres/bin"
APP_DIR="$INSTALL_DIR/app"
APP_PID_FILE="$RUN_DIR/app.pid"
PG_LOG="$LOG_DIR/postgresql.log"
APP_LOG="$LOG_DIR/eyeofhorus.log"
BACKUP_DIR="$DATA_DIR/backups"

as_service_user() {
  if [ "$(id -u)" = "0" ] && [ -n "${SERVICE_USER:-}" ] && [ "$SERVICE_USER" != "root" ]; then
    # Run from / : the operator cwd (e.g. /root or a 0770 home) may be
    # untraversable by the service user, which breaks node -e package
    # lookup (EACCES walking up for package.json). All callers pass
    # absolute paths.
    ( cd / && runuser -u "$SERVICE_USER" -- "$@" )
  else
    "$@"
  fi
}

use_systemd() {
  [ "${USE_SYSTEMD:-0}" = "1" ] && command -v systemctl >/dev/null 2>&1 \
    && [ -f /etc/systemd/system/eyeofhorus.service ]
}

pg_running() {
  [ -x "$PG_BIN/pg_ctl" ] && as_service_user "$PG_BIN/pg_ctl" -D "$PGDATA" status >/dev/null 2>&1
}

app_pid() {
  [ -f "$APP_PID_FILE" ] && cat "$APP_PID_FILE" 2>/dev/null || true
}

# A pid file alone is not proof: the pid may have been recycled.
app_running() {
  local pid; pid="$(app_pid)"
  [ -n "$pid" ] && [ -r "/proc/$pid/cmdline" ] || return 1
  tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q "server.cjs"
}

# Loopback probe of the console. Over HTTPS the peer cert is verified
# against the install-time pin (TLS_PIN in .install.conf) before the
# request is sent -- the self-signed equivalent of curl --pinnedpubkey,
# never a blind -k. Without a pin (operator-supplied cert), the cert
# file is used as the CA when readable.
console_get() { # path -> body on stdout, exit 0 only on HTTP 200
  [ -x "$NODE_BIN" ] || return 1
  # Per-probe: CA is generated on first boot, after ctl starts.
  if [ -z "$TLS_PIN" ] && [ -f "$CONFIG_DIR/ca/root-ca.pem" ]; then TLS_CERT_FILE="$CONFIG_DIR/ca/root-ca.pem"; fi
  "$NODE_BIN" -e '
    const [port, scheme, pin, certFile, path] = process.argv.slice(1);
    const finish = (status, text) => {
      if (status === 200) { process.stdout.write(text); process.exit(0); }
      process.exit(1);
    };
    if (scheme !== "https") {
      const req = require("http").get(
        { host: "127.0.0.1", port: Number(port), path, timeout: 5000 }, (res) => {
          let b = ""; res.on("data", (c) => { b += c; });
          res.on("end", () => finish(res.statusCode, b));
        });
      req.on("error", () => process.exit(1));
      req.on("timeout", () => { req.destroy(); process.exit(1); });
    } else if (pin) {
      const tls = require("tls"); const crypto = require("crypto");
      const socket = tls.connect({ host: "127.0.0.1", port: Number(port),
        rejectUnauthorized: false, timeout: 5000 });
      socket.once("error", () => process.exit(1));
      socket.once("timeout", () => { socket.destroy(); process.exit(1); });
      socket.once("secureConnect", () => {
        try {
          const cert = new crypto.X509Certificate(socket.getPeerCertificate(true).raw);
          const spki = cert.publicKey.export({ type: "spki", format: "der" });
          const actual = crypto.createHash("sha256").update(spki).digest("base64");
          if (actual !== pin) { socket.destroy(); process.exit(1); }
        } catch { socket.destroy(); process.exit(1); }
        const chunks = [];
        socket.on("data", (c) => chunks.push(c));
        socket.once("end", () => {
          const buf = Buffer.concat(chunks);
          const split = buf.indexOf("\r\n\r\n");
          if (split < 0) process.exit(1);
          const head = buf.subarray(0, split).toString("latin1");
          const status = Number((head.match(/^HTTP\/\d\.\d (\d{3})/) || [])[1]);
          let body = buf.subarray(split + 4);
          if (/^transfer-encoding:.*chunked/im.test(head)) {
            const parts = []; let off = 0;
            for (;;) {
              const eol = body.indexOf("\r\n", off);
              if (eol < 0) process.exit(1);
              const size = parseInt(body.subarray(off, eol).toString("latin1"), 16);
              if (!size) break;
              parts.push(body.subarray(eol + 2, eol + 2 + size));
              off = eol + 2 + size + 2;
            }
            body = Buffer.concat(parts);
          }
          finish(status, body.toString("utf8"));
        });
        socket.write(`GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`);
      });
    } else {
      const opts = {};
      try { opts.ca = (() => { const fs = require("fs"); const fd = fs.openSync(certFile, "r"); try { const chunks = []; let total = 0; for (;;) { const want = Math.min(65536, 1048577 - total); if (want <= 0) break; const buf = Buffer.alloc(want); const n = fs.readSync(fd, buf, 0, want, null); if (n === 0) break; chunks.push(buf.subarray(0, n)); total += n; if (total > 1048576) break; } if (total > 1048576) throw new Error("file exceeds 1 MiB read cap"); return Buffer.concat(chunks, total); } finally { fs.closeSync(fd); } })(); } /* phase 42: 1 MiB capped cert read */
      catch { opts.rejectUnauthorized = false; } // loopback probe only
      const req = require("https").get(
        { host: "127.0.0.1", port: Number(port), path, ...opts, timeout: 5000 }, (res) => {
          let b = ""; res.on("data", (c) => { b += c; });
          res.on("end", () => finish(res.statusCode, b));
        });
      req.on("error", () => process.exit(1));
      req.on("timeout", () => { req.destroy(); process.exit(1); });
    }
  ' "$APP_PORT" "$SCHEME" "$TLS_PIN" "$TLS_CERT_FILE" "$1" 2>/dev/null
}

http_ok() { # path
  console_get "$1" >/dev/null
}

setup_state() { # true/false/unknown
  local body
  body="$(console_get /api/auth/setup-status)" || { echo unknown; return; }
  case "$body" in
    *'"setupRequired":true'*) echo true ;;
    *'"setupRequired":false'*) echo false ;;
    *) echo unknown ;;
  esac
}

wait_for_app() {
  local i
  for i in $(seq 1 60); do
    if ! use_systemd && [ -f "$APP_PID_FILE" ] && ! app_running; then
      return 1
    fi
    if http_ok /api/health; then
      if use_systemd || app_running; then
        return 0
      fi
    fi
    sleep 1
  done
  return 1
}

start_direct() {
  mkdir -p "$RUN_DIR" "$LOG_DIR"
  if pg_running; then
    echo "PostgreSQL already running (port $PG_PORT)."
  else
    echo "Starting PostgreSQL on 127.0.0.1:$PG_PORT ..."
    as_service_user "$PG_BIN/pg_ctl" -D "$PGDATA" -l "$PG_LOG" -w -t 60 start || return 1
  fi
  if app_running; then
    echo "Cyverax Horus Shield app already running (pid $(app_pid))."
  else
    rm -f "$APP_PID_FILE"
    echo "Starting Cyverax Horus Shield app on port $APP_PORT ..."
    # Unset any inherited admin-seed variables first: the installed console
    # is never seeded from the caller's shell. An operator who deliberately
    # puts ADMIN_* in the config file still gets them via the source below.
    if [ "$(id -u)" = "0" ] && [ -n "${SERVICE_USER:-}" ] && [ "$SERVICE_USER" != "root" ]; then
      runuser -u "$SERVICE_USER" -- bash -c '
        unset ADMIN_EMAIL ADMIN_PASSWORD ADMIN_NAME
        set -a; . "$1"; set +a
        cd "$2"
        nohup "$3" dist/server.cjs >>"$4" 2>&1 &
        echo $! >"$5"
      ' _ "$CONFIG_FILE" "$APP_DIR" "$NODE_BIN" "$APP_LOG" "$APP_PID_FILE"
    else
      (
        unset ADMIN_EMAIL ADMIN_PASSWORD ADMIN_NAME
        set -a; . "$CONFIG_FILE"; set +a
        cd "$APP_DIR"
        nohup "$NODE_BIN" dist/server.cjs >>"$APP_LOG" 2>&1 &
        echo $! >"$APP_PID_FILE"
      )
    fi
  fi
  if wait_for_app; then
    echo "Cyverax Horus Shield is up: $SCHEME://localhost:$APP_PORT"
    if [ "$(setup_state)" = "true" ]; then
      echo "No administrator exists yet: open the web UI and create the first"
      echo "account there now. Do not expose the console publicly before setup."
    fi
  else
    echo "Cyverax Horus Shield did not become healthy in 60s. Last log lines:" >&2
    tail -n 30 "$APP_LOG" >&2 2>/dev/null || true
    return 1
  fi
}

stop_direct() {
  if app_running; then
    local pid; pid="$(app_pid)"
    echo "Stopping Cyverax Horus Shield app (pid $pid) ..."
    kill "$pid" 2>/dev/null || true
    local i
    for i in $(seq 1 15); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -9 "$pid" 2>/dev/null || true
  fi
  rm -f "$APP_PID_FILE"
  if pg_running; then
    echo "Stopping PostgreSQL ..."
    as_service_user "$PG_BIN/pg_ctl" -D "$PGDATA" -m fast -w -t 30 stop || true
  fi
  # Clean stale socket/pid leftovers so status and ports are truthful.
  rm -f "$RUN_DIR"/.s.PGSQL.* 2>/dev/null || true
}

do_start() {
  if use_systemd; then
    systemctl start eyeofhorus-postgres.service eyeofhorus.service || return 1
    if wait_for_app; then
      echo "Cyverax Horus Shield is up: $SCHEME://localhost:$APP_PORT"
      if [ "$(setup_state)" = "true" ]; then
        echo "No administrator exists yet: open the web UI and create the first"
        echo "account there now. Do not expose the console publicly before setup."
      fi
    else
      echo "Cyverax Horus Shield did not become healthy in 60s." >&2
      return 1
    fi
  else
    start_direct
  fi
}

do_stop() {
  if use_systemd; then
    systemctl stop eyeofhorus.service eyeofhorus-postgres.service || true
    rm -f "$APP_PID_FILE"
  else
    stop_direct
  fi
}

cmd_status() {
  local ok=1
  [ -f "$INSTALL_DIR/VERSION" ] && echo "Version: $(head -n 1 "$INSTALL_DIR/VERSION")"
  echo "Install: $INSTALL_DIR ($MODE mode)"
  if use_systemd; then
    systemctl is-active --quiet eyeofhorus-postgres.service \
      && echo "PostgreSQL: running (systemd, 127.0.0.1:$PG_PORT)" \
      || { echo "PostgreSQL: stopped"; ok=0; }
    systemctl is-active --quiet eyeofhorus.service \
      && echo "App: running (systemd, $SCHEME://localhost:$APP_PORT)" \
      || { echo "App: stopped"; ok=0; }
  else
    if pg_running; then
      echo "PostgreSQL: running (127.0.0.1:$PG_PORT, data $PGDATA)"
    else
      echo "PostgreSQL: stopped"; ok=0
    fi
    if app_running; then
      echo "App: running (pid $(app_pid), $SCHEME://localhost:$APP_PORT)"
    else
      echo "App: stopped"; ok=0
    fi
  fi
  if http_ok /api/health; then
    echo "Health: OK ($SCHEME://localhost:$APP_PORT/api/health)"
    case "$(setup_state)" in
      true) echo "Setup: first-run setup required (open the web UI to create the first admin)" ;;
      false) echo "Setup: complete (sign in with your administrator account)" ;;
    esac
  else
    echo "Health: not responding"
    ok=0
  fi
  [ "$ok" = "1" ] && return 0 || return 3
}

cmd_health() {
  local fail=0
  if http_ok /api/health; then echo "health: OK"; else echo "health: FAIL"; fail=1; fi
  if http_ok /api/ready; then echo "ready: OK"; else echo "ready: FAIL"; fail=1; fi
  if pg_running; then echo "postgres: running"; else echo "postgres: stopped"; fail=1; fi
  return "$fail"
}

cmd_logs() {
  local which="all" lines="50" follow=0 arg
  for arg in "$@"; do
    case "$arg" in
      app|postgres|all) which="$arg" ;;
      --follow|-f) follow=1 ;;
      ''|*[!0-9]*) echo "Usage: $0 logs [app|postgres|all] [lines] [--follow]" >&2; return 2 ;;
      *) lines="$arg" ;;
    esac
  done
  local files=()
  case "$which" in
    app) files=("$APP_LOG") ;;
    postgres) files=("$PG_LOG") ;;
    all) files=("$APP_LOG" "$PG_LOG") ;;
  esac
  local existing=() f
  for f in "${files[@]}"; do [ -f "$f" ] && existing+=("$f"); done
  if [ "${#existing[@]}" = "0" ]; then
    echo "No log files yet in $LOG_DIR"
    return 0
  fi
  if [ "$follow" = "1" ]; then
    tail -n "$lines" -F "${existing[@]}"
  else
    tail -n "$lines" "${existing[@]}"
  fi
}

# --- Backup / restore (cold snapshot) ---------------------------------------
make_backup_archive() { # output label
  local out="$1" label="$2" tmp
  mkdir -p "$BACKUP_DIR" "$(dirname "$out")"
  tmp="$(mktemp -d "$BACKUP_DIR/.tmp-XXXXXX")" || return 1
  mkdir -p "$tmp/config"
  {
    echo "format=1"
    echo "label=$label"
    echo "created=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "version=$(head -n 1 "$INSTALL_DIR/VERSION" 2>/dev/null || echo unknown)"
    echo "app_port=$APP_PORT"
    echo "pg_port=$PG_PORT"
  } > "$tmp/manifest.txt"
  [ -f "$CONFIG_FILE" ] && cp "$CONFIG_FILE" "$tmp/config/eyeofhorus.env"
  [ -d "$CONFIG_DIR/tls" ] && cp -R "$CONFIG_DIR/tls" "$tmp/config/tls"
  ( umask 077; tar -czf "$out.tmp" -C "$tmp" manifest.txt config -C "$DATA_DIR" postgres ) \
    || { rm -rf "$tmp"; return 1; }
  mv "$out.tmp" "$out"
  chmod 600 "$out"
  rm -rf "$tmp"
}

was_running() { pg_running || app_running || http_ok /api/health; }

cmd_backup() {
  local out="${1:-$BACKUP_DIR/backup-$(date +%Y%m%d-%H%M%S).tar.gz}"
  [ -d "$PGDATA/base" ] || { echo "No database cluster in $PGDATA; nothing to back up." >&2; return 1; }
  local restart=0
  was_running && restart=1
  echo "Stopping services for a consistent cold backup..."
  do_stop
  if make_backup_archive "$out" manual; then
    echo "Backup written: $out (mode 600; contains secrets, store it safely)"
  else
    echo "Backup failed." >&2
    [ "$restart" = "1" ] && do_start
    return 1
  fi
  [ "$restart" = "1" ] && do_start
  return 0
}

cmd_restore() {
  local archive="${1:-}" yes=0
  [ "${2:-}" = "--yes" ] && yes=1
  if [ -z "$archive" ] || [ ! -f "$archive" ]; then
    echo "Usage: $0 restore <backup.tar.gz> [--yes]" >&2
    return 2
  fi
  # Validate the archive before touching anything: expected entries only,
  # no absolute or parent-traversing paths.
  local listing
  listing="$(tar -tzf "$archive" 2>/dev/null)" || { echo "Not a readable .tar.gz backup: $archive" >&2; return 1; }
  if printf '%s\n' "$listing" | grep -qE '^/|\.\./'; then
    echo "Refusing backup with absolute/traversing paths." >&2; return 1
  fi
  printf '%s\n' "$listing" | grep -qx 'manifest.txt' || { echo "Backup has no manifest.txt; refusing." >&2; return 1; }
  printf '%s\n' "$listing" | grep -q '^postgres/base/' || { echo "Backup has no postgres cluster; refusing." >&2; return 1; }
  printf '%s\n' "$listing" | grep -qx 'config/eyeofhorus.env' || { echo "Backup has no config; refusing." >&2; return 1; }
  local manifest
  manifest="$(tar -xzOf "$archive" manifest.txt 2>/dev/null)"
  printf '%s\n' "$manifest" | grep -qx 'format=1' || { echo "Unsupported backup format; refusing." >&2; return 1; }
  echo "Backup manifest:"
  printf '%s\n' "$manifest" | sed 's/^/  /'
  if [ "$yes" != "1" ]; then
    if [ -t 0 ]; then
      printf 'This replaces current data+config. Type "restore" to continue: '
      local ans; read -r ans || true
      [ "$ans" = "restore" ] || { echo "Aborted."; return 1; }
    else
      echo "Re-run with --yes to confirm restore." >&2; return 2
    fi
  fi
  local restart=0
  was_running && restart=1
  do_stop
  local stamp pre extract
  stamp="$(date +%Y%m%d-%H%M%S)"
  pre="$DATA_DIR/.pre-restore-$stamp"
  extract="$(mktemp -d "$DATA_DIR/.restore-XXXXXX")" || return 1
  mkdir -p "$pre"
  [ -d "$PGDATA" ] && mv "$PGDATA" "$pre/postgres"
  [ -f "$CONFIG_FILE" ] && cp "$CONFIG_FILE" "$pre/eyeofhorus.env"
  if ! tar -xzf "$archive" -C "$extract"; then
    echo "Extract failed; rolling back." >&2
    rm -rf "$PGDATA" "$extract"
    [ -d "$pre/postgres" ] && mv "$pre/postgres" "$PGDATA"
    [ "$restart" = "1" ] && do_start
    return 1
  fi
  mv "$extract/postgres" "$PGDATA"
  mkdir -p "$CONFIG_DIR"
  cp "$extract/config/eyeofhorus.env" "$CONFIG_FILE"
  if [ -d "$extract/config/tls" ]; then
    rm -rf "$CONFIG_DIR/tls"
    cp -R "$extract/config/tls" "$CONFIG_DIR/tls"
    chmod 600 "$CONFIG_DIR/tls/key.pem" 2>/dev/null || true
  fi
  chmod 600 "$CONFIG_FILE"; chmod 700 "$PGDATA"
  rm -rf "$extract"
  if [ "$(id -u)" = "0" ] && [ -n "${SERVICE_USER:-}" ] && [ "$SERVICE_USER" != "root" ]; then
    chown -R "$SERVICE_USER:$SERVICE_USER" "$PGDATA" "$CONFIG_DIR"
  fi
  echo "Restored data+config from $archive"
  echo "Previous data kept at $pre (delete it once the restore is verified)."
  if [ "$restart" = "1" ]; then
    if do_start; then
      echo "Restore verified: services healthy."
    else
      echo "Services did not become healthy after restore; previous data is at $pre" >&2
      return 1
    fi
  else
    echo "Start with: $0 start"
  fi
}

cmd_upgrade() {
  local bundle="${1:-}"
  if [ -z "$bundle" ] || [ ! -x "$bundle/install.sh" ]; then
    echo "Usage: $0 upgrade <extracted-bundle-dir> [--no-backup]" >&2
    echo "Extract the new release tarball first; the installer upgrades in" >&2
    echo "place, keeps data/config/secrets, backs up first and rolls back" >&2
    echo "on failure. No network is needed." >&2
    return 2
  fi
  shift
  if [ "$MODE" = "prefix" ]; then
    exec "$bundle/install.sh" --prefix "$INSTALL_DIR" "$@"
  else
    if [ "$(id -u)" != "0" ]; then
      echo "System upgrade needs root: sudo $0 upgrade $bundle" >&2
      return 1
    fi
    exec "$bundle/install.sh" "$@"
  fi
}

cmd_doctor() {
  local fail=0
  check() { # label ok?
    if [ "$2" = "0" ]; then echo "OK    $1"; else echo "FAIL  $1"; fail=1; fi
  }
  [ -f "$INSTALL_DIR/.eyeofhorus-install" ]; check "install marker present" $?
  [ -x "$NODE_BIN" ]; check "bundled Node present ($NODE_BIN)" $?
  [ -x "$PG_BIN/postgres" ]; check "bundled PostgreSQL present" $?
  [ -f "$APP_DIR/dist/server.cjs" ]; check "app build present" $?
  [ -f "$APP_DIR/dist/index.html" ]; check "web UI build present" $?
  [ -d "$PGDATA/base" ]; check "database cluster present ($PGDATA)" $?
  if [ -f "$CONFIG_FILE" ]; then
    local perms
    perms="$(stat -c '%a' "$CONFIG_FILE" 2>/dev/null || echo '?')"
    [ "$perms" = "600" ]; check "config present, mode 600 (is $perms)" $?
    grep -q '^DATABASE_URL=' "$CONFIG_FILE"; check "config has DATABASE_URL" $?
    grep -q '^JWT_SECRET=' "$CONFIG_FILE"; check "config has JWT_SECRET" $?
    if grep -q '^ADMIN_PASSWORD=' "$CONFIG_FILE"; then
      echo "WARN  config contains an ADMIN_PASSWORD seed line; the installer"
      echo "      removes these on re-run (first admin is created in the web UI)"
    fi
  else
    check "config present ($CONFIG_FILE)" 1
  fi
  if [ "$TLS_ENABLED" = "1" ]; then
    [ -f "$TLS_CERT_FILE" ]; check "TLS certificate present ($TLS_CERT_FILE)" $?
    [ -n "$TLS_PIN" ] || [ -f "$CONFIG_DIR/ca/root-ca.pem" ]; check "TLS trust material present (root CA / pin)" $?
  else
    echo "INFO  TLS disabled (plain HTTP; re-run installer with --tls for HTTPS)"
  fi
  pg_running; check "PostgreSQL running on 127.0.0.1:$PG_PORT" $?
  http_ok /api/health; check "app healthy on $SCHEME://localhost:$APP_PORT" $?
  if http_ok /api/health; then
    case "$(setup_state)" in
      true) echo "INFO  first-run setup required: open the web UI to create the first admin" ;;
      false) echo "INFO  first-run setup complete" ;;
    esac
  fi
  [ -f "$INSTALL_DIR/VERSION" ] && echo "INFO  $(head -n 1 "$INSTALL_DIR/VERSION")"
  if [ "$fail" = "0" ]; then echo "Doctor: all checks passed."; else
    echo "Doctor: problems found. Re-running the installer repairs program"
    echo "files/config without touching data (see installer --help)."
  fi
  return "$fail"
}

cmd="${1:-status}"
shift 2>/dev/null || true
case "$cmd" in
  start) do_start ;;
  stop) do_stop ;;
  restart) do_stop; do_start ;;
  status) cmd_status ;;
  health) cmd_health ;;
  version)
    [ -f "$INSTALL_DIR/VERSION" ] && cat "$INSTALL_DIR/VERSION" || echo "version unknown"
    ;;
  logs) cmd_logs "$@" ;;
  backup) cmd_backup "$@" ;;
  restore) cmd_restore "$@" ;;
  upgrade) cmd_upgrade "$@" ;;
  doctor) cmd_doctor ;;
  *)
    echo "Usage: $0 {start|stop|restart|status|health|version|logs [app|postgres|all] [lines] [--follow]|backup [file]|restore <file> [--yes]|upgrade <bundle-dir>|doctor}" >&2
    exit 2
    ;;
esac
