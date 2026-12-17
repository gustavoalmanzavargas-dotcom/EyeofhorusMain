#!/usr/bin/env bash
# Eyeofhorus control script (installed as <install>/bin/eyeofhorusctl).
# Starts/stops the bundled PostgreSQL + app, via systemd when the installer
# set that up, otherwise directly with the bundled runtimes.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Installed layout: <install>/bin/eyeofhorusctl ; bundle layout: ./eyeofhorusctl.sh
if [ -f "$SCRIPT_DIR/../.install.conf" ]; then
  INSTALL_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
elif [ -f "$SCRIPT_DIR/.install.conf" ]; then
  INSTALL_DIR="$SCRIPT_DIR"
else
  echo "eyeofhorusctl: cannot find .install.conf (is Eyeofhorus installed?)" >&2
  exit 1
fi
# shellcheck disable=SC1091
. "$INSTALL_DIR/.install.conf"

NODE_BIN="$INSTALL_DIR/runtime/node/bin/node"
PG_BIN="$INSTALL_DIR/runtime/postgres/bin"
APP_DIR="$INSTALL_DIR/app"
APP_PID_FILE="$RUN_DIR/app.pid"
PG_LOG="$LOG_DIR/postgresql.log"
APP_LOG="$LOG_DIR/eyeofhorus.log"

# Run a command as the service user when we are root and one is configured
# (PostgreSQL refuses to run as root).
as_service_user() {
  if [ "$(id -u)" = "0" ] && [ -n "${SERVICE_USER:-}" ] && [ "$SERVICE_USER" != "root" ]; then
    runuser -u "$SERVICE_USER" -- "$@"
  else
    "$@"
  fi
}

use_systemd() {
  [ "${USE_SYSTEMD:-0}" = "1" ] && command -v systemctl >/dev/null 2>&1 \
    && [ -f /etc/systemd/system/eyeofhorus.service ]
}

pg_running() {
  as_service_user "$PG_BIN/pg_ctl" -D "$PGDATA" status >/dev/null 2>&1
}

app_pid() {
  [ -f "$APP_PID_FILE" ] && cat "$APP_PID_FILE" 2>/dev/null || true
}

app_running() {
  local pid; pid="$(app_pid)"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

wait_for_app() {
  local i
  for i in $(seq 1 60); do
    # If our app process died (e.g. port already in use by something else),
    # fail fast instead of health-checking a stranger's server.
    if [ "${USE_SYSTEMD:-0}" != "1" ] && [ -f "$APP_PID_FILE" ] && ! app_running; then
      return 1
    fi
    if "$NODE_BIN" -e "fetch('http://127.0.0.1:${APP_PORT}/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))" 2>/dev/null; then
      # Direct mode: only trust health if our own pid is the one running.
      if [ "${USE_SYSTEMD:-0}" = "1" ] || app_running; then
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
    as_service_user "$PG_BIN/pg_ctl" -D "$PGDATA" -l "$PG_LOG" -w -t 60 start
  fi
  if app_running; then
    echo "Eyeofhorus app already running (pid $(app_pid))."
  else
    echo "Starting Eyeofhorus app on port $APP_PORT ..."
    # Load config (mode 600) into the environment, then exec bundled Node.
    # The app resolves dist/ relative to its working directory.
    if [ "$(id -u)" = "0" ] && [ -n "${SERVICE_USER:-}" ] && [ "$SERVICE_USER" != "root" ]; then
      runuser -u "$SERVICE_USER" -- bash -c '
        set -a; . "$1"; set +a
        cd "$2"
        nohup "$3" dist/server.cjs >>"$4" 2>&1 &
        echo $! >"$5"
      ' _ "$CONFIG_FILE" "$APP_DIR" "$NODE_BIN" "$APP_LOG" "$APP_PID_FILE"
    else
      (
        set -a; . "$CONFIG_FILE"; set +a
        cd "$APP_DIR"
        nohup "$NODE_BIN" dist/server.cjs >>"$APP_LOG" 2>&1 &
        echo $! >"$APP_PID_FILE"
      )
    fi
  fi
  if wait_for_app; then
    echo "Eyeofhorus is up: http://localhost:$APP_PORT"
  else
    echo "Eyeofhorus did not become healthy in 60s. Last log lines:" >&2
    tail -n 30 "$APP_LOG" >&2 2>/dev/null || true
    return 1
  fi
}

stop_direct() {
  if app_running; then
    local pid; pid="$(app_pid)"
    echo "Stopping Eyeofhorus app (pid $pid) ..."
    kill "$pid" 2>/dev/null || true
    local i
    for i in $(seq 1 15); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -9 "$pid" 2>/dev/null || true
  fi
  rm -f "$APP_PID_FILE"
  if pg_running; then
    echo "Stopping PostgreSQL ..."
    as_service_user "$PG_BIN/pg_ctl" -D "$PGDATA" -m fast -w stop || true
  fi
}

cmd="${1:-status}"
case "$cmd" in
  start)
    if use_systemd; then
      systemctl start eyeofhorus-postgres.service eyeofhorus.service
      wait_for_app && echo "Eyeofhorus is up: http://localhost:$APP_PORT"
    else
      start_direct
    fi
    ;;
  stop)
    if use_systemd; then
      systemctl stop eyeofhorus.service eyeofhorus-postgres.service || true
    else
      stop_direct
    fi
    ;;
  restart)
    if use_systemd; then
      systemctl restart eyeofhorus-postgres.service eyeofhorus.service
      wait_for_app && echo "Eyeofhorus is up: http://localhost:$APP_PORT"
    else
      stop_direct; start_direct
    fi
    ;;
  status)
    if use_systemd; then
      systemctl --no-pager status eyeofhorus-postgres.service eyeofhorus.service || true
    else
      pg_running && echo "PostgreSQL: running (127.0.0.1:$PG_PORT, data $PGDATA)" || echo "PostgreSQL: stopped"
      app_running && echo "App: running (pid $(app_pid), http://localhost:$APP_PORT)" || echo "App: stopped"
    fi
    ;;
  logs)
    tail -n "${2:-50}" "$APP_LOG" "$PG_LOG" 2>/dev/null
    ;;
  *)
    echo "Usage: $0 {start|stop|restart|status|logs [lines]}" >&2
    exit 2
    ;;
esac
