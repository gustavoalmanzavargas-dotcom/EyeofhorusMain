#!/bin/bash
# Eyeofhorus control script for macOS (installed as <install>/bin/eyeofhorusctl).
# Starts/stops the bundled PostgreSQL + app, via launchd when the installer
# set that up, otherwise directly with the bundled runtimes.
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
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
APP_PID_FILE="$RUN_DIR/app.pid"
PG_LOG="$LOG_DIR/postgresql.log"
APP_LOG="$LOG_DIR/eyeofhorus.log"
PG_LABEL="com.eyeofhorus.postgres"
APP_LABEL="com.eyeofhorus.console"

as_service_user() {
  if [ "$(id -u)" = "0" ] && [ -n "${SERVICE_USER:-}" ] && [ "$SERVICE_USER" != "root" ]; then
    /usr/bin/sudo -n -u "$SERVICE_USER" -- "$@"
  else
    "$@"
  fi
}

launchd_domain() {
  case "${USE_LAUNCHD:-none}" in
    system) echo "system" ;;
    agent) echo "gui/$(id -u)" ;;
    *) echo "" ;;
  esac
}
plist_dir() {
  case "${USE_LAUNCHD:-none}" in
    system) echo "/Library/LaunchDaemons" ;;
    agent) echo "$HOME/Library/LaunchAgents" ;;
    *) echo "" ;;
  esac
}
use_launchd() {
  [ -n "$(launchd_domain)" ] && command -v launchctl >/dev/null 2>&1 \
    && [ -f "$(plist_dir)/$APP_LABEL.plist" ]
}
launchd_loaded() { # label
  launchctl print "$(launchd_domain)/$1" >/dev/null 2>&1
}
launchd_start() { # label
  if launchd_loaded "$1"; then
    launchctl kickstart "$(launchd_domain)/$1" >/dev/null 2>&1 || true
  else
    launchctl bootstrap "$(launchd_domain)" "$(plist_dir)/$1.plist"
  fi
}
launchd_stop() { # label
  if launchd_loaded "$1"; then
    launchctl bootout "$(launchd_domain)/$1" >/dev/null 2>&1 || true
  fi
}
require_root_for_system_launchd() {
  if [ "${USE_LAUNCHD:-none}" = "system" ] && [ "$(id -u)" != "0" ]; then
    echo "System launchd daemons need administrator rights. Re-run with sudo:" >&2
    echo "  sudo $INSTALL_DIR/bin/eyeofhorusctl $1" >&2
    exit 1
  fi
}

pg_running() {
  as_service_user "$PG_BIN/pg_ctl" -D "$PGDATA" status >/dev/null 2>&1
}
app_pid() {
  [ -f "$APP_PID_FILE" ] && cat "$APP_PID_FILE" 2>/dev/null || true
}
app_running() {
  pid="$(app_pid)"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

wait_for_app() {
  i=1
  while [ "$i" -le 60 ]; do
    if ! use_launchd && [ -f "$APP_PID_FILE" ] && ! app_running; then
      return 1
    fi
    if "$NODE_BIN" -e "fetch('http://127.0.0.1:${APP_PORT}/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))" 2>/dev/null; then
      if use_launchd || app_running; then
        return 0
      fi
    fi
    sleep 1
    i=$((i + 1))
  done
  return 1
}

start_postgres() {
  mkdir -p "$RUN_DIR" "$LOG_DIR"
  if pg_running; then
    echo "PostgreSQL already running (port $PG_PORT)."
    return 0
  fi
  echo "Starting PostgreSQL on 127.0.0.1:$PG_PORT ..."
  if use_launchd; then
    launchd_start "$PG_LABEL"
    # Wait until it accepts connections (pg_ctl status reads postmaster.pid).
    i=1
    while [ "$i" -le 60 ]; do
      pg_running && return 0
      sleep 1
      i=$((i + 1))
    done
    echo "PostgreSQL did not start in 60s. Last log lines:" >&2
    tail -n 30 "$PG_LOG" >&2 2>/dev/null || true
    return 1
  else
    as_service_user "$PG_BIN/pg_ctl" -D "$PGDATA" -l "$PG_LOG" -w -t 60 start
  fi
}

start_app() {
  if use_launchd; then
    if launchd_loaded "$APP_LABEL"; then
      echo "Eyeofhorus app already loaded in launchd ($APP_LABEL)."
    else
      echo "Starting Eyeofhorus app on port $APP_PORT (launchd) ..."
      launchd_start "$APP_LABEL"
    fi
  elif app_running; then
    echo "Eyeofhorus app already running (pid $(app_pid))."
  else
    echo "Starting Eyeofhorus app on port $APP_PORT ..."
    mkdir -p "$RUN_DIR" "$LOG_DIR"
    if [ "$(id -u)" = "0" ] && [ -n "${SERVICE_USER:-}" ] && [ "$SERVICE_USER" != "root" ]; then
      /usr/bin/sudo -n -u "$SERVICE_USER" -- /bin/bash -c '
        nohup /bin/bash "$1" >>"$2" 2>&1 &
        echo $! >"$3"
      ' _ "$INSTALL_DIR/bin/run-console.sh" "$APP_LOG" "$APP_PID_FILE"
    else
      nohup /bin/bash "$INSTALL_DIR/bin/run-console.sh" >>"$APP_LOG" 2>&1 &
      echo $! >"$APP_PID_FILE"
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

stop_all() {
  if use_launchd; then
    echo "Stopping Eyeofhorus launchd services ..."
    launchd_stop "$APP_LABEL"
    launchd_stop "$PG_LABEL"
    # launchd sends SIGTERM; give PostgreSQL a moment to shut down cleanly.
    i=1
    while [ "$i" -le 30 ] && pg_running; do sleep 1; i=$((i + 1)); done
    if pg_running; then
      as_service_user "$PG_BIN/pg_ctl" -D "$PGDATA" -m fast -w stop >/dev/null 2>&1 || true
    fi
    return 0
  fi
  if app_running; then
    pid="$(app_pid)"
    echo "Stopping Eyeofhorus app (pid $pid) ..."
    kill "$pid" 2>/dev/null || true
    i=1
    while [ "$i" -le 15 ]; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 1
      i=$((i + 1))
    done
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
    require_root_for_system_launchd start
    start_postgres && start_app
    ;;
  start-postgres)
    require_root_for_system_launchd start-postgres
    start_postgres
    ;;
  stop)
    require_root_for_system_launchd stop
    stop_all
    ;;
  restart)
    require_root_for_system_launchd restart
    stop_all
    start_postgres && start_app
    ;;
  status)
    if use_launchd; then
      launchd_loaded "$PG_LABEL" && echo "PostgreSQL: launchd $PG_LABEL loaded" || echo "PostgreSQL: launchd $PG_LABEL not loaded"
      launchd_loaded "$APP_LABEL" && echo "App: launchd $APP_LABEL loaded" || echo "App: launchd $APP_LABEL not loaded"
    fi
    pg_running && echo "PostgreSQL: running (127.0.0.1:$PG_PORT, data $PGDATA)" || echo "PostgreSQL: stopped"
    if use_launchd; then
      "$NODE_BIN" -e "fetch('http://127.0.0.1:${APP_PORT}/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))" 2>/dev/null \
        && echo "App: healthy (http://localhost:$APP_PORT)" || echo "App: not responding on http://localhost:$APP_PORT"
    else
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
