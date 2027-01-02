#!/usr/bin/env bash
# Cyverax Horus Shield uninstaller. Stops services, removes the install, and either
# keeps or deletes data + config.
#
#   ./uninstall.sh                  # prompt: keep or remove data?
#   ./uninstall.sh --keep-data --yes    # program+logs+run removed;
#                                       # data/config/backups kept for reinstall
#   ./uninstall.sh --remove-data --yes  # everything removed, incl. service
#                                       # user (system mode); no leftovers
#   ./uninstall.sh --prefix DIR --remove-data --yes   # when run from bundle
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX=""
DATA_CHOICE=""
ASSUME_YES=0

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --keep-data) DATA_CHOICE="keep"; shift ;;
    --remove-data) DATA_CHOICE="remove"; shift ;;
    --yes|-y) ASSUME_YES=1; shift ;;
    -h|--help) sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
done

INSTALL_DIR=""
for cand in "$PREFIX" "$SCRIPT_DIR" "/opt/eyeofhorus"; do
  [ -n "$cand" ] || continue
  if [ -f "$cand/.install.conf" ] && [ -f "$cand/.eyeofhorus-install" ]; then
    INSTALL_DIR="$(cd "$cand" && pwd)"
    break
  fi
done
[ -n "$INSTALL_DIR" ] || { echo "No Cyverax Horus Shield install found (try --prefix DIR)."; exit 1; }

# Re-exec from a temp copy so deleting the install cannot truncate this script.
if [ "$SCRIPT_DIR" = "$INSTALL_DIR" ] && [ -z "${EYEOFHORUS_UNINSTALL_REEXEC:-}" ]; then
  TMP_SELF="$(mktemp)"
  cp "${BASH_SOURCE[0]}" "$TMP_SELF"
  EYEOFHORUS_UNINSTALL_REEXEC=1 exec bash "$TMP_SELF" --prefix "$INSTALL_DIR" \
    ${DATA_CHOICE:+--${DATA_CHOICE}-data} $([ "$ASSUME_YES" = "1" ] && echo --yes)
fi

# shellcheck disable=SC1091
. "$INSTALL_DIR/.install.conf"

# Safety: never delete system roots or shallow paths.
guard_path() {
  case "$1" in
    ""|/|/opt|/usr|/etc|/var|/run|/home|"$HOME")
      echo "Refusing to remove $1" >&2; exit 1 ;;
  esac
}
guard_path "$INSTALL_DIR"
guard_path "$DATA_DIR"
guard_path "$CONFIG_DIR"
guard_path "$LOG_DIR"
guard_path "$RUN_DIR"

if [ "$MODE" = "system" ] && [ "$(id -u)" != "0" ]; then
  echo "System uninstall needs root. Re-run with sudo." >&2
  exit 1
fi

if [ -z "$DATA_CHOICE" ]; then
  if [ -t 0 ]; then
    printf "Keep data + config in %s and %s? [y/N] " "$DATA_DIR" "$CONFIG_DIR"
    read -r ans || true
    case "$ans" in y|Y|yes|YES) DATA_CHOICE="keep" ;; *) DATA_CHOICE="remove" ;; esac
  else
    echo "Specify --keep-data or --remove-data." >&2; exit 2
  fi
fi

echo "Uninstalling Cyverax Horus Shield from $INSTALL_DIR (data: $DATA_CHOICE)"
if [ "$ASSUME_YES" != "1" ] && [ -t 0 ]; then
  printf "Continue? [y/N] "
  read -r ans || true
  case "$ans" in y|Y|yes|YES) ;; *) echo "Aborted."; exit 0 ;; esac
fi

pid_is_app() {
  [ -n "${1:-}" ] && [ -r "/proc/$1/cmdline" ] || return 1
  tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q "server.cjs"
}
pid_is_pg() {
  [ -n "${1:-}" ] && [ -r "/proc/$1/cmdline" ] || return 1
  tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -qF "$PGDATA"
}
kill_verified() { # pid checker
  _pid="$1"
  "$2" "$_pid" || return 0
  kill "$_pid" >/dev/null 2>&1 || true
  for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    kill -0 "$_pid" 2>/dev/null || return 0
    sleep 1
  done
  "$2" "$_pid" && kill -9 "$_pid" >/dev/null 2>&1 || true
}

# Stop services: ctl first, then systemd, then verified direct kills (covers
# a broken/missing ctl or runtime from a partial install).
if [ -x "$INSTALL_DIR/bin/eyeofhorusctl" ]; then
  "$INSTALL_DIR/bin/eyeofhorusctl" stop >/dev/null 2>&1 || true
fi
if [ -f /etc/systemd/system/eyeofhorus.service ] && command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now eyeofhorus.service eyeofhorus-postgres.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/eyeofhorus.service /etc/systemd/system/eyeofhorus-postgres.service
  systemctl daemon-reload >/dev/null 2>&1 || true
  echo "Removed systemd units."
fi
if [ -f "$RUN_DIR/app.pid" ]; then
  kill_verified "$(cat "$RUN_DIR/app.pid" 2>/dev/null || true)" pid_is_app
fi
if [ -x "$INSTALL_DIR/runtime/postgres/bin/pg_ctl" ] && [ -d "$PGDATA/base" ]; then
  if [ "$(id -u)" = "0" ] && [ -n "${SERVICE_USER:-}" ] && [ "$SERVICE_USER" != "root" ]; then
    runuser -u "$SERVICE_USER" -- "$INSTALL_DIR/runtime/postgres/bin/pg_ctl" \
      -D "$PGDATA" -m fast -w -t 30 stop >/dev/null 2>&1 || true
  else
    "$INSTALL_DIR/runtime/postgres/bin/pg_ctl" -D "$PGDATA" -m fast -w -t 30 stop >/dev/null 2>&1 || true
  fi
fi
if [ -f "$PGDATA/postmaster.pid" ]; then
  kill_verified "$(head -n 1 "$PGDATA/postmaster.pid" 2>/dev/null || true)" pid_is_pg
fi

remove_outside_install() { # path -- rm -rf unless inside INSTALL_DIR (handled there)
  case "$1" in
    "$INSTALL_DIR"|"$INSTALL_DIR"/*) ;;
    *) rm -rf "$1" ;;
  esac
}

if [ "$DATA_CHOICE" = "remove" ]; then
  rm -rf "$INSTALL_DIR"
  remove_outside_install "$DATA_DIR"
  remove_outside_install "$CONFIG_DIR"
  remove_outside_install "$LOG_DIR"
  remove_outside_install "$RUN_DIR"
  if [ "$MODE" = "system" ] && [ -n "${SERVICE_USER:-}" ] && id "$SERVICE_USER" >/dev/null 2>&1; then
    userdel "$SERVICE_USER" >/dev/null 2>&1 || true
    echo "Removed service user $SERVICE_USER."
  fi
  echo "Removed install, data, config, logs and run files."
else
  # Keep data + config + backups; remove program files, logs and run files.
  # Retain uninstall.sh + .install.conf + marker so kept data can still be
  # removed later, and reinstalling into the same location reuses it
  # (existing admin account included; setup does not reopen).
  rm -rf "$INSTALL_DIR/app" "$INSTALL_DIR/runtime" "$INSTALL_DIR/bin" \
    "$INSTALL_DIR/VERSION" "$INSTALL_DIR/README-LINUX.md" \
    "$INSTALL_DIR"/.stage-* "$INSTALL_DIR"/.previous-*
  remove_outside_install "$LOG_DIR"
  remove_outside_install "$RUN_DIR"
  case "$LOG_DIR" in "$INSTALL_DIR"/*) rm -rf "$LOG_DIR" ;; esac
  case "$RUN_DIR" in "$INSTALL_DIR"/*) rm -rf "$RUN_DIR" ;; esac
  echo "Removed program files, logs and run files. Kept:"
  echo "  data  : $DATA_DIR"
  echo "  config: $CONFIG_DIR"
  echo "Reinstalling into the same location will reuse them."
  echo "To delete them later: $INSTALL_DIR/uninstall.sh --remove-data --yes"
fi

# Verify nothing of ours is left listening/running.
_left=0
if [ -f "$RUN_DIR/app.pid" ] && pid_is_app "$(cat "$RUN_DIR/app.pid" 2>/dev/null)"; then _left=1; fi
if [ "$DATA_CHOICE" = "remove" ] && [ -e "$INSTALL_DIR" ]; then _left=1; fi
if [ "$_left" = "1" ]; then
  echo "Warning: some Cyverax Horus Shield files/processes may remain; check $INSTALL_DIR" >&2
  exit 1
fi
echo "Done."
