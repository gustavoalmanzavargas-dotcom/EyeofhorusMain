#!/usr/bin/env bash
# Eyeofhorus uninstaller. Stops services, removes the install, and either
# keeps or deletes data + config.
#
#   ./uninstall.sh                  # prompt: keep or remove data?
#   ./uninstall.sh --keep-data --yes
#   ./uninstall.sh --remove-data --yes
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
    -h|--help) sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
done

# Locate the install: explicit prefix, this script's dir, or system default.
INSTALL_DIR=""
for cand in "$PREFIX" "$SCRIPT_DIR" "/opt/eyeofhorus"; do
  [ -n "$cand" ] || continue
  if [ -f "$cand/.install.conf" ] && [ -f "$cand/.eyeofhorus-install" ]; then
    INSTALL_DIR="$(cd "$cand" && pwd)"
    break
  fi
done
[ -n "$INSTALL_DIR" ] || { echo "No Eyeofhorus install found (try --prefix DIR)." >&2; exit 1; }

# If we are running from inside the install dir, re-exec from a temp copy so
# deleting the install cannot truncate this script mid-run.
if [ "$SCRIPT_DIR" = "$INSTALL_DIR" ] && [ -z "${EYEOFHORUS_UNINSTALL_REEXEC:-}" ]; then
  TMP_SELF="$(mktemp)"
  cp "${BASH_SOURCE[0]}" "$TMP_SELF"
  EYEOFHORUS_UNINSTALL_REEXEC=1 exec bash "$TMP_SELF" --prefix "$INSTALL_DIR" \
    ${DATA_CHOICE:+--${DATA_CHOICE}-data} $([ "$ASSUME_YES" = "1" ] && echo --yes)
fi

# shellcheck disable=SC1091
. "$INSTALL_DIR/.install.conf"

# Safety: never delete system roots.
case "$INSTALL_DIR" in
  /|/opt|/usr|/etc|/var|"$HOME") echo "Refusing to remove $INSTALL_DIR" >&2; exit 1 ;;
esac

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

echo "Uninstalling Eyeofhorus from $INSTALL_DIR (data: $DATA_CHOICE)"
if [ "$ASSUME_YES" != "1" ] && [ -t 0 ]; then
  printf "Continue? [y/N] "
  read -r ans || true
  case "$ans" in y|Y|yes|YES) ;; *) echo "Aborted."; exit 0 ;; esac
fi

# Stop services.
if [ -x "$INSTALL_DIR/bin/eyeofhorusctl" ]; then
  "$INSTALL_DIR/bin/eyeofhorusctl" stop >/dev/null 2>&1 || true
fi
if [ "${USE_SYSTEMD:-0}" = "1" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now eyeofhorus.service eyeofhorus-postgres.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/eyeofhorus.service /etc/systemd/system/eyeofhorus-postgres.service
  systemctl daemon-reload >/dev/null 2>&1 || true
  echo "Removed systemd units."
fi
# Belt and braces: kill a stray app process from the pid file.
if [ -f "$RUN_DIR/app.pid" ]; then
  kill "$(cat "$RUN_DIR/app.pid")" >/dev/null 2>&1 || true
fi

if [ "$DATA_CHOICE" = "remove" ]; then
  rm -rf "$INSTALL_DIR"
  # In prefix mode data/config live inside INSTALL_DIR (already gone).
  [ "$DATA_DIR" != "$INSTALL_DIR" ] && case "$DATA_DIR" in "$INSTALL_DIR"/*) ;; *) rm -rf "$DATA_DIR" ;; esac
  case "$CONFIG_DIR" in "$INSTALL_DIR"/*) ;; *) rm -rf "$CONFIG_DIR" ;; esac
  case "$LOG_DIR" in "$INSTALL_DIR"/*) ;; *) rm -rf "$LOG_DIR" ;; esac
  echo "Removed install, data, config and logs."
else
  # Keep data + config; remove program files. Retain uninstall.sh +
  # .install.conf so the kept data can still be removed later.
  rm -rf "$INSTALL_DIR/app" "$INSTALL_DIR/runtime" "$INSTALL_DIR/bin" \
    "$INSTALL_DIR/VERSION" "$INSTALL_DIR/README-LINUX.md"
  echo "Removed program files. Kept:"
  echo "  data  : $DATA_DIR"
  echo "  config: $CONFIG_DIR"
  echo "Reinstalling into the same location will reuse them."
  echo "To delete them later: $INSTALL_DIR/uninstall.sh --remove-data --yes"
fi
echo "Done."
