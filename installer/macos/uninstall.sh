#!/bin/bash
# Cyverax Horus Shield uninstaller for macOS. Stops launchd services, removes the
# install, and either keeps or deletes data + config.
#
#   sudo ./uninstall.sh                  # prompt: keep or remove data?
#   sudo ./uninstall.sh --keep-data --yes
#   sudo ./uninstall.sh --remove-data --yes
#   ./uninstall.sh --prefix DIR --remove-data --yes   # prefix install
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PREFIX=""
DATA_CHOICE=""
ASSUME_YES=0

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --keep-data) DATA_CHOICE="keep"; shift ;;
    --remove-data) DATA_CHOICE="remove"; shift ;;
    --yes|-y) ASSUME_YES=1; shift ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
done

# Locate the install: explicit prefix, this script's dir, or system default.
INSTALL_DIR=""
for cand in "$PREFIX" "$SCRIPT_DIR" "/Library/Eyeofhorus"; do
  [ -n "$cand" ] || continue
  if [ -f "$cand/.install.conf" ] && [ -f "$cand/.eyeofhorus-install" ]; then
    INSTALL_DIR="$(cd "$cand" && pwd)"
    break
  fi
done
[ -n "$INSTALL_DIR" ] || { echo "No Cyverax Horus Shield install found (try --prefix DIR)." >&2; exit 1; }

# If we are running from inside the install dir, re-exec from a temp copy so
# deleting the install cannot truncate this script mid-run.
if [ "$SCRIPT_DIR" = "$INSTALL_DIR" ] && [ -z "${EYEOFHORUS_UNINSTALL_REEXEC:-}" ]; then
  TMP_SELF="$(mktemp /tmp/eyeofhorus-uninstall.XXXXXX)"
  cp "$0" "$TMP_SELF"
  EYEOFHORUS_UNINSTALL_REEXEC=1 exec /bin/bash "$TMP_SELF" --prefix "$INSTALL_DIR" \
    ${DATA_CHOICE:+--${DATA_CHOICE}-data} $([ "$ASSUME_YES" = "1" ] && echo --yes)
fi

# shellcheck disable=SC1091
. "$INSTALL_DIR/.install.conf"

# Safety: never delete system roots.
case "$INSTALL_DIR" in
  /|/Library|/usr|/etc|/var|"$HOME") echo "Refusing to remove $INSTALL_DIR" >&2; exit 1 ;;
esac

if [ "$MODE" = "system" ] && [ "$(id -u)" != "0" ]; then
  echo "System uninstall needs administrator rights. Re-run with sudo." >&2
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

# Stop services.
if [ -x "$INSTALL_DIR/bin/eyeofhorusctl" ]; then
  "$INSTALL_DIR/bin/eyeofhorusctl" stop >/dev/null 2>&1 || true
fi
case "${USE_LAUNCHD:-none}" in
  system)
    launchctl bootout system/com.eyeofhorus.console >/dev/null 2>&1 || true
    launchctl bootout system/com.eyeofhorus.postgres >/dev/null 2>&1 || true
    rm -f /Library/LaunchDaemons/com.eyeofhorus.console.plist \
          /Library/LaunchDaemons/com.eyeofhorus.postgres.plist
    echo "Removed launchd daemons."
    ;;
  agent)
    launchctl bootout "gui/$(id -u)/com.eyeofhorus.console" >/dev/null 2>&1 || true
    launchctl bootout "gui/$(id -u)/com.eyeofhorus.postgres" >/dev/null 2>&1 || true
    rm -f "$HOME/Library/LaunchAgents/com.eyeofhorus.console.plist" \
          "$HOME/Library/LaunchAgents/com.eyeofhorus.postgres.plist"
    echo "Removed LaunchAgents."
    ;;
esac
if [ -f "$RUN_DIR/app.pid" ]; then
  kill "$(cat "$RUN_DIR/app.pid")" >/dev/null 2>&1 || true
fi
# Forget the .pkg receipt if this was a package install.
if command -v pkgutil >/dev/null 2>&1; then
  pkgutil --forget com.eyeofhorus.console >/dev/null 2>&1 || true
fi

if [ "$DATA_CHOICE" = "remove" ]; then
  rm -rf "$INSTALL_DIR"
  case "$DATA_DIR" in "$INSTALL_DIR"/*) ;; *) rm -rf "$DATA_DIR" ;; esac
  case "$CONFIG_DIR" in "$INSTALL_DIR"/*) ;; *) rm -rf "$CONFIG_DIR" ;; esac
  case "$LOG_DIR" in "$INSTALL_DIR"/*) ;; *) rm -rf "$LOG_DIR" ;; esac
  # Remove the service account too (only on full removal).
  if [ "$MODE" = "system" ] && id "$SERVICE_USER" >/dev/null 2>&1; then
    dscl . -delete "/Users/$SERVICE_USER" >/dev/null 2>&1 || true
    dscl . -delete "/Groups/$SERVICE_USER" >/dev/null 2>&1 || true
    echo "Removed service user $SERVICE_USER."
  fi
  echo "Removed install, data, config and logs."
else
  # Keep data + config; remove program files. Retain uninstall.sh +
  # .install.conf so the kept data can still be removed later.
  rm -rf "$INSTALL_DIR/app" "$INSTALL_DIR/runtime" "$INSTALL_DIR/bin" \
    "$INSTALL_DIR/VERSION" "$INSTALL_DIR/README-MACOS.md" \
    "$INSTALL_DIR/install.sh" "$INSTALL_DIR/eyeofhorusctl.sh"
  echo "Removed program files. Kept:"
  echo "  data  : $DATA_DIR"
  echo "  config: $CONFIG_DIR"
  echo "Reinstalling into the same location will reuse them."
  echo "To delete them later: $INSTALL_DIR/uninstall.sh --remove-data --yes"
fi
echo "Done."
