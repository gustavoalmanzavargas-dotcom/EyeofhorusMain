#!/bin/bash
# Cyverax Horus Shield agent menu-bar app launcher (macOS LaunchAgent, user
# session, starts at login). Runs the Horus-logo menu-bar app
# (eyeofhorus-menubar.js via osascript/JXA: logo always in the menu
# bar, green/amber/red status dot, real device state, Scan now /
# Open console / View alerts). If the menu-bar app cannot run, falls
# back to the notification poller below. It cannot stop/uninstall
# the agent (tamper lock: console only).
# HONEST STATUS: built/inspected on Linux, NOT live-tested on a real
# Mac; unsigned/un-notarized.
set -u
PORT="${EOH_STATUS_PORT:-8917}"
DIR="$(cd "$(dirname "$0")" && pwd)"
if [ "${EOH_TRAY_NOTIFIER:-}" != "1" ] && command -v osascript >/dev/null 2>&1 \
   && [ -f "$DIR/eyeofhorus-menubar.js" ] \
   && [ -f "$DIR/icons/eyeofhorus-menubar-protected.png" ]; then
  EOH_TRAY_DIR="$DIR" EOH_STATUS_PORT="$PORT" \
    osascript -l JavaScript "$DIR/eyeofhorus-menubar.js"
  # Menu-bar app exited (error or session end): fall through to the
  # notifier so the user still gets isolation/stale alerts. The
  # LaunchAgent KeepAlive restarts this script at next login.
  echo "eyeofhorus-tray: menu-bar app exited; running notification fallback" >&2
fi
LAST="init"
while true; do
  STATUS="$(curl -fsS --max-time 5 "http://127.0.0.1:$PORT/api/status" 2>/dev/null || true)"
  ALERT=""
  if printf '%s' "$STATUS" | grep -q '"isolated": true'; then
    ALERT="isolated"
    MSG="This host is isolated by the Cyverax Horus Shield console."
  elif printf '%s' "$STATUS" | grep -q '"stale": true'; then
    ALERT="stale"
    MSG="Antivirus signatures are stale or missing."
  elif [ -z "$STATUS" ]; then
    ALERT="offline"
    MSG="Cyverax Horus Shield agent status service is unreachable."
  fi
  if [ -n "$ALERT" ] && [ "$ALERT" != "$LAST" ] && [ "$LAST" != "init" ] \
     && command -v osascript >/dev/null 2>&1; then
    osascript -e "display notification \"$MSG\" with title \"Cyverax Horus Shield\"" >/dev/null 2>&1 || true
  fi
  LAST="$ALERT"
  sleep 60
done
