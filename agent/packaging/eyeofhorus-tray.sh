#!/bin/bash
# Eyeofhorus agent status notifier (macOS LaunchAgent, user session).
# Polls the agent loopback status API and posts a Notification Center
# alert when the host is isolated or signatures go stale. Clicking the
# "EyeOfHorus Status" app opens http://127.0.0.1:8917. This is a status
# notifier, not a native menu-bar app, and it cannot stop/uninstall the
# agent (tamper lock: console only).
# HONEST STATUS: built/inspected on Linux, NOT live-tested on a real Mac;
# unsigned/un-notarized.
set -u
PORT="${EOH_STATUS_PORT:-8917}"
LAST=""
while true; do
  STATUS="$(curl -fsS --max-time 5 "http://127.0.0.1:$PORT/api/status" 2>/dev/null || true)"
  ALERT=""
  if printf '%s' "$STATUS" | grep -q '"isolated": true'; then
    ALERT="isolated"
    MSG="This host is isolated by the Eyeofhorus console."
  elif printf '%s' "$STATUS" | grep -q '"stale": true'; then
    ALERT="stale"
    MSG="Antivirus signatures are stale or missing."
  fi
  if [ -n "$ALERT" ] && [ "$ALERT" != "$LAST" ] && command -v osascript >/dev/null 2>&1; then
    osascript -e "display notification \"$MSG\" with title \"Eyeofhorus Agent\"" >/dev/null 2>&1 || true
  fi
  LAST="$ALERT"
  sleep 60
done
