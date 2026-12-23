#!/bin/bash
# Offline/local install from the macOS agent tarball:
#   EOH_SERVER=https://console EOH_KEY=eoh_reg_... sudo ./install.sh
# Self-signed console: also set EOH_TLS_PIN=<pin from Deploy Agent>.
# (The console Deploy Agent one-liner does the same over HTTP.)
# Self-contained: uses the Node.js runtime bundled in the tarball
# (runtime/node/bin/node); no Node installation needed on the Mac.
# HONEST STATUS: built/inspected on Linux, not yet run on a real Mac;
# unsigned/un-notarized (needs Apple Developer ID + notarization).
set -eu
umask 022
cd "$(dirname "$0")"
: "${EOH_SERVER:?set EOH_SERVER to the console URL}"
: "${EOH_KEY:?set EOH_KEY to the registration key from the console}"
if [ -x "./runtime/node/bin/node" ]; then
  NODE_BIN="$(pwd)/runtime/node/bin/node"
else
  NODE_BIN="${EOH_NODE:-$(command -v node || true)}"
  [ -n "$NODE_BIN" ] || { echo "No bundled Node runtime and no system Node.js >=18 found" >&2; exit 2; }
fi
if [ "$(id -u)" = "0" ]; then
  INSTALL_DIR=/opt/eyeofhorus-agent
  CONFIG_DIR="/Library/Application Support/EyeOfHorusAgent"
else
  INSTALL_DIR="$HOME/.local/share/eyeofhorus-agent"
  CONFIG_DIR="$HOME/.config/eyeofhorus-agent"
  echo "[!] Not root: user-prefix install; launchd/tamper protection is weaker. Re-run with sudo for a system daemon."
fi
mkdir -p "$INSTALL_DIR/yara" "$CONFIG_DIR/state"
cp eyeofhorus-agent.mjs "$INSTALL_DIR/"; cp yara/eyeofhorus.yar "$INSTALL_DIR/yara/"
# Native scan sidecar (phase 18; optional accelerator, JS fallback).
if [ -f native/horus-scan ]; then
  mkdir -p "$INSTALL_DIR/native"; cp native/horus-scan "$INSTALL_DIR/native/"; chmod 755 "$INSTALL_DIR/native/horus-scan"
fi
if [ -f INTEGRITY.json ]; then cp INTEGRITY.json "$INSTALL_DIR/"; fi
if [ -f eyeofhorus-tray.sh ]; then cp eyeofhorus-tray.sh "$INSTALL_DIR/"; chmod 755 "$INSTALL_DIR/eyeofhorus-tray.sh"; fi
# Horus logo menu-bar app + status-dot icons.
if [ -f eyeofhorus-menubar.js ]; then cp eyeofhorus-menubar.js "$INSTALL_DIR/"; fi
if [ -d icons ]; then mkdir -p "$INSTALL_DIR/icons"; cp icons/* "$INSTALL_DIR/icons/"; fi
if [ -d "./runtime" ]; then
  rm -rf "$INSTALL_DIR/runtime"
  cp -R ./runtime "$INSTALL_DIR/runtime"
  # v0.24.1: normalize modes (restrictive-umask bundles shipped 0770 dirs)
  find "$INSTALL_DIR" -type d -exec chmod g-s {} + -exec chmod 755 {} +
  find "$INSTALL_DIR/runtime" -type f -perm /111 -exec chmod 755 {} + 2>/dev/null || true
  find "$INSTALL_DIR/runtime" -type f ! -perm /111 -exec chmod 644 {} + 2>/dev/null || true
  chmod 755 "$INSTALL_DIR/runtime/node/bin/node" 2>/dev/null || true
  NODE_BIN="$INSTALL_DIR/runtime/node/bin/node"
fi
if command -v xattr >/dev/null 2>&1; then
  xattr -dr com.apple.quarantine "$INSTALL_DIR" >/dev/null 2>&1 || true
fi
cat > "$CONFIG_DIR/config.json" <<EOF
{ "server": "$EOH_SERVER", "tlsPin": "${EOH_TLS_PIN:-}", "key": "$EOH_KEY", "installDir": "$INSTALL_DIR", "stateDir": "$CONFIG_DIR/state" }
EOF
chmod 600 "$CONFIG_DIR/config.json"
"$NODE_BIN" "$INSTALL_DIR/eyeofhorus-agent.mjs" enroll --config "$CONFIG_DIR/config.json"
if [ "$(id -u)" = "0" ]; then
  cat > /Library/LaunchDaemons/com.eyeofhorus.agent.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.eyeofhorus.agent</string>
  <key>ProgramArguments</key><array>
    <string>$NODE_BIN</string>
    <string>$INSTALL_DIR/eyeofhorus-agent.mjs</string>
    <string>run</string><string>--config</string><string>$CONFIG_DIR/config.json</string>
  </array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/log/eyeofhorus-agent.log</string>
  <key>StandardErrorPath</key><string>/var/log/eyeofhorus-agent.log</string>
</dict></plist>
EOF
  chmod 644 /Library/LaunchDaemons/com.eyeofhorus.agent.plist
  chown root:wheel /Library/LaunchDaemons/com.eyeofhorus.agent.plist
  launchctl bootout system/com.eyeofhorus.agent 2>/dev/null || true
  launchctl bootstrap system /Library/LaunchDaemons/com.eyeofhorus.agent.plist
  echo "launchd daemon com.eyeofhorus.agent loaded"
else
  nohup "$NODE_BIN" "$INSTALL_DIR/eyeofhorus-agent.mjs" run --config "$CONFIG_DIR/config.json" >>"$CONFIG_DIR/agent.log" 2>&1 &
  echo "agent started in background (pid $!)"
fi
# Tray/status notifier LaunchAgent (user session; status only).
if [ -f "$INSTALL_DIR/eyeofhorus-tray.sh" ]; then
  if [ "$(id -u)" = "0" ]; then TRAY_DIR="/Library/LaunchAgents"; else TRAY_DIR="$HOME/Library/LaunchAgents"; fi
  mkdir -p "$TRAY_DIR"
  cat > "$TRAY_DIR/com.eyeofhorus.agent.tray.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.eyeofhorus.agent.tray</string>
  <key>ProgramArguments</key><array>
    <string>/bin/bash</string><string>$INSTALL_DIR/eyeofhorus-tray.sh</string>
  </array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
EOF
  echo "macOS menu-bar app LaunchAgent installed (Horus logo, starts at user login)"
fi
echo "Status UI: http://127.0.0.1:8917 — uninstall only from the web console (tamper lock)"
