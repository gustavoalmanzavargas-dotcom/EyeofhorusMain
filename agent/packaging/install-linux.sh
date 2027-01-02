#!/usr/bin/env bash
# Offline/local install from the agent tarball:
#   EOH_SERVER=https://console EOH_KEY=eoh_reg_... sudo ./install.sh
# Self-signed console: also set EOH_TLS_PIN=<pin from Deploy Agent>.
# (The console Deploy Agent one-liner does the same over HTTP.)
# Self-contained: uses the Node.js runtime bundled in the tarball
# (runtime/node/bin/node); a system Node >= 18 is only a fallback.
set -euo pipefail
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
if [ "$(id -u)" = "0" ]; then INSTALL_DIR=/opt/eyeofhorus-agent; CONFIG_DIR=/etc/eyeofhorus-agent;
else INSTALL_DIR="$HOME/.local/share/eyeofhorus-agent"; CONFIG_DIR="$HOME/.config/eyeofhorus-agent"; fi
mkdir -p "$INSTALL_DIR/yara" "$CONFIG_DIR/state"
cp eyeofhorus-agent.mjs "$INSTALL_DIR/"; cp yara/eyeofhorus.yar "$INSTALL_DIR/yara/"
# Native scan sidecar (phase 18; optional accelerator, JS fallback).
if [ -f native/horus-scan ]; then
  mkdir -p "$INSTALL_DIR/native"; cp native/horus-scan "$INSTALL_DIR/native/"; chmod 755 "$INSTALL_DIR/native/horus-scan"
fi
if [ -f INTEGRITY.json ]; then cp INTEGRITY.json "$INSTALL_DIR/"; fi
# Horus logo tray + launcher icon (status dot: green/amber/red).
if [ -f eyeofhorus-tray.py ]; then cp eyeofhorus-tray.py "$INSTALL_DIR/"; chmod 755 "$INSTALL_DIR/eyeofhorus-tray.py"; fi
if [ -d icons ]; then mkdir -p "$INSTALL_DIR/icons"; cp icons/* "$INSTALL_DIR/icons/"; fi
if [ "$(id -u)" = "0" ]; then
  ICON_BASE=/usr/share/icons/hicolor; APP_DIR=/usr/share/applications; AUTOSTART_DIR=/etc/xdg/autostart
else
  ICON_BASE="$HOME/.local/share/icons/hicolor"; APP_DIR="$HOME/.local/share/applications"; AUTOSTART_DIR="$HOME/.config/autostart"
fi
mkdir -p "$ICON_BASE/256x256/apps" "$ICON_BASE/64x64/apps" "$APP_DIR" "$AUTOSTART_DIR"
[ -f icons/eyeofhorus.png ] && cp icons/eyeofhorus.png "$ICON_BASE/256x256/apps/eyeofhorus.png"
[ -f icons/eyeofhorus-64.png ] && cp icons/eyeofhorus-64.png "$ICON_BASE/64x64/apps/eyeofhorus.png"
if [ -f eyeofhorus-agent-status.desktop ]; then
  sed "s|^Exec=.*|Exec=$INSTALL_DIR/eyeofhorus-tray.py --window|" eyeofhorus-agent-status.desktop > "$APP_DIR/eyeofhorus-agent-status.desktop"
fi
if [ -f eyeofhorus-agent-tray.desktop ]; then
  sed "s|^Exec=.*|Exec=$INSTALL_DIR/eyeofhorus-tray.py|" eyeofhorus-agent-tray.desktop > "$AUTOSTART_DIR/eyeofhorus-agent-tray.desktop"
  echo "Horus logo tray autostart installed (starts at login)"
fi
# Install the bundled runtime next to the daemon (service uses it directly).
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
cat > "$CONFIG_DIR/config.json" <<EOF
{ "server": "$EOH_SERVER", "tlsPin": "${EOH_TLS_PIN:-}", "key": "$EOH_KEY", "installDir": "$INSTALL_DIR", "stateDir": "$CONFIG_DIR/state" }
EOF
chmod 600 "$CONFIG_DIR/config.json"
"$NODE_BIN" "$INSTALL_DIR/eyeofhorus-agent.mjs" enroll --config "$CONFIG_DIR/config.json"
if [ "$(id -u)" = "0" ] && command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/eyeofhorus-agent.service <<EOF
[Unit]
Description=Cyverax Horus Shield endpoint agent (tamper-locked; uninstall from web console)
After=network-online.target
[Service]
ExecStart=$NODE_BIN $INSTALL_DIR/eyeofhorus-agent.mjs run --config $CONFIG_DIR/config.json
Restart=always
RestartSec=5
TimeoutStopSec=20
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload && systemctl enable --now eyeofhorus-agent.service
  echo "systemd service eyeofhorus-agent started"
else
  nohup "$NODE_BIN" "$INSTALL_DIR/eyeofhorus-agent.mjs" run --config "$CONFIG_DIR/config.json" >>"$CONFIG_DIR/agent.log" 2>&1 &
  echo "agent started in background (pid $!)"
fi
echo "Status UI: http://127.0.0.1:8917 — uninstall only from the web console (tamper lock)"
