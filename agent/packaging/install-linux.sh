#!/usr/bin/env bash
# Offline/local install from the agent tarball: EOH_SERVER=... EOH_KEY=... sudo ./install.sh
# (The console Deploy Agent one-liner does the same over HTTP.)
set -euo pipefail
cd "$(dirname "$0")"
: "${EOH_SERVER:?set EOH_SERVER to the console URL}"
: "${EOH_KEY:?set EOH_KEY to the registration key from the console}"
NODE_BIN="${EOH_NODE:-$(command -v node || true)}"
[ -n "$NODE_BIN" ] || { echo "Node.js >=18 required" >&2; exit 2; }
if [ "$(id -u)" = "0" ]; then INSTALL_DIR=/opt/eyeofhorus-agent; CONFIG_DIR=/etc/eyeofhorus-agent;
else INSTALL_DIR="$HOME/.local/share/eyeofhorus-agent"; CONFIG_DIR="$HOME/.config/eyeofhorus-agent"; fi
mkdir -p "$INSTALL_DIR/yara" "$CONFIG_DIR/state"
cp eyeofhorus-agent.mjs "$INSTALL_DIR/"; cp yara/eyeofhorus.yar "$INSTALL_DIR/yara/"
cat > "$CONFIG_DIR/config.json" <<EOF
{ "server": "$EOH_SERVER", "key": "$EOH_KEY", "installDir": "$INSTALL_DIR", "stateDir": "$CONFIG_DIR/state" }
EOF
chmod 600 "$CONFIG_DIR/config.json"
"$NODE_BIN" "$INSTALL_DIR/eyeofhorus-agent.mjs" enroll --config "$CONFIG_DIR/config.json"
if [ "$(id -u)" = "0" ] && command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/eyeofhorus-agent.service <<EOF
[Unit]
Description=Eyeofhorus endpoint agent (tamper-locked; uninstall from web console)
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
