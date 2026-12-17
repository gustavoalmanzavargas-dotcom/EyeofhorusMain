#!/usr/bin/env bash
# Builds a .deb (daemon + systemd unit). Live-tested package contents on
# Linux; install with: sudo dpkg -i eyeofhorus-agent_*.deb, then write
# /etc/eyeofhorus-agent/config.json (server/key) and systemctl enable --now.
set -euo pipefail
cd "$(dirname "$0")/../.."
VERSION="$(node -p "require('./package.json').version" 2>/dev/null || echo 0.2.0)"
OUT="${1:-dist-agent}"; mkdir -p "$OUT"
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/DEBIAN" "$STAGE/opt/eyeofhorus-agent/yara" "$STAGE/etc/eyeofhorus-agent" \
  "$STAGE/lib/systemd/system" "$STAGE/usr/share/applications"
cp agent/eyeofhorus-agent.mjs "$STAGE/opt/eyeofhorus-agent/"
cp agent/yara/eyeofhorus.yar "$STAGE/opt/eyeofhorus-agent/yara/"
cp agent/packaging/eyeofhorus-agent-status.desktop "$STAGE/usr/share/applications/"
cat > "$STAGE/lib/systemd/system/eyeofhorus-agent.service" <<'EOF'
[Unit]
Description=Eyeofhorus endpoint agent (tamper-locked; uninstall from web console)
After=network-online.target
[Service]
ExecStart=/usr/bin/env node /opt/eyeofhorus-agent/eyeofhorus-agent.mjs run --config /etc/eyeofhorus-agent/config.json
Restart=always
RestartSec=5
TimeoutStopSec=20
[Install]
WantedBy=multi-user.target
EOF
cat > "$STAGE/DEBIAN/control" <<EOF
Package: eyeofhorus-agent
Version: $VERSION
Section: admin
Priority: optional
Architecture: all
Depends: nodejs (>= 18)
Recommends: clamav, clamav-freshclam, yara
Maintainer: Cyverax
Description: Eyeofhorus endpoint agent (XDR/AV, tamper-locked)
 Enrolls with the Eyeofhorus console, heartbeats, ships inventory and
 telemetry, executes console commands, scans with ClamAV/hash-IOC/YARA.
 Local uninstall is refused without a console-issued unlock token.
EOF
cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/sh
# Tamper lock: package removal requires a console unlock token.
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if [ -f /etc/eyeofhorus-agent/config.json ] && [ ! -f /etc/eyeofhorus-agent/.unlock-verified ]; then
    echo "Eyeofhorus agent is tamper-locked: uninstall from the web console, or redeem a console unlock token first (docs/AGENT.md). Removal refused." >&2
    # Report the attempt if the daemon is reachable via its CLI.
    node /opt/eyeofhorus-agent/eyeofhorus-agent.mjs stop --config /etc/eyeofhorus-agent/config.json >/dev/null 2>&1 || true
    exit 1
  fi
fi
exit 0
EOF
chmod 755 "$STAGE" "$STAGE/DEBIAN"
chmod 755 "$STAGE/DEBIAN/prerm" "$STAGE/opt/eyeofhorus-agent/eyeofhorus-agent.mjs"
dpkg-deb --build "$STAGE" "$OUT/eyeofhorus-agent_${VERSION}_all.deb"
echo "Built $OUT/eyeofhorus-agent_${VERSION}_all.deb"
