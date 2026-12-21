#!/usr/bin/env bash
# Builds a .deb (daemon + BUNDLED Node.js runtime + systemd unit; no Node
# needed on the target). ARCH=amd64 (default) or arm64.
# Install: sudo dpkg -i eyeofhorus-agent_*.deb, then write
# /etc/eyeofhorus-agent/config.json (server/key) and systemctl enable --now.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck disable=SC1091
. agent/packaging/node-runtime.sh
# shellcheck disable=SC1091
. agent/packaging/native-runtime.sh
VERSION="$(node -p "require('./package.json').version" 2>/dev/null || echo 0.24.0)"
ARCH="${ARCH:-amd64}"
case "$ARCH" in
  amd64) NODE_ARCH=x64 ;;
  arm64) NODE_ARCH=arm64 ;;
  *) echo "ARCH must be amd64 or arm64" >&2; exit 2 ;;
esac
OUT="${1:-dist-agent}"; mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
STAGE="$(mktemp -d "$OUT/.stage.XXXXXX")"; trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/DEBIAN" "$STAGE/opt/eyeofhorus-agent/yara" "$STAGE/etc/eyeofhorus-agent" \
  "$STAGE/lib/systemd/system" "$STAGE/usr/share/applications"
cp agent/eyeofhorus-agent.mjs "$STAGE/opt/eyeofhorus-agent/"
stage_native "linux-$NODE_ARCH" "$STAGE/opt/eyeofhorus-agent"
VERSION="$VERSION" node scripts/protect-bundle.mjs agent "$STAGE/opt/eyeofhorus-agent"
cp agent/yara/eyeofhorus.yar "$STAGE/opt/eyeofhorus-agent/yara/"
cp agent/packaging/eyeofhorus-agent-status.desktop "$STAGE/usr/share/applications/"
stage_node_runtime "linux-$NODE_ARCH" "$STAGE/opt/eyeofhorus-agent"
cat > "$STAGE/opt/eyeofhorus-agent/VERSION" <<EOF
eyeofhorus-agent $VERSION (linux-$NODE_ARCH, self-contained: bundled Node $EOH_NODE_VERSION)
EOF
cat > "$STAGE/lib/systemd/system/eyeofhorus-agent.service" <<'EOF'
[Unit]
Description=Eyeofhorus endpoint agent (tamper-locked; uninstall from web console)
After=network-online.target
[Service]
ExecStart=/opt/eyeofhorus-agent/runtime/node/bin/node /opt/eyeofhorus-agent/eyeofhorus-agent.mjs run --config /etc/eyeofhorus-agent/config.json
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
Architecture: $ARCH
Recommends: clamav, clamav-freshclam, yara
Maintainer: Cyverax
Description: Eyeofhorus endpoint agent (XDR/AV, tamper-locked, self-contained)
 Enrolls with the Eyeofhorus console, heartbeats, ships inventory and
 telemetry, executes console commands, scans with ClamAV/hash-IOC/YARA.
 Bundles its own Node.js runtime; no Node installation required.
 Local uninstall is refused without a console-issued unlock token.
EOF
cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/sh
# Tamper lock: package removal requires a console unlock token.
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if [ -f /etc/eyeofhorus-agent/config.json ] && [ ! -f /etc/eyeofhorus-agent/.unlock-verified ]; then
    echo "Eyeofhorus agent is tamper-locked: uninstall from the web console, or redeem a console unlock token first (docs/AGENT.md). Removal refused." >&2
    # Report the attempt if the daemon is reachable via its CLI.
    /opt/eyeofhorus-agent/runtime/node/bin/node /opt/eyeofhorus-agent/eyeofhorus-agent.mjs stop --config /etc/eyeofhorus-agent/config.json >/dev/null 2>&1 || true
    exit 1
  fi
fi
exit 0
EOF
chmod 755 "$STAGE" "$STAGE/DEBIAN"
chmod 755 "$STAGE/DEBIAN/prerm" "$STAGE/opt/eyeofhorus-agent/eyeofhorus-agent.mjs"
NAME="eyeofhorus-agent_${VERSION}_${ARCH}.deb"
dpkg-deb --build "$STAGE" "$OUT/$NAME"
(cd "$OUT" && sha256sum "$NAME" > "$NAME.sha256")
echo "Built $OUT/$NAME"
