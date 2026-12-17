#!/usr/bin/env bash
# Builds a macOS .pkg (daemon + launchd plist). Must run on macOS with
# pkgbuild; on Linux this script only stages/inspects the payload and
# says so honestly. Unsigned/un-notarized until Gustavo provides an
# Apple Developer ID.
set -euo pipefail
cd "$(dirname "$0")/../.."
VERSION="$(node -p "require('./package.json').version" 2>/dev/null || echo 0.3.0)"
OUT="${1:-dist-agent}"; mkdir -p "$OUT"
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/payload/opt/eyeofhorus-agent/yara" "$STAGE/payload/Library/LaunchDaemons"
cp agent/eyeofhorus-agent.mjs "$STAGE/payload/opt/eyeofhorus-agent/"
cp agent/yara/eyeofhorus.yar "$STAGE/payload/opt/eyeofhorus-agent/yara/"
cat > "$STAGE/payload/Library/LaunchDaemons/com.eyeofhorus.agent.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.eyeofhorus.agent</string>
  <key>ProgramArguments</key><array>
    <string>/usr/local/bin/node</string>
    <string>/opt/eyeofhorus-agent/eyeofhorus-agent.mjs</string>
    <string>run</string><string>--config</string>
    <string>/Library/Application Support/EyeOfHorusAgent/config.json</string>
  </array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
EOF
if [ "$(uname -s)" = "Darwin" ] && command -v pkgbuild >/dev/null; then
  pkgbuild --root "$STAGE/payload" --identifier com.eyeofhorus.agent \
    --version "$VERSION" "$OUT/eyeofhorus-agent-$VERSION.pkg"
  echo "Built $OUT/eyeofhorus-agent-$VERSION.pkg (unsigned; notarization needs Apple Developer ID)"
else
  echo "Not on macOS/pkgbuild unavailable: staged payload only, no .pkg built."
  find "$STAGE/payload" -type f
  exit 3
fi
