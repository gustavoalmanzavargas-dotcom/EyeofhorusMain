#!/usr/bin/env bash
# Builds eyeofhorus-agent-<version>-linux.tar.gz (daemon + yara + install
# script). Live-tested on Linux. Requires Node >=18 on the target host
# (the console Deploy Agent flow checks and explains).
set -euo pipefail
cd "$(dirname "$0")/../.."
VERSION="$(node -p "require('./package.json').version" 2>/dev/null || echo 0.2.0)"
OUT="${1:-dist-agent}"; mkdir -p "$OUT"
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/eyeofhorus-agent/yara"
cp agent/eyeofhorus-agent.mjs agent/README.md "$STAGE/eyeofhorus-agent/"
cp agent/yara/eyeofhorus.yar "$STAGE/eyeofhorus-agent/yara/"
cp agent/packaging/install-linux.sh "$STAGE/eyeofhorus-agent/install.sh"
cp agent/packaging/eyeofhorus-agent-status.desktop "$STAGE/eyeofhorus-agent/"
chmod +x "$STAGE/eyeofhorus-agent/install.sh" "$STAGE/eyeofhorus-agent/eyeofhorus-agent.mjs"
tar -czf "$OUT/eyeofhorus-agent-$VERSION-linux.tar.gz" -C "$STAGE" eyeofhorus-agent
(cd "$OUT" && sha256sum "eyeofhorus-agent-$VERSION-linux.tar.gz" > "eyeofhorus-agent-$VERSION-linux.tar.gz.sha256")
echo "Built $OUT/eyeofhorus-agent-$VERSION-linux.tar.gz"
