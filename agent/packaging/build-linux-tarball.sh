#!/usr/bin/env bash
# Builds eyeofhorus-agent-<version>-linux-<arch>.tar.gz (daemon + yara +
# install script + BUNDLED Node.js runtime: no Node needed on the target).
# Live-tested on Linux x64. ARCH=x64 (default) or arm64.
set -euo pipefail
umask 022

# v0.24.1 hotfix: a release built under a restrictive umask (e.g. 0007)
# shipped directories as 0770 root/root, so the eyeofhorus service user
# could not traverse to runtime/postgres/bin/initdb (Permission denied).
# Normalize every staged mode explicitly, independent of build-host umask:
# directories 755, executables 755, other files 644. No secrets ship in
# the bundle, so nothing staged needs a tighter mode.
normalize_modes() { # dir
  find "$1" -type d -exec chmod g-s {} + -exec chmod 755 {} +
  find "$1" -type f -perm /111 -exec chmod 755 {} +
  find "$1" -type f ! -perm /111 -exec chmod 644 {} +
}
cd "$(dirname "$0")/../.."
# shellcheck disable=SC1091
. agent/packaging/node-runtime.sh
# shellcheck disable=SC1091
. agent/packaging/native-runtime.sh
VERSION="$(node -p "require('./package.json').version" 2>/dev/null || echo 0.27.0)"
ARCH="${ARCH:-x64}"
case "$ARCH" in x64|arm64) ;; *) echo "ARCH must be x64 or arm64" >&2; exit 2 ;; esac
OUT="${1:-dist-agent}"; mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
STAGE="$(mktemp -d "$OUT/.stage.XXXXXX")"; trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/eyeofhorus-agent/yara"
cp agent/eyeofhorus-agent.mjs agent/README.md "$STAGE/eyeofhorus-agent/"
stage_native "linux-$ARCH" "$STAGE/eyeofhorus-agent"
# Phase 14: minified + watermarked agent, integrity manifest, LICENSE.
VERSION="$VERSION" node scripts/protect-bundle.mjs agent "$STAGE/eyeofhorus-agent"
cp agent/yara/eyeofhorus.yar "$STAGE/eyeofhorus-agent/yara/"
cp agent/packaging/install-linux.sh "$STAGE/eyeofhorus-agent/install.sh"
node scripts/generate-icons.mjs >/dev/null
cp agent/packaging/eyeofhorus-agent-status.desktop agent/packaging/eyeofhorus-agent-tray.desktop \
   agent/packaging/eyeofhorus-tray.py "$STAGE/eyeofhorus-agent/"
chmod 755 "$STAGE/eyeofhorus-agent/eyeofhorus-tray.py"
mkdir -p "$STAGE/eyeofhorus-agent/icons"
cp agent/packaging/icons/eyeofhorus.png agent/packaging/icons/eyeofhorus-64.png \
   agent/packaging/icons/eyeofhorus-protected-64.png agent/packaging/icons/eyeofhorus-attention-64.png \
   agent/packaging/icons/eyeofhorus-offline-64.png \
   "$STAGE/eyeofhorus-agent/icons/"
chmod +x "$STAGE/eyeofhorus-agent/install.sh" "$STAGE/eyeofhorus-agent/eyeofhorus-agent.mjs"
stage_node_runtime "linux-$ARCH" "$STAGE/eyeofhorus-agent"
cat > "$STAGE/eyeofhorus-agent/VERSION" <<EOF
eyeofhorus-agent $VERSION (linux-$ARCH, self-contained: bundled Node $EOH_NODE_VERSION)
EOF
normalize_modes "$STAGE"
NAME="eyeofhorus-agent-$VERSION-linux-$ARCH.tar.gz"
tar -czf "$OUT/$NAME" -C "$STAGE" eyeofhorus-agent
(cd "$OUT" && sha256sum "$NAME" > "$NAME.sha256")
echo "Built $OUT/$NAME"
