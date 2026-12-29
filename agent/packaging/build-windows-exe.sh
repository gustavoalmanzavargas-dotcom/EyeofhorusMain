#!/usr/bin/env bash
# Builds eyeofhorus-agent-<version>-windows-x64-setup.exe (NSIS) with the
# BUNDLED Node.js runtime: no Node needed on the target.
# Built/inspected on Linux with makensis; NOT live-tested on real Windows
# and unsigned (SmartScreen expected until a code-signing certificate).
set -euo pipefail
umask 022
cd "$(dirname "$0")/../.."
# shellcheck disable=SC1091
. agent/packaging/node-runtime.sh
# shellcheck disable=SC1091
. agent/packaging/native-runtime.sh
command -v makensis >/dev/null 2>&1 || {
  echo "makensis not found. Install NSIS first (e.g. sudo apt install nsis)." >&2
  exit 1
}
VERSION="${VERSION:-$(node -p "require('./package.json').version")}"
OUT="${1:-dist-agent}"; mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
STAGE="$(mktemp -d "$OUT/.stage.XXXXXX")"; trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/yara"
cp agent/eyeofhorus-agent.mjs "$STAGE/"
stage_native "windows-x64" "$STAGE"
VERSION="$VERSION" node scripts/protect-bundle.mjs agent "$STAGE"
# Horus logo tray icons (green/amber/red status dot), generated from
# the logo geometry -- never a generic shield.
node scripts/generate-icons.mjs >/dev/null
cp agent/packaging/eyeofhorus-tray.ps1 "$STAGE/"
mkdir -p "$STAGE/icons"
cp agent/packaging/icons/eyeofhorus.ico agent/packaging/icons/eyeofhorus-protected.ico \
   agent/packaging/icons/eyeofhorus-attention.ico agent/packaging/icons/eyeofhorus-offline.ico \
   agent/packaging/icons/eyeofhorus.png agent/packaging/icons/eyeofhorus-protected.png \
   agent/packaging/icons/eyeofhorus-attention.png agent/packaging/icons/eyeofhorus-offline.png \
   "$STAGE/icons/"
cp agent/yara/eyeofhorus.yar "$STAGE/yara/"
# Phase 55: pinned WinSW service wrapper (node.exe is not SCM-aware;
# the old sc.exe service never really started). Same pin as the
# console Windows installer.
WINSW_URL="https://github.com/winsw/winsw/releases/download/v2.12.0/WinSW-x64.exe"
WINSW_SHA256="05b82d46ad331cc16bdc00de5c6332c1ef818df8ceefcd49c726553209b3a0da"
curl -fL --retry 3 -o "$STAGE/EyeOfHorusAgentService.exe.part" "$WINSW_URL"
echo "$WINSW_SHA256  $STAGE/EyeOfHorusAgentService.exe.part" | sha256sum -c -
mv "$STAGE/EyeOfHorusAgentService.exe.part" "$STAGE/EyeOfHorusAgentService.exe"
cp installer/windows/WinSW-LICENSE.txt "$STAGE/WinSW-LICENSE.txt"
stage_node_runtime "win-x64" "$STAGE"
cat > "$STAGE/VERSION" <<EOF
eyeofhorus-agent $VERSION (windows-x64, self-contained: bundled Node $EOH_NODE_VERSION, unsigned)
EOF
desc="$(file -b "$STAGE/runtime/node/node.exe")"
echo "bundled node.exe: $desc"
case "$desc" in
  *PE32+*x86-64*Windows*) ;;
  *) echo "ERROR: bundled node.exe is not a Windows x64 PE binary" >&2; exit 1 ;;
esac
NAME="eyeofhorus-agent-$VERSION-windows-x64-setup.exe"
TMPDIR="$STAGE" makensis -V2 \
  -DVERSION="$VERSION" \
  -DSTAGE_DIR="$STAGE" \
  -DOUTFILE="$OUT/$NAME" \
  agent/packaging/eyeofhorus-agent.nsi
(cd "$OUT" && sha256sum "$NAME" > "$NAME.sha256")
echo "Built $OUT/$NAME (unsigned; not live-tested on real Windows)"
