#!/usr/bin/env bash
# Build the self-contained Cyverax Horus Shield Windows installer:
#   eyeofhorus-<version>-windows-x64-setup.exe   (single NSIS installer)
# bundling the Node.js runtime, PostgreSQL server binaries, a service
# wrapper (WinSW), the built app and its production dependencies.
# Nothing is downloaded at install time on the target machine.
#
# Bundled components (pinned + SHA-256 verified at build time):
#   Node.js 24.22.1   https://nodejs.org/dist/v24.22.1/
#                     (hash matches the official SHASUMS256.txt entry for
#                      node-v24.22.1-win-x64.zip)
#   PostgreSQL 17.6-1 EnterpriseDB official Windows x64 binaries zip
#                     https://get.enterprisedb.com/postgresql/
#                     (EnterpriseDB publishes no checksum file for this zip;
#                      the hash below was computed from the official zip
#                      downloaded over HTTPS and is pinned here so any
#                      later change fails the build)
#   WinSW 2.12.0      https://github.com/winsw/winsw/releases (MIT licence,
#                     see WinSW-LICENSE.txt; hash pinned as above)
#
# Build host requirements: Linux (or any POSIX) with bash, curl, unzip,
# Node.js + npm (to build the app), and NSIS (makensis, e.g. apt install nsis).
#
# Usage: installer/windows/build.sh [output-dir]
# Env:   VERSION (default: package.json), BUILD_CACHE (download cache dir)
set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
VERSION="${VERSION:-$(node -p "require('$REPO_ROOT/package.json').version")}"
OUT_DIR="${1:-$REPO_ROOT/dist-installer}"
CACHE="${BUILD_CACHE:-$SCRIPT_DIR/.cache}"
command -v makensis >/dev/null 2>&1 || {
  echo "makensis not found. Install NSIS first (e.g. sudo apt install nsis)." >&2
  exit 1
}
mkdir -p "$CACHE" "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
# Staging is large (~700 MB unpacked); keep it next to the output, not /tmp.
STAGE_PARENT="$(mktemp -d "$OUT_DIR/.stage.XXXXXX")"
trap 'rm -rf "$STAGE_PARENT"' EXIT
STAGE="$STAGE_PARENT/stage"
mkdir -p "$STAGE/app" "$STAGE/runtime/node" "$STAGE/runtime/postgres" \
         "$STAGE/service" "$STAGE/scripts"

NODE_VERSION="24.22.1"
NODE_ZIP="node-v$NODE_VERSION-win-x64.zip"
NODE_URL="https://nodejs.org/dist/v$NODE_VERSION/$NODE_ZIP"
# From https://nodejs.org/dist/v24.22.1/SHASUMS256.txt
NODE_SHA256="d2046d28c2c3dcd211ac5145c0bf30e2047ef9dfb306693c8c6e2eccd8b95fa5"

PG_VERSION="17.6-1"
PG_ZIP="postgresql-$PG_VERSION-windows-x64-binaries.zip"
PG_URL="https://get.enterprisedb.com/postgresql/$PG_ZIP"
PG_SHA256="d378882abd001a186735acd6f6ba716bca6ccd192e800412d4fd15ed25376b3e"

WINSW_VERSION="2.12.0"
WINSW_EXE="WinSW-x64.exe"
WINSW_URL="https://github.com/winsw/winsw/releases/download/v$WINSW_VERSION/$WINSW_EXE"
WINSW_SHA256="05b82d46ad331cc16bdc00de5c6332c1ef818df8ceefcd49c726553209b3a0da"

download_verified() { # url file sha256
  if [ ! -f "$CACHE/$2" ]; then
    echo "Downloading $1"
    curl -fL --retry 3 -o "$CACHE/$2.part" "$1"
    mv "$CACHE/$2.part" "$CACHE/$2"
  fi
  echo "$3  $CACHE/$2" | sha256sum -c -
}

echo "== Building app =="
cd "$REPO_ROOT"
# --ignore-scripts: the build needs no native compilation (esbuild/vite ship
# platform binaries as optional deps); this also avoids building
# better-sqlite3, which the PostgreSQL-only bundle drops anyway.
npm ci --ignore-scripts --no-audit --no-fund
npm run build
[ -f dist/server.cjs ] && [ -f dist/index.html ]

echo "== Production dependencies (Windows x64, PostgreSQL only) =="
cp package.json package-lock.json "$STAGE/app/"
# --os/--cpu make npm resolve optional platform deps for Windows x64 even
# though this build runs on Linux. --ignore-scripts: no native builds at
# bundle time; argon2 ships prebuilt binaries inside its npm tarball
# (prebuilds/win32-x64/*.node, loaded via node-gyp-build).
(cd "$STAGE/app" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
  --os=win32 --cpu=x64)
# The installer always ships PostgreSQL; other dialect drivers are lazy-loaded
# by Knex only when configured, so drop them (incl. the native sqlite build).
rm -rf "$STAGE/app/node_modules/better-sqlite3" \
       "$STAGE/app/node_modules/mysql2" \
       "$STAGE/app/node_modules/tedious" \
       "$STAGE/app/node_modules/@types" \
       "$STAGE/app/node_modules/.bin" \
       "$STAGE/app/package-lock.json"
# Client-only libraries are already compiled into dist/ assets.
rm -rf "$STAGE/app/node_modules/react" "$STAGE/app/node_modules/react-dom" \
       "$STAGE/app/node_modules/recharts" "$STAGE/app/node_modules/lucide-react" \
       "$STAGE/app/node_modules/d3-geo" "$STAGE/app/node_modules/topojson-client" \
       "$STAGE/app/node_modules/world-atlas" "$STAGE/app/node_modules/scheduler"
# Drop non-Windows native prebuilds (argon2 ships linux/darwin/win32).
find "$STAGE/app/node_modules" -type d -path '*/prebuilds/*' \
  ! -name 'win32-x64' ! -name 'prebuilds' -prune -exec rm -rf {} + 2>/dev/null || true
# Every remaining native module must be a Windows PE binary, never a Linux
# ELF built on this machine. Fail the build otherwise.
echo "-- native modules in bundle:"
found_native=0
while IFS= read -r -d '' f; do
  found_native=1
  desc="$(file -b "$f")"
  echo "   ${f#"$STAGE/app/"}: $desc"
  case "$desc" in
    *PE32+*x86-64*Windows*) ;;
    *) echo "ERROR: native module is not a Windows x64 PE binary: $f" >&2; exit 1 ;;
  esac
done < <(find "$STAGE/app/node_modules" -name '*.node' -print0)
[ "$found_native" = "1" ] || { echo "ERROR: no native modules found (argon2 prebuild missing?)" >&2; exit 1; }
cp -R dist "$STAGE/app/dist"
cp -R agent "$STAGE/app/agent"
cp -R content-packs "$STAGE/app/content-packs"
rm -f "$STAGE/app/dist/server.cjs.map"
# Phase 14 code protection: minified/watermarked JS, no source maps or
# source tree, integrity manifest tied to licensing (see
# scripts/protect-bundle.mjs and server/integrity.ts).
VERSION="$VERSION" node "$REPO_ROOT/scripts/protect-bundle.mjs" app "$STAGE/app"

echo "== Node.js $NODE_VERSION runtime (win-x64) =="
download_verified "$NODE_URL" "$NODE_ZIP" "$NODE_SHA256"
NODE_EXTRACT="$STAGE_PARENT/node-extract"
mkdir -p "$NODE_EXTRACT"
unzip -q "$CACHE/$NODE_ZIP" -d "$NODE_EXTRACT"
# Only the runtime binary + licence are needed to run the app.
cp "$NODE_EXTRACT/node-v$NODE_VERSION-win-x64/node.exe" "$STAGE/runtime/node/node.exe"
cp "$NODE_EXTRACT/node-v$NODE_VERSION-win-x64/LICENSE" "$STAGE/runtime/node/LICENSE"
file "$STAGE/runtime/node/node.exe"

echo "== PostgreSQL $PG_VERSION binaries (win-x64) =="
download_verified "$PG_URL" "$PG_ZIP" "$PG_SHA256"
PG_EXTRACT="$STAGE_PARENT/pg-extract"
mkdir -p "$PG_EXTRACT"
unzip -q "$CACHE/$PG_ZIP" -d "$PG_EXTRACT"
# Runtime only: bin + lib + share. pgAdmin 4, StackBuilder, headers and
# docs are not needed to run the bundled server.
cp -R "$PG_EXTRACT/pgsql/bin" "$PG_EXTRACT/pgsql/lib" "$PG_EXTRACT/pgsql/share" \
  "$STAGE/runtime/postgres/"
rm -f "$STAGE/runtime/postgres/bin/"*.lib "$STAGE/runtime/postgres/lib/"*.lib \
      "$STAGE/runtime/postgres/lib/"*.a
rm -rf "$STAGE/runtime/postgres/share/locale" \
       "$STAGE/runtime/postgres/lib/pkgconfig"
for exe in postgres.exe initdb.exe pg_ctl.exe psql.exe; do
  [ -f "$STAGE/runtime/postgres/bin/$exe" ] || { echo "ERROR: missing $exe" >&2; exit 1; }
  file "$STAGE/runtime/postgres/bin/$exe"
done

echo "== WinSW $WINSW_VERSION service wrapper =="
# WinSW (MIT) runs the Node app as a real Windows service; node.exe alone
# cannot talk to the Service Control Manager. It is a single self-contained
# exe, renamed to EyeofhorusService.exe (its XML config sits beside it and
# is generated at install time by scripts/setup.ps1).
download_verified "$WINSW_URL" "$WINSW_EXE" "$WINSW_SHA256"
cp "$CACHE/$WINSW_EXE" "$STAGE/service/EyeofhorusService.exe"
cp "$SCRIPT_DIR/WinSW-LICENSE.txt" "$STAGE/service/WinSW-LICENSE.txt"
file "$STAGE/service/EyeofhorusService.exe"

echo "== Installer scripts =="
cp "$SCRIPT_DIR/scripts/setup.ps1" "$SCRIPT_DIR/scripts/run-app.ps1" \
   "$SCRIPT_DIR/scripts/eyeofhorusctl.ps1" \
   "$SCRIPT_DIR/scripts/ensure-db.js" \
   "$SCRIPT_DIR/scripts/console-get.js" \
   "$SCRIPT_DIR/../gen-self-signed-cert.cjs" "$STAGE/scripts/"
cp "$SCRIPT_DIR/README.md" "$STAGE/README-WINDOWS.md"
cat > "$STAGE/VERSION" <<EOF
eyeofhorus $VERSION (windows-x64)
node $NODE_VERSION ($NODE_URL)
postgresql $PG_VERSION ($PG_URL)
winsw $WINSW_VERSION ($WINSW_URL)
EOF

echo "== NSIS installer =="
SETUP_NAME="eyeofhorus-$VERSION-windows-x64-setup.exe"
# TMPDIR: makensis mmaps its solid-LZMA temp file; /tmp may be a small tmpfs.
TMPDIR="$STAGE_PARENT" makensis -V2 \
  -DVERSION="$VERSION" \
  -DSTAGE_DIR="$STAGE" \
  -DOUTFILE="$OUT_DIR/$SETUP_NAME" \
  "$SCRIPT_DIR/eyeofhorus.nsi"
(cd "$OUT_DIR" && sha256sum "$SETUP_NAME" > "$SETUP_NAME.sha256")
ls -lh "$OUT_DIR/$SETUP_NAME"
cat "$OUT_DIR/$SETUP_NAME.sha256"
echo "Done: $OUT_DIR/$SETUP_NAME"
