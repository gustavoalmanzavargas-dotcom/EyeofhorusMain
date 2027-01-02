#!/usr/bin/env bash
# Build the self-contained Cyverax Horus Shield Linux bundle:
#   eyeofhorus-<version>-linux-x64.tar.gz
# containing the Node.js runtime, PostgreSQL server binaries, the built app
# and its production dependencies, plus install.sh/uninstall.sh.
#
# Bundled components (pinned + checksum-verified):
#   Node.js 24.22.1   https://nodejs.org/dist/v24.22.1/ (SHASUMS256.txt)
#   PostgreSQL 17.6   zonky embedded-postgres binaries, Maven Central
#                     io.zonky.test.postgres:embedded-postgres-binaries-linux-amd64
#                     (official PostgreSQL binaries repackaged; .sha256 on Maven)
#
# Usage: installer/linux/build.sh [output-dir]
# Env:   VERSION (default: package.json), BUILD_CACHE (download cache dir)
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

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
VERSION="${VERSION:-$(node -p "require('$REPO_ROOT/package.json').version")}"
OUT_DIR="${1:-$REPO_ROOT/dist-installer}"
CACHE="${BUILD_CACHE:-$SCRIPT_DIR/.cache}"
STAGE_PARENT="$(mktemp -d "${TMPDIR:-/tmp}/eyeofhorus-linux-build.XXXXXX")"
# Staging can be large; keep it next to the output if /tmp is small.
if [ "$(df -Pk "${TMPDIR:-/tmp}" | awk 'NR==2{print $4}')" -lt 2097152 ]; then
  mkdir -p "$OUT_DIR"
  STAGE_PARENT="$(mktemp -d "$OUT_DIR/.stage.XXXXXX")"
fi
trap 'rm -rf "$STAGE_PARENT"' EXIT
BUNDLE_NAME="eyeofhorus-$VERSION-linux-x64"
STAGE="$STAGE_PARENT/$BUNDLE_NAME"
mkdir -p "$STAGE/app" "$STAGE/runtime/node/bin" "$STAGE/runtime/postgres" "$CACHE" "$OUT_DIR"

NODE_VERSION="24.22.1"
NODE_TARBALL="node-v$NODE_VERSION-linux-x64.tar.gz"
NODE_URL="https://nodejs.org/dist/v$NODE_VERSION/$NODE_TARBALL"
NODE_SHA256="eb6728e77c576a35162c122c45ccadf224d89ff00abc8dae46cc2897c6002d7c"

PG_VERSION="17.6.0"
PG_JAR="embedded-postgres-binaries-linux-amd64-$PG_VERSION.jar"
PG_URL="https://repo1.maven.org/maven2/io/zonky/test/postgres/embedded-postgres-binaries-linux-amd64/$PG_VERSION/$PG_JAR"
PG_SHA256="23da5a044b4fb7a5a081a45008c95749c873305328d73f86aefd56922ce1d29d"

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

echo "== Production dependencies (PostgreSQL only) =="
cp package.json package-lock.json "$STAGE/app/"
# --ignore-scripts: no native builds at bundle time (argon2 ships prebuilds;
# better-sqlite3 is dropped below anyway).
(cd "$STAGE/app" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund)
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
       "$STAGE/app/node_modules/world-atlas" "$STAGE/app/node_modules/scheduler" \
       "$STAGE/app/node_modules/@types/d3-geo" "$STAGE/app/node_modules/@types/topojson-client"
cp -R --preserve=mode,timestamps dist "$STAGE/app/dist"
cp -R --preserve=mode,timestamps agent "$STAGE/app/agent"
cp -R --preserve=mode,timestamps content-packs "$STAGE/app/content-packs"
rm -f "$STAGE/app/dist/server.cjs.map"
# Phase 14 code protection: minified/watermarked JS, no source maps or
# source tree, integrity manifest tied to licensing (see
# scripts/protect-bundle.mjs and server/integrity.ts).
VERSION="$VERSION" node "$REPO_ROOT/scripts/protect-bundle.mjs" app "$STAGE/app"

echo "== Node.js $NODE_VERSION runtime =="
download_verified "$NODE_URL" "$NODE_TARBALL" "$NODE_SHA256"
NODE_EXTRACT="$STAGE_PARENT/node-extract"
mkdir -p "$NODE_EXTRACT"
tar --no-same-owner -xzf "$CACHE/$NODE_TARBALL" -C "$NODE_EXTRACT" --strip-components=1
# Only the runtime binary + licence are needed to run the app.
cp -R --preserve=mode,timestamps "$NODE_EXTRACT/bin/node" "$STAGE/runtime/node/bin/node"
cp -R --preserve=mode,timestamps "$NODE_EXTRACT/LICENSE" "$STAGE/runtime/node/LICENSE"
"$STAGE/runtime/node/bin/node" --version

echo "== PostgreSQL $PG_VERSION binaries =="
download_verified "$PG_URL" "$PG_JAR" "$PG_SHA256"
PG_EXTRACT="$STAGE_PARENT/pg-extract"
mkdir -p "$PG_EXTRACT"
# The jar is a zip containing postgres-linux-x86_64.txz.
python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" \
  "$CACHE/$PG_JAR" "$PG_EXTRACT"
tar --no-same-owner -xJf "$PG_EXTRACT/postgres-linux-x86_64.txz" -C "$STAGE/runtime/postgres"
# Drop static libs / headers not needed at runtime.
rm -f "$STAGE/runtime/postgres/lib/"*.a
rm -rf "$STAGE/runtime/postgres/lib/pkgconfig" "$STAGE/runtime/postgres/include"
"$STAGE/runtime/postgres/bin/postgres" --version

echo "== llama.cpp b12805 runtime (Oracle local model sidecar) =="
# CPU + Vulkan builds (Vulkan covers NVIDIA/AMD/Intel GPUs with a Vulkan
# driver). Digests are the GitHub attestation digests for b12805.
LLAMA_TAG="b12805"
download_verified "https://github.com/ggml-org/llama.cpp/releases/download/$LLAMA_TAG/llama-$LLAMA_TAG-bin-ubuntu-x64.tar.gz" \
  "llama-$LLAMA_TAG-bin-ubuntu-x64.tar.gz" \
  "061607232572c2c2f1fbb566b36a378394b9b2cc230d4dff8abf88667652479a"
download_verified "https://github.com/ggml-org/llama.cpp/releases/download/$LLAMA_TAG/llama-$LLAMA_TAG-bin-ubuntu-vulkan-x64.tar.gz" \
  "llama-$LLAMA_TAG-bin-ubuntu-vulkan-x64.tar.gz" \
  "115680e1d8037b9aded64606d4f577888e2099f3741319e10cb14eacc9ca2e42"
mkdir -p "$STAGE/runtime/llama/cpu" "$STAGE/runtime/llama/vulkan"
tar --no-same-owner -xzf "$CACHE/llama-$LLAMA_TAG-bin-ubuntu-x64.tar.gz" -C "$STAGE/runtime/llama/cpu" --strip-components=1
tar --no-same-owner -xzf "$CACHE/llama-$LLAMA_TAG-bin-ubuntu-vulkan-x64.tar.gz" -C "$STAGE/runtime/llama/vulkan" --strip-components=1
# Keep only the server + its shared libraries (drop other tools).
find "$STAGE/runtime/llama" -type f ! -name 'llama-server' ! -name '*.so*' ! -name 'LICENSE*' -delete
ls "$STAGE/runtime/llama/cpu" "$STAGE/runtime/llama/vulkan"

echo "== Installer scripts =="
cp -R --preserve=mode,timestamps "$SCRIPT_DIR/install.sh" "$SCRIPT_DIR/uninstall.sh" "$SCRIPT_DIR/eyeofhorusctl.sh" "$STAGE/"
cp --preserve=mode,timestamps "$SCRIPT_DIR/../gen-self-signed-cert.cjs" "$STAGE/gen-self-signed-cert.cjs"
cp -R --preserve=mode,timestamps "$SCRIPT_DIR/README.md" "$STAGE/README-LINUX.md"
chmod 755 "$STAGE/install.sh" "$STAGE/uninstall.sh" "$STAGE/eyeofhorusctl.sh"
cat > "$STAGE/VERSION" <<EOF
eyeofhorus $VERSION (linux-x64)
node $NODE_VERSION ($NODE_URL)
postgresql 17.6 ($PG_URL)
llama.cpp b12805 cpu+vulkan (Oracle sidecar)
EOF

normalize_modes "$STAGE_PARENT"

echo "== Tarball =="
TARBALL="$OUT_DIR/$BUNDLE_NAME.tar.gz"
tar -czf "$TARBALL" -C "$STAGE_PARENT" "$BUNDLE_NAME"
(cd "$OUT_DIR" && sha256sum "$BUNDLE_NAME.tar.gz" > "$BUNDLE_NAME.tar.gz.sha256")
ls -lh "$TARBALL"
cat "$TARBALL.sha256"
echo "Done: $TARBALL"
echo "Install: tar -xzf $BUNDLE_NAME.tar.gz && cd $BUNDLE_NAME && sudo ./install.sh"
