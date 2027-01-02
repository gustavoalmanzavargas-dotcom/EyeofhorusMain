#!/usr/bin/env bash
# Build the self-contained Cyverax Horus Shield macOS bundles:
#   eyeofhorus-<version>-macos-arm64.tar.gz   (Apple Silicon)
#   eyeofhorus-<version>-macos-x64.tar.gz     (Intel)
# containing the Node.js runtime, PostgreSQL server binaries (always
# bundled), the built app + production dependencies, install.sh /
# uninstall.sh / eyeofhorusctl.sh (launchd daemons), and pkg scripts + Distribution.xml
# (pkg/ inside the tarball; see README.md).
#
# On a Mac with Xcode command-line tools this also builds a real
# installer package per arch:
#   eyeofhorus-<version>-macos-<arch>.pkg   (pkgbuild + productbuild)
# Set DEVELOPER_ID_INSTALLER="Developer ID Installer: ..." to sign it.
# Notarization additionally needs an Apple Developer account:
#   xcrun notarytool submit <pkg> --keychain-profile <profile> --wait
#   xcrun stapler staple <pkg>
# Without signing/notarization Gatekeeper warns/blocks: that is the
# honest current status (no Apple Developer ID available yet).
#
# Bundled components (pinned + checksum-verified):
#   Node.js 24.22.1   https://nodejs.org/dist/v24.22.1/ (SHASUMS256.txt)
#   PostgreSQL 17.6   zonky embedded-postgres binaries, Maven Central
#                     io.zonky.test.postgres:embedded-postgres-binaries-darwin-*
#                     (official PostgreSQL binaries repackaged; .sha256 on Maven)
#
# Usage: installer/macos/build.sh [output-dir]
# Env:   VERSION (default: package.json), BUILD_CACHE, ARCHES (default:
#        arm64; arm64+x64 on a Mac -- argon2 has no darwin-x64 prebuild
#        upstream, so the Intel bundle compiles it from source on an
#        Intel Mac and cannot be cross-built from Linux),
#        DEVELOPER_ID_INSTALLER (optional, macOS pkg signing identity)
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
# Default: arm64 everywhere; x64 too when building on a Mac (see argon2
# note below). ARCHES="arm64 x64" forces both.
if [ -z "${ARCHES:-}" ]; then
  if [ "$(uname -s)" = "Darwin" ]; then ARCHES="arm64 x64"; else ARCHES="arm64"; fi
fi
mkdir -p "$CACHE" "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
STAGE_PARENT="$(mktemp -d "$OUT_DIR/.stage-macos.XXXXXX")"
trap 'rm -rf "$STAGE_PARENT"' EXIT

NODE_VERSION="24.22.1"
# From https://nodejs.org/dist/v24.22.1/SHASUMS256.txt
node_sha256() {
  case "$1" in
    arm64) echo "89c682593d76cd44233fa53b1563264e7de9cbb189cad169135c5b4fadfbc0a7" ;;
    x64)   echo "d132557e7ee2b85af08b0c8c34338e65c6430f2238d01f727728ef42dc83b035" ;;
  esac
}
PG_VERSION="17.6.0"
pg_artifact() { # arch -> zonky artifact suffix
  case "$1" in
    arm64) echo "darwin-arm64v8" ;;
    x64)   echo "darwin-amd64" ;;
  esac
}
# From Maven Central .jar.sha256 files for 17.6.0.
pg_sha256() {
  case "$1" in
    arm64) echo "e87ee36767dee4f00f829d7a52e4a216e2fdebe5934c5683730940aabe570721" ;;
    x64)   echo "f1d6d39896ca48e65d6dbcb492d809df0d4952c65299de8af6e08d2208eae3e0" ;;
  esac
}
macho_arch() { # expected `file` token per arch
  case "$1" in arm64) echo "arm64" ;; x64) echo "x86_64" ;; esac
}

download_verified() { # url file sha256
  if [ ! -f "$CACHE/$2" ]; then
    echo "Downloading $1"
    curl -fL --retry 3 -o "$CACHE/$2.part" "$1"
    mv "$CACHE/$2.part" "$CACHE/$2"
  fi
  echo "$3  $CACHE/$2" | sha256sum -c -
}

check_macho() { # file arch label
  desc="$(file -b "$1")"
  echo "   $3: $desc"
  case "$desc" in
    *Mach-O*"$(macho_arch "$2")"*) ;;
    *) echo "ERROR: $3 is not a macOS $(macho_arch "$2") Mach-O binary: $1" >&2; exit 1 ;;
  esac
}

echo "== Building app (once) =="
cd "$REPO_ROOT"
npm ci --ignore-scripts --no-audit --no-fund
npm run build
[ -f dist/server.cjs ] && [ -f dist/index.html ]

for ARCH in $ARCHES; do
  case "$ARCH" in arm64|x64) ;; *) echo "Unknown arch: $ARCH" >&2; exit 2 ;; esac
  BUNDLE_NAME="eyeofhorus-$VERSION-macos-$ARCH"
  STAGE="$STAGE_PARENT/$BUNDLE_NAME"
  mkdir -p "$STAGE/app" "$STAGE/runtime/node/bin" "$STAGE/runtime/postgres"

  echo "== [$ARCH] Production dependencies (darwin-$ARCH, PostgreSQL only) =="
  cp package.json package-lock.json "$STAGE/app/"
  (cd "$STAGE/app" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
    --os=darwin --cpu="$ARCH")
  rm -rf "$STAGE/app/node_modules/better-sqlite3" \
         "$STAGE/app/node_modules/mysql2" \
         "$STAGE/app/node_modules/tedious" \
         "$STAGE/app/node_modules/@types" \
         "$STAGE/app/node_modules/.bin" \
         "$STAGE/app/package-lock.json"
  rm -rf "$STAGE/app/node_modules/react" "$STAGE/app/node_modules/react-dom" \
         "$STAGE/app/node_modules/recharts" "$STAGE/app/node_modules/lucide-react" \
         "$STAGE/app/node_modules/d3-geo" "$STAGE/app/node_modules/topojson-client" \
         "$STAGE/app/node_modules/world-atlas" "$STAGE/app/node_modules/scheduler"
  # Drop non-darwin-$ARCH native prebuilds (argon2 ships linux/darwin/win32).
  find "$STAGE/app/node_modules" -type d -path '*/prebuilds/*' \
    ! -name "darwin-$ARCH" ! -name 'prebuilds' -prune -exec rm -rf {} + 2>/dev/null || true
  echo "-- native modules in bundle:"
  found_native=0
  while IFS= read -r -d '' f; do
    found_native=1
    check_macho "$f" "$ARCH" "${f#"$STAGE/app/"}"
  done < <(find "$STAGE/app/node_modules" -name '*.node' -print0)
  if [ "$found_native" != "1" ]; then
    # Upstream argon2 ships NO darwin-x64 prebuild (checked 0.45.3:
    # darwin-arm64 only). On a Mac of the target arch we can compile it
    # from the sources inside the npm package; cross-compiling from
    # Linux would need the macOS SDK, so refuse honestly instead of
    # shipping an Intel bundle whose login cannot work.
    HOST_MACHO="$(uname -m)"; [ "$HOST_MACHO" = "x86_64" ] && HOST_MACHO="x64"
    if [ "$(uname -s)" = "Darwin" ] && [ "$HOST_MACHO" = "$ARCH" ]; then
      echo "-- no argon2 prebuild for darwin-$ARCH; compiling from source on this Mac"
      (cd "$STAGE/app" && npm rebuild argon2 --build-from-source)
      mkdir -p "$STAGE/app/node_modules/argon2/prebuilds/darwin-$ARCH"
      cp "$STAGE/app/node_modules/argon2/build/Release/argon2.node" \
         "$STAGE/app/node_modules/argon2/prebuilds/darwin-$ARCH/argon2.node"
      rm -rf "$STAGE/app/node_modules/argon2/build"
      check_macho "$STAGE/app/node_modules/argon2/prebuilds/darwin-$ARCH/argon2.node" \
        "$ARCH" "argon2 (source-built)"
    else
      echo "ERROR: argon2 has no darwin-$ARCH prebuild upstream, and this build" >&2
      echo "host ($(uname -s)/$(uname -m)) cannot compile it (needs a Mac of the" >&2
      echo "target arch + Xcode CLT). Build the $ARCH bundle on such a Mac:" >&2
      echo "  ARCHES=$ARCH installer/macos/build.sh" >&2
      exit 1
    fi
  fi
  cp -R dist "$STAGE/app/dist"
  cp -R agent "$STAGE/app/agent"
  cp -R content-packs "$STAGE/app/content-packs"
  rm -f "$STAGE/app/dist/server.cjs.map"
# Phase 14 code protection: minified/watermarked JS, no source maps or
# source tree, integrity manifest tied to licensing (see
# scripts/protect-bundle.mjs and server/integrity.ts).
VERSION="$VERSION" node "$REPO_ROOT/scripts/protect-bundle.mjs" app "$STAGE/app"

  echo "== [$ARCH] Node.js $NODE_VERSION runtime (darwin-$ARCH) =="
  NODE_TARBALL="node-v$NODE_VERSION-darwin-$ARCH.tar.gz"
  download_verified "https://nodejs.org/dist/v$NODE_VERSION/$NODE_TARBALL" \
    "$NODE_TARBALL" "$(node_sha256 "$ARCH")"
  NODE_EXTRACT="$STAGE_PARENT/node-extract-$ARCH"
  mkdir -p "$NODE_EXTRACT"
  tar --no-same-owner -xzf "$CACHE/$NODE_TARBALL" -C "$NODE_EXTRACT" --strip-components=1
  cp "$NODE_EXTRACT/bin/node" "$STAGE/runtime/node/bin/node"
  cp "$NODE_EXTRACT/LICENSE" "$STAGE/runtime/node/LICENSE"
  chmod 755 "$STAGE/runtime/node/bin/node"
  check_macho "$STAGE/runtime/node/bin/node" "$ARCH" "node"

  echo "== [$ARCH] PostgreSQL $PG_VERSION binaries (darwin-$ARCH) =="
  PG_ART="$(pg_artifact "$ARCH")"
  PG_JAR="embedded-postgres-binaries-$PG_ART-$PG_VERSION.jar"
  download_verified \
    "https://repo1.maven.org/maven2/io/zonky/test/postgres/embedded-postgres-binaries-$PG_ART/$PG_VERSION/$PG_JAR" \
    "$PG_JAR" "$(pg_sha256 "$ARCH")"
  PG_EXTRACT="$STAGE_PARENT/pg-extract-$ARCH"
  mkdir -p "$PG_EXTRACT"
  python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" \
    "$CACHE/$PG_JAR" "$PG_EXTRACT"
  PG_TXZ="$(find "$PG_EXTRACT" -name '*.txz' | head -n 1)"
  [ -n "$PG_TXZ" ] || { echo "ERROR: no .txz inside $PG_JAR" >&2; exit 1; }
  tar --no-same-owner -xJf "$PG_TXZ" -C "$STAGE/runtime/postgres"
  rm -f "$STAGE/runtime/postgres/lib/"*.a
  rm -rf "$STAGE/runtime/postgres/lib/pkgconfig" "$STAGE/runtime/postgres/include"
  for exe in postgres initdb pg_ctl; do
    [ -f "$STAGE/runtime/postgres/bin/$exe" ] || { echo "ERROR: missing $exe" >&2; exit 1; }
    check_macho "$STAGE/runtime/postgres/bin/$exe" "$ARCH" "$exe"
  done

  echo "== [$ARCH] Installer scripts + staged .pkg payload =="
  cp "$SCRIPT_DIR/install.sh" "$SCRIPT_DIR/uninstall.sh" \
     "$SCRIPT_DIR/eyeofhorusctl.sh" "$STAGE/"
  cp "$SCRIPT_DIR/../gen-self-signed-cert.cjs" "$STAGE/gen-self-signed-cert.cjs"
  cp "$SCRIPT_DIR/README.md" "$STAGE/README-MACOS.md"
  chmod 755 "$STAGE/install.sh" "$STAGE/uninstall.sh" "$STAGE/eyeofhorusctl.sh"
  cat > "$STAGE/VERSION" <<EOF
eyeofhorus $VERSION (macos-$ARCH)
arch=$ARCH
node $NODE_VERSION (https://nodejs.org/dist/v$NODE_VERSION/$NODE_TARBALL)
postgresql 17.6 (https://repo1.maven.org/maven2/io/zonky/test/postgres/embedded-postgres-binaries-$PG_ART/$PG_VERSION/$PG_JAR)
signed=no (unsigned/un-notarized; needs Apple Developer ID Installer + notarization)
EOF
  # Staged pkg payload: final system layout, staged OUTSIDE the tarball
  # (including it would double the bundle size). The tarball carries only
  # the small pkg scripts + Distribution.xml under pkg/ for inspection;
  # build.sh on a Mac stages the payload and runs pkgbuild/productbuild.
  # install.sh --already-installed (run by pkg-scripts/postinstall)
  # creates the service user, data, secrets and launchd daemons.
  # No admin is seeded: first account is created in the web UI setup.
  PKG_ROOT="$STAGE_PARENT/pkg-root-$ARCH"
  mkdir -p "$PKG_ROOT/Library/Eyeofhorus/bin" "$PKG_ROOT/Library/LaunchDaemons" \
           "$STAGE_PARENT/pkg-scripts-$ARCH" "$STAGE/pkg"
  cp -R "$STAGE/app" "$STAGE/runtime" "$PKG_ROOT/Library/Eyeofhorus/"
  cp "$STAGE/install.sh" "$STAGE/uninstall.sh" "$STAGE/eyeofhorusctl.sh" \
     "$STAGE/gen-self-signed-cert.cjs" \
     "$STAGE/VERSION" "$STAGE/README-MACOS.md" "$PKG_ROOT/Library/Eyeofhorus/"
  cp "$STAGE/eyeofhorusctl.sh" "$PKG_ROOT/Library/Eyeofhorus/bin/eyeofhorusctl"
  chmod 755 "$PKG_ROOT/Library/Eyeofhorus/bin/eyeofhorusctl"
  cp "$SCRIPT_DIR/pkg-scripts/preinstall" "$SCRIPT_DIR/pkg-scripts/postinstall" \
     "$STAGE_PARENT/pkg-scripts-$ARCH/"
  cp "$SCRIPT_DIR/pkg-scripts/preinstall" "$SCRIPT_DIR/pkg-scripts/postinstall" \
     "$STAGE/pkg/"
  chmod 755 "$STAGE_PARENT/pkg-scripts-$ARCH/preinstall" \
            "$STAGE_PARENT/pkg-scripts-$ARCH/postinstall"
  sed "s/__VERSION__/$VERSION/g; s/__ARCH__/$ARCH/g" \
    "$SCRIPT_DIR/pkg-scripts/Distribution.xml" > "$STAGE/pkg/Distribution.xml"
  # Payload launchd plists (fixed system paths; postinstall regenerates
  # identical files via install.sh so tarball/pkg installs converge).
  for label in postgres console; do
    if [ "$label" = "postgres" ]; then
      PROG="/Library/Eyeofhorus/runtime/postgres/bin/postgres"
      ARGS="<string>-D</string><string>/Library/Application Support/Eyeofhorus/data/postgres</string>"
      LOG="/Library/Logs/Eyeofhorus/postgresql.log"
      WORKDIR="/Library/Application Support/Eyeofhorus/data"
    else
      PROG="/bin/bash"
      ARGS="<string>/Library/Eyeofhorus/bin/run-console.sh</string>"
      LOG="/Library/Logs/Eyeofhorus/eyeofhorus.log"
      WORKDIR="/Library/Eyeofhorus/app"
    fi
    cat > "$PKG_ROOT/Library/LaunchDaemons/com.eyeofhorus.$label.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.eyeofhorus.$label</string>
  <key>ProgramArguments</key><array>
    <string>$PROG</string>
    $ARGS
  </array>
  <key>UserName</key><string>_eyeofhorus</string>
  <key>GroupName</key><string>_eyeofhorus</string>
  <key>WorkingDirectory</key><string>$WORKDIR</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
</dict></plist>
EOF
  done
  python3 - "$PKG_ROOT/Library/LaunchDaemons" <<'PY'
import plistlib, sys, pathlib
for p in sorted(pathlib.Path(sys.argv[1]).glob("*.plist")):
    with open(p, "rb") as fh:
        d = plistlib.load(fh)
    assert d["Label"].startswith("com.eyeofhorus."), p
    assert d["RunAtLoad"] is True, p
    print(f"   plist ok: {p.name} label={d['Label']}")
PY

  normalize_modes "$STAGE"
  normalize_modes "$PKG_ROOT"
  normalize_modes "$STAGE_PARENT/pkg-scripts-$ARCH"

  echo "== [$ARCH] Tarball =="
  TARBALL="$OUT_DIR/$BUNDLE_NAME.tar.gz"
  tar -czf "$TARBALL" -C "$STAGE_PARENT" "$BUNDLE_NAME"
  (cd "$OUT_DIR" && sha256sum "$BUNDLE_NAME.tar.gz" > "$BUNDLE_NAME.tar.gz.sha256")
  ls -lh "$TARBALL"
  cat "$TARBALL.sha256"

  echo "== [$ARCH] .pkg =="
  if [ "$(uname -s)" = "Darwin" ] && command -v pkgbuild >/dev/null 2>&1 \
     && command -v productbuild >/dev/null 2>&1; then
    COMPONENT="$STAGE_PARENT/eyeofhorus-component-$ARCH.pkg"
    pkgbuild --root "$PKG_ROOT" --scripts "$STAGE_PARENT/pkg-scripts-$ARCH" \
      --identifier com.eyeofhorus.console --version "$VERSION" \
      --install-location / "$COMPONENT"
    PKG_OUT="$OUT_DIR/$BUNDLE_NAME.pkg"
    if [ -n "${DEVELOPER_ID_INSTALLER:-}" ]; then
      productbuild --distribution "$STAGE/pkg/Distribution.xml" \
        --package-path "$STAGE_PARENT" --sign "$DEVELOPER_ID_INSTALLER" "$PKG_OUT"
      echo "Built signed $PKG_OUT (notarization still required: xcrun notarytool + stapler)"
    else
      productbuild --distribution "$STAGE/pkg/Distribution.xml" \
        --package-path "$STAGE_PARENT" "$PKG_OUT"
      echo "Built UNSIGNED $PKG_OUT (Gatekeeper will warn; sign + notarize for distribution)"
    fi
    (cd "$OUT_DIR" && sha256sum "$BUNDLE_NAME.pkg" > "$BUNDLE_NAME.pkg.sha256")
    ls -lh "$PKG_OUT"
    cat "$PKG_OUT.sha256"
  else
    echo "Not on macOS (or pkgbuild/productbuild missing): no .pkg built here."
    echo "The tarball contains pkg scripts + Distribution.xml under pkg/; on a Mac run:"
    echo "  installer/macos/build.sh   # builds tarball + .pkg"
    echo "Honest status: unsigned/un-notarized until an Apple Developer ID is available."
  fi
done

echo "Done. Install (tarball): tar -xzf eyeofhorus-$VERSION-macos-<arch>.tar.gz && cd eyeofhorus-$VERSION-macos-<arch> && sudo ./install.sh"
