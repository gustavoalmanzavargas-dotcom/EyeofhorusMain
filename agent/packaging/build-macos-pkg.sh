#!/usr/bin/env bash
# Builds self-contained macOS agent packages per arch (ARCHES="arm64 x64"):
#   eyeofhorus-agent-<version>-macos-<arch>.tar.gz  (always; install.sh
#     inside enrolls + installs the launchd daemon, bundled Node runtime,
#     no Node needed on the Mac)
#   eyeofhorus-agent-<version>-macos-<arch>.pkg     (only on macOS with
#     pkgbuild; payload = daemon + bundled Node + launchd plist,
#     postinstall enrolls when a config is pre-seeded)
# On Linux the tarballs are built and inspected (Mach-O arch + plist);
# no .pkg can be produced without Apple's pkgbuild, and that is stated.
# Unsigned/un-notarized until an Apple Developer ID is available
# (DEVELOPER_ID_INSTALLER env signs the .pkg on a Mac; notarization via
# xcrun notarytool + stapler still required for Gatekeeper).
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
VERSION="${VERSION:-$(node -p "require('./package.json').version")}"
OUT="${1:-dist-agent}"; mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
ARCHES="${ARCHES:-arm64 x64}"

for ARCH in $ARCHES; do
  case "$ARCH" in arm64|x64) ;; *) echo "Unknown arch: $ARCH" >&2; exit 2 ;; esac
  STAGE="$(mktemp -d "$OUT/.stage.XXXXXX")"
  # Tarball layout mirrors the Linux agent tarball.
  mkdir -p "$STAGE/tar/eyeofhorus-agent/yara"
  cp agent/eyeofhorus-agent.mjs agent/README.md "$STAGE/tar/eyeofhorus-agent/"
  stage_native "macos-$ARCH" "$STAGE/tar/eyeofhorus-agent"
  VERSION="$VERSION" node scripts/protect-bundle.mjs agent "$STAGE/tar/eyeofhorus-agent"
  cp agent/yara/eyeofhorus.yar "$STAGE/tar/eyeofhorus-agent/yara/"
  cp agent/packaging/install-macos.sh "$STAGE/tar/eyeofhorus-agent/install.sh"
  node scripts/generate-icons.mjs >/dev/null
cp agent/packaging/eyeofhorus-tray.sh agent/packaging/eyeofhorus-menubar.js "$STAGE/tar/eyeofhorus-agent/"
mkdir -p "$STAGE/tar/eyeofhorus-agent/icons"
cp agent/packaging/icons/eyeofhorus-menubar.png agent/packaging/icons/eyeofhorus-menubar-protected.png \
   agent/packaging/icons/eyeofhorus-menubar-attention.png agent/packaging/icons/eyeofhorus-menubar-offline.png \
   agent/packaging/icons/eyeofhorus.png agent/packaging/icons/eyeofhorus.icns \
   "$STAGE/tar/eyeofhorus-agent/icons/"
  chmod +x "$STAGE/tar/eyeofhorus-agent/install.sh" \
           "$STAGE/tar/eyeofhorus-agent/eyeofhorus-agent.mjs"
  stage_node_runtime "darwin-$ARCH" "$STAGE/tar/eyeofhorus-agent"
  cat > "$STAGE/tar/eyeofhorus-agent/VERSION" <<EOF
eyeofhorus-agent $VERSION (macos-$ARCH, self-contained: bundled Node $EOH_NODE_VERSION, unsigned/un-notarized)
EOF
  # Inspect: bundled Node must be Mach-O for the target arch.
  desc="$(file -b "$STAGE/tar/eyeofhorus-agent/runtime/node/bin/node")"
  echo "[$ARCH] bundled node: $desc"
  case "$ARCH:$desc" in
    arm64:*Mach-O*arm64*) ;;
    x64:*Mach-O*x86_64*) ;;
    *) echo "ERROR: bundled Node is not macos-$ARCH Mach-O" >&2; exit 1 ;;
  esac
  normalize_modes "$STAGE/tar"
  NAME="eyeofhorus-agent-$VERSION-macos-$ARCH.tar.gz"
  tar -czf "$OUT/$NAME" -C "$STAGE/tar" eyeofhorus-agent
  (cd "$OUT" && sha256sum "$NAME" > "$NAME.sha256")
  echo "Built $OUT/$NAME"

  # .pkg payload (final system layout) + scripts.
  PAYLOAD="$STAGE/payload"
  mkdir -p "$PAYLOAD/opt/eyeofhorus-agent/yara" "$PAYLOAD/Library/LaunchDaemons" "$PAYLOAD/Library/LaunchAgents" \
           "$STAGE/scripts"
  # Reuse the already-protected (minified/watermarked) agent + manifest.
  cp "$STAGE/tar/eyeofhorus-agent/eyeofhorus-agent.mjs" \
     "$STAGE/tar/eyeofhorus-agent/INTEGRITY.json" \
     "$STAGE/tar/eyeofhorus-agent/LICENSE" "$PAYLOAD/opt/eyeofhorus-agent/"
  if [ -d "$STAGE/tar/eyeofhorus-agent/native" ]; then
    mkdir -p "$PAYLOAD/opt/eyeofhorus-agent/native"
    cp "$STAGE/tar/eyeofhorus-agent/native/horus-scan" "$PAYLOAD/opt/eyeofhorus-agent/native/"
    chmod 755 "$PAYLOAD/opt/eyeofhorus-agent/native/horus-scan"
  fi
  cp agent/packaging/eyeofhorus-tray.sh agent/packaging/eyeofhorus-menubar.js "$PAYLOAD/opt/eyeofhorus-agent/"
  chmod 755 "$PAYLOAD/opt/eyeofhorus-agent/eyeofhorus-tray.sh"
  mkdir -p "$PAYLOAD/opt/eyeofhorus-agent/icons"
  cp agent/packaging/icons/eyeofhorus-menubar.png agent/packaging/icons/eyeofhorus-menubar-protected.png \
     agent/packaging/icons/eyeofhorus-menubar-attention.png agent/packaging/icons/eyeofhorus-menubar-offline.png \
     agent/packaging/icons/eyeofhorus.png agent/packaging/icons/eyeofhorus.icns \
     "$PAYLOAD/opt/eyeofhorus-agent/icons/"
  cat > "$PAYLOAD/Library/LaunchAgents/com.eyeofhorus.agent.tray.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.eyeofhorus.agent.tray</string>
  <key>ProgramArguments</key><array>
    <string>/bin/bash</string><string>/opt/eyeofhorus-agent/eyeofhorus-tray.sh</string>
  </array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
EOF
  cp agent/yara/eyeofhorus.yar "$PAYLOAD/opt/eyeofhorus-agent/yara/"
  cp "$STAGE/tar/eyeofhorus-agent/VERSION" "$PAYLOAD/opt/eyeofhorus-agent/"
  cp -R "$STAGE/tar/eyeofhorus-agent/runtime" "$PAYLOAD/opt/eyeofhorus-agent/runtime"
  cat > "$PAYLOAD/Library/LaunchDaemons/com.eyeofhorus.agent.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.eyeofhorus.agent</string>
  <key>ProgramArguments</key><array>
    <string>/opt/eyeofhorus-agent/runtime/node/bin/node</string>
    <string>/opt/eyeofhorus-agent/eyeofhorus-agent.mjs</string>
    <string>run</string><string>--config</string>
    <string>/Library/Application Support/EyeOfHorusAgent/config.json</string>
  </array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/log/eyeofhorus-agent.log</string>
  <key>StandardErrorPath</key><string>/var/log/eyeofhorus-agent.log</string>
</dict></plist>
EOF
  python3 - "$PAYLOAD/Library/LaunchDaemons/com.eyeofhorus.agent.plist" <<'PY'
import plistlib, sys
with open(sys.argv[1], "rb") as fh:
    d = plistlib.load(fh)
assert d["Label"] == "com.eyeofhorus.agent"
assert d["ProgramArguments"][0].endswith("runtime/node/bin/node")
print("   plist ok: com.eyeofhorus.agent (bundled Node)")
PY
  cat > "$STAGE/scripts/postinstall" <<'EOF'
#!/bin/bash
# Cyverax Horus Shield agent .pkg postinstall. If a config was pre-seeded at
# /Library/Application Support/EyeOfHorusAgent/config.json (server+key),
# enroll and load the launchd daemon. Otherwise leave the daemon
# unloaded and tell the operator to run the console Deploy Agent command
# (which writes the config bound to their instance/license).
set -u
CONFIG="/Library/Application Support/EyeOfHorusAgent/config.json"
NODE="/opt/eyeofhorus-agent/runtime/node/bin/node"
xattr -dr com.apple.quarantine /opt/eyeofhorus-agent >/dev/null 2>&1 || true
if [ -f "$CONFIG" ]; then
  mkdir -p "/Library/Application Support/EyeOfHorusAgent/state"
  chmod 600 "$CONFIG" || true
  "$NODE" /opt/eyeofhorus-agent/eyeofhorus-agent.mjs enroll --config "$CONFIG" || exit 1
  launchctl bootout system/com.eyeofhorus.agent >/dev/null 2>&1 || true
  launchctl bootstrap system /Library/LaunchDaemons/com.eyeofhorus.agent.plist
  echo "Cyverax Horus Shield agent enrolled; launchd daemon com.eyeofhorus.agent loaded."
else
  echo "Cyverax Horus Shield agent installed but NOT enrolled (no config found)."
  echo "Run the console Deploy Agent command, or write $CONFIG"
  echo "with {\"server\":...,\"key\":...} and re-run this installer."
fi
exit 0
EOF
  chmod 755 "$STAGE/scripts/postinstall"
  normalize_modes "$PAYLOAD"
  normalize_modes "$STAGE/scripts"

  if [ "$(uname -s)" = "Darwin" ] && command -v pkgbuild >/dev/null 2>&1; then
    PKG_NAME="eyeofhorus-agent-$VERSION-macos-$ARCH.pkg"
    if [ -n "${DEVELOPER_ID_INSTALLER:-}" ]; then
      pkgbuild --root "$PAYLOAD" --scripts "$STAGE/scripts" \
        --identifier com.eyeofhorus.agent --version "$VERSION" \
        --install-location / --sign "$DEVELOPER_ID_INSTALLER" "$OUT/$PKG_NAME"
      echo "Built signed $OUT/$PKG_NAME (notarization still required)"
    else
      pkgbuild --root "$PAYLOAD" --scripts "$STAGE/scripts" \
        --identifier com.eyeofhorus.agent --version "$VERSION" \
        --install-location / "$OUT/$PKG_NAME"
      echo "Built UNSIGNED $OUT/$PKG_NAME (Gatekeeper will warn; sign + notarize)"
    fi
    (cd "$OUT" && sha256sum "$PKG_NAME" > "$PKG_NAME.sha256")
  else
    echo "[$ARCH] Not on macOS/pkgbuild unavailable: tarball built, no .pkg."
    echo "       On a Mac: agent/packaging/build-macos-pkg.sh builds the .pkg too."
  fi
  rm -rf "$STAGE"
done
