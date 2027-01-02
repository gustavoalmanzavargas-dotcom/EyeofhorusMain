#!/bin/sh
# Cyverax Horus Shield one-click installer bootstrap (Linux x86_64).
#
# Bare container/VM (Debian/Ubuntu, no curl yet -- the official one-liner):
#   apt-get update && apt-get install -y curl ca-certificates && curl -fsSL https://raw.githubusercontent.com/gustavoalmanzavargas-dotcom/EyeofhorusMain/main/install.sh | sh
#
# Already have curl:
#   curl -fsSL https://raw.githubusercontent.com/gustavoalmanzavargas-dotcom/EyeofhorusMain/main/install.sh | sh
#
# wget variant (bare Debian/Ubuntu):
#   apt-get update && apt-get install -y wget ca-certificates && wget -qO- https://raw.githubusercontent.com/gustavoalmanzavargas-dotcom/EyeofhorusMain/main/install.sh | sh
#
# Downloads the latest published Cyverax Horus Shield release tarball, verifies its
# SHA-256 against the release sidecar, and runs the bundled installer.
# Everything needed to run (Node.js, PostgreSQL, the app) is inside that
# tarball: no Docker, no preinstalled Node/PostgreSQL, no install token,
# and no seeded admin. When it finishes, open the printed URL and create
# the first administrator account in the web UI.
#
# The console serves HTTPS on https://<lan-ip>:3000 with a certificate
# issued by Cyverax Horus Shield's own internal CA, generated at first boot
# (browser warning until the root CA certificate is installed; agents
# trust it automatically). First-run GUI setup works from LAN IPs.
# Pass --no-tls to serve plain HTTP instead.
#
# Environment overrides:
#   EYEOFHORUS_VERSION   Pin a release version, e.g. 0.30.0 (default: latest)
#   EYEOFHORUS_PREFIX    Install directory (default: system install as
#                        root, ~/eyeofhorus as a regular user)
#   EYEOFHORUS_PORT      Web UI port (default: 3000)
# Extra arguments are forwarded to the bundled installer
# (e.g. --port 3001, --pg-port 55433, --no-tls, --no-start).
set -eu
umask 022

REPO="gustavoalmanzavargas-dotcom/EyeofhorusMain"
PREFIX="${EYEOFHORUS_PREFIX:-}"
PORT="${EYEOFHORUS_PORT:-3000}"

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

say "Cyverax Horus Shield is proprietary Cyverax software, licensed paid per endpoint"
say "(2-month free trial where issued; no permanent free tier). Installing"
say "or using it means you accept the Terms & Conditions and LICENSE"
say "(TERMS.md / LICENSE; also shown at first-run setup in the console)."
say "Abuse or misuse of licenses or products may bring legal repercussions;"
say "Cyverax will pursue all available legal remedies. If you do not agree,"
say "stop now (Ctrl-C) and do not install or use the software."


# --- architecture: the console bundle is x86_64 only -----------------------
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ;;
  *) die "Cyverax Horus Shield console bundle is Linux x86_64 only; this machine is $ARCH. Use an x86_64 (AMD64) container/VM." ;;
esac

# --- prerequisites: curl (or wget), tar, gzip, sha256sum -------------------
missing=""
command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || missing="$missing curl"
command -v tar >/dev/null 2>&1 || missing="$missing tar"
command -v gzip >/dev/null 2>&1 || missing="$missing gzip"
command -v sha256sum >/dev/null 2>&1 || missing="$missing coreutils"

if [ -n "$missing" ]; then
  say "Installing prerequisites:$missing ca-certificates"
  SUDO=""
  if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 && SUDO="sudo" || die "Missing:$missing — install them (or sudo) and re-run."
  fi
  if command -v apt-get >/dev/null 2>&1; then
    $SUDO apt-get update -qq && $SUDO apt-get install -y -qq $missing ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    $SUDO dnf install -y -q $missing ca-certificates
  elif command -v yum >/dev/null 2>&1; then
    $SUDO yum install -y -q $missing ca-certificates
  elif command -v apk >/dev/null 2>&1; then
    $SUDO apk add --no-cache $missing ca-certificates
  else
    die "Missing:$missing and no supported package manager (apt/dnf/yum/apk) found."
  fi
fi

fetch() { # fetch URL DEST
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$2" "$1"
  else
    wget -q -O "$2" "$1"
  fi
}
fetch_stdout() { # fetch_stdout URL
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 "$1"
  else
    wget -q -O - "$1"
  fi
}

# --- resolve version --------------------------------------------------------
VERSION="${EYEOFHORUS_VERSION:-}"
if [ -z "$VERSION" ]; then
  say "Resolving latest Cyverax Horus Shield release..."
  TAG="$(fetch_stdout "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)" || TAG=""
  if [ -z "$TAG" ]; then
    # API rate-limited/unavailable: follow the releases/latest redirect.
    if command -v curl >/dev/null 2>&1; then
      TAG="$(curl -fsSI "https://github.com/$REPO/releases/latest" 2>/dev/null \
        | sed -n 's|^[Ll]ocation:.*/releases/tag/\([^[:space:]]*\).*|\1|p' | tr -d '\r' | head -n 1)" || TAG=""
    else
      TAG="$(wget -q -S --max-redirect=0 "https://github.com/$REPO/releases/latest" 2>&1 \
        | sed -n 's|.*[Ll]ocation:.*/releases/tag/\([^[:space:]]*\).*|\1|p' | tr -d '\r' | head -n 1)" || TAG=""
    fi
  fi
  [ -n "$TAG" ] || die "Could not resolve the latest release from GitHub."
  VERSION="${TAG#v}"
else
  VERSION="${VERSION#v}"
  TAG="v$VERSION"
fi

TARBALL="eyeofhorus-$VERSION-linux-x64.tar.gz"
BASE="https://github.com/$REPO/releases/download/$TAG"

# Extract under HOME cache, not /tmp: small tmpfs /tmp (containers) fills
# up with the ~300 MB bundle + install staging.
CACHE_DIR="${TMPDIR:-${HOME:-/root}/.cache}"
mkdir -p "$CACHE_DIR"
WORK="$(mktemp -d "$CACHE_DIR/eyeofhorus-bootstrap.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

say "Downloading Cyverax Horus Shield $VERSION..."
fetch "$BASE/$TARBALL" "$WORK/$TARBALL" || die "Download failed: $BASE/$TARBALL"
fetch "$BASE/$TARBALL.sha256" "$WORK/$TARBALL.sha256" || die "Checksum download failed: $BASE/$TARBALL.sha256"

EXPECTED="$(awk '{print $1}' "$WORK/$TARBALL.sha256")"
ACTUAL="$(sha256sum "$WORK/$TARBALL" | awk '{print $1}')"
[ -n "$EXPECTED" ] && [ "$EXPECTED" = "$ACTUAL" ] \
  || die "SHA-256 mismatch for $TARBALL (expected $EXPECTED, got $ACTUAL). Refusing to install."
say "SHA-256 verified."

tar -xzf "$WORK/$TARBALL" -C "$WORK"
BUNDLE="$WORK/eyeofhorus-$VERSION-linux-x64"
[ -f "$BUNDLE/install.sh" ] || die "Bundled installer not found in $TARBALL."
# v0.24.1 hotfix: never trust tarball modes. A bundle built under a
# restrictive umask shipped 0770 root-owned directories that the
# eyeofhorus service user could not traverse to initdb. Normalize the
# extracted bundle (dirs/executables 755, files 644) before installing;
# the bundled installer normalizes the installed tree again and proves
# service-user execution before initdb.
find "$BUNDLE" -type d -exec chmod g-s {} + -exec chmod 755 {} +
find "$BUNDLE" -type f -perm /111 -exec chmod 755 {} +
find "$BUNDLE" -type f ! -perm /111 -exec chmod 644 {} +
chmod 755 "$BUNDLE/install.sh"

# PostgreSQL cannot run as root, so a root/container install uses the
# bundled installer's system mode (creates a service user); a regular
# user gets a self-contained ~/eyeofhorus prefix install.
if [ -n "$PREFIX" ]; then
  say "Installing to $PREFIX (port $PORT)..."
  "$BUNDLE/install.sh" --prefix "$PREFIX" --port "$PORT" "$@"
elif [ "$(id -u)" -eq 0 ]; then
  say "Installing system-wide (port $PORT)..."
  "$BUNDLE/install.sh" --port "$PORT" "$@"
else
  PREFIX="${HOME:-/root}/eyeofhorus"
  say "Installing to $PREFIX (port $PORT)..."
  "$BUNDLE/install.sh" --prefix "$PREFIX" --port "$PORT" "$@"
fi

# --- print the real URL -----------------------------------------------------
SCHEME="https"
for arg in "$@"; do [ "$arg" = "--no-tls" ] && SCHEME="http"; done
LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
say ""
say "Cyverax Horus Shield $VERSION installed."
if [ -n "$LAN_IP" ]; then
  say "Open:  $SCHEME://$LAN_IP:$PORT"
fi
say "Local: $SCHEME://localhost:$PORT"
if [ "$SCHEME" = "https" ]; then
  say "Certificate issued by your own Cyverax Horus Shield CA: browsers warn until"
  say "the root CA certificate is installed (System Configuration ->"
  say "Certificate Authority -> Download root CA certificate)."
  say "Agents deployed from the console trust it automatically."
fi
say "Create the first administrator account in the web UI now — whoever"
say "opens an unconfigured console first can claim that account, so do"
say "not expose it publicly before setup is done."
