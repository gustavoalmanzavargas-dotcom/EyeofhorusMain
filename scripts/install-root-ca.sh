#!/usr/bin/env bash
# Install the Cyverax Horus Shield root CA certificate into this machine's
# trust store, so browsers/tools trust the console's CA-issued TLS
# certificate without warnings. Download the root first from the
# console: System Configuration -> Certificate Authority ->
# "Download root CA certificate" (public certificate only).
#
#   sudo ./install-root-ca.sh eyeofhorus-root-ca.pem     # Linux
#   ./install-root-ca.sh eyeofhorus-root-ca.pem          # macOS (asks for admin)
#
# Windows: use scripts/install-root-ca.ps1 (elevated PowerShell).
# Agents do NOT need this -- the Deploy Agent installer embeds the
# root and pins it automatically.
set -euo pipefail
CERT="${1:-eyeofhorus-root-ca.pem}"
[ -f "$CERT" ] || { echo "Root CA certificate not found: $CERT" >&2; exit 2; }
grep -q "BEGIN CERTIFICATE" "$CERT" || { echo "Not a PEM certificate: $CERT" >&2; exit 2; }
if grep -q "PRIVATE KEY" "$CERT"; then
  echo "Refusing: file contains a private key. Only install the public root certificate." >&2
  exit 2
fi

case "$(uname -s)" in
  Linux)
    if [ "$(id -u)" != "0" ]; then echo "Re-run with sudo (system trust store)." >&2; exit 2; fi
    if [ -d /usr/local/share/ca-certificates ]; then
      install -m 644 "$CERT" /usr/local/share/ca-certificates/eyeofhorus-root-ca.crt
      update-ca-certificates
    elif [ -d /etc/pki/ca-trust/source/anchors ]; then
      install -m 644 "$CERT" /etc/pki/ca-trust/source/anchors/eyeofhorus-root-ca.pem
      update-ca-trust extract
    elif command -v trust >/dev/null 2>&1; then
      trust anchor --store "$CERT"
    else
      echo "No supported trust store found (update-ca-certificates / update-ca-trust / trust)." >&2
      exit 1
    fi
    echo "Cyverax Horus Shield root CA installed. Restart the browser to pick it up."
    ;;
  Darwin)
    # System keychain, trusted for SSL. Prompts for admin password.
    sudo security add-trusted-cert -d -r trustRoot \
      -k /Library/Keychains/System.keychain "$CERT"
    echo "Cyverax Horus Shield root CA installed in the System keychain."
    ;;
  *)
    echo "Unsupported OS. Windows: scripts/install-root-ca.ps1" >&2
    exit 1
    ;;
esac
