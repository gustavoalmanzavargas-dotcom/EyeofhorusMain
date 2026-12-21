# Phase 23 — HTTPS console by default (v0.24.0)

The console now serves **https://<lan-ip>:3000** out of the box, like
NexusRMM. Every one-click installer (Linux, macOS, Windows) generates
a self-signed certificate on the host at install time and starts the
app with it; the browser warning on first open is expected, and the
installer prints the cert SHA-256 fingerprint to verify.

- **App** (`server/tls.ts`): `EYEOFHORUS_TLS_CERT` + `EYEOFHORUS_TLS_KEY`
  set → HTTPS directly; neither set → plain HTTP as before (reverse
  proxy / Docker). Only one set, unreadable, or mismatched pair →
  startup fails closed, never a silent HTTP downgrade. A CA-issued
  pair can be supplied through the same variables.
- **Cert generation** (`installer/gen-self-signed-cert.cjs`): pure
  Node (bundled runtime, no openssl, fully offline) — RSA-2048,
  SHA-256, SANs for localhost, 127.0.0.1, ::1, hostname and every LAN
  address. Stored in `<config>/tls/` (key mode 600 / restricted ACL),
  kept across upgrade/repair and included in backup/restore.
  `--no-tls` / `-NoTls` opts out (remembered on upgrade);
  `--regen-tls-cert` mints a fresh cert (redeploy agents after).
  Pre-HTTPS installs upgrade to HTTPS automatically.
- **First-run setup** works from the LAN origin over HTTPS: same-origin
  requests are always CORS-allowed (browsers send `Origin` on
  same-origin POSTs); cross-origin still needs `CORS_ORIGINS`.
- **Agents pin the cert**: Deploy Agent scripts embed the cert pin
  (base64 SHA-256 of the public key) and, for sh, the cert itself
  (curl `--cacert`); the one-line commands use
  `curl -k --pinnedpubkey` / a PowerShell fingerprint callback. The
  agent verifies the pin before sending any credential
  (`--tls-pin` / `EOH_TLS_PIN` / config `tlsPin`, persisted for
  heartbeats), refuses a pin mismatch pre-send, and refuses a pin
  with a plain-http URL (downgrade). HTTPS without a pin keeps normal
  CA verification. Pinning applies only to self-signed console certs;
  a CA-issued cert verifies normally and may rotate.
- **eyeofhorusctl** health/status/doctor work over HTTPS, verifying
  the install-time pin on loopback probes.

Verification: `scripts/phase23-https-console-e2e.mjs` (28 checks) plus
the clean Linux install proof from the shipped tarball. Design
unchanged, no fake data; 15-device lock, code protection and rate
limits untouched. Windows/macOS installers generate the cert the same
way but remain unsigned/un-notarized and untested on real machines.
