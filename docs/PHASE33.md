# Phase 33 (v0.33.0): Cyverax Horus Shield has its own Certificate Authority

Gustavo's direction (2026-12-23): "I want my own cert authority" /
"Create the certs also apps have their own certification issue".

## What shipped

- **Internal CA, auto-generated on first install/boot**
  (`server/ca.ts`, pure Node crypto + DER, no openssl dependency):
  root CA ECDSA P-384 / 10 years / pathlen 1, issuing intermediate
  ECDSA P-384 / 5 years / pathlen 0, in `<config>/ca`
  (`EYEOFHORUS_CA_DIR`). Keys mode 0600, CA dir 0700, never in the
  repo/bundle, never returned by API/UI/logs. Registry of every
  issued certificate (serial, type, subject, SANs, expiry,
  fingerprint, revocation) in `registry.json`.
- **Console TLS certificate issued by the CA** (RSA-2048, 397 days,
  SANs localhost/hostname/LAN IPs/configured public hostname,
  leaf+intermediate chain). Auto-renewed at boot near expiry or on
  LAN-address change; manual renewal from the CA panel applies live
  (`setSecureContext`, no restart). Legacy self-signed certs are
  backed up (`cert.pem.pre-ca`) and replaced; operator public-CA
  certs are kept.
- **Agent mTLS client certificates** (ECDSA P-256, 825 days) issued
  on enrollment, bound to the agent id (CN + URI SAN), private key
  returned once over the enrollment connection. Agent-self routes
  require that exact unrevoked certificate plus the per-agent key;
  wrong-CA / revoked / expired / another agent's cert → 401.
  Re-enrollment and device removal revoke prior certs. Legacy
  pre-0.33 agents keep key-only auth until they re-enroll.
- **Code-signing certificate + pipeline**: RSA-2048 leaf issued by
  the CA; `scripts/sign-code.mjs` signs Windows binaries via
  osslsigncode/signtool and macOS via codesign where available, and
  prints `UNSIGNED` + exits 3 where tooling is absent.
- **Management UI/API** (design unchanged, existing Card pattern in
  System Configuration): root/issuing fingerprints + expiry, issued
  certificate list, revoke, renew console cert, download root CA
  certificate (public only, PEM + DER). Admin only.
- **Root distribution**: Deploy Agent installers (sh + ps1) embed
  the root CA + root pin — downloads verify the chain to the root,
  enrollment verifies chain + pinned root pre-send, no global TLS
  bypass. Workstation helpers `scripts/install-root-ca.sh`
  (Linux `update-ca-certificates`/`update-ca-trust`/`trust anchor`,
  macOS `security add-trusted-cert`) and `scripts/install-root-ca.ps1`
  (Windows `Import-Certificate`/`certutil`, elevated).
- **Installers** (Linux/macOS/Windows) record `EYEOFHORUS_CA_DIR`
  and TLS paths; the console mints CA + cert on first boot. No
  self-signed cert is generated at install time anymore. Linux
  pre-upgrade backup now includes the CA directory.

## Honest limits

Internal/private trust only: browsers and endpoints trust the CA
only after the root certificate is installed (agents get it
automatically). This does **not** pass Microsoft SmartScreen or
Apple Gatekeeper public trust — paid OV/EV and Apple Developer ID
+ notarization are still required for public distribution.
Revocation is enforced server-side per request (no public
CRL/OCSP). Root key lives on the console host (0600/0700), not an
offline HSM. Windows/macOS console + agent paths remain
built/inspected, not live-tested on real Windows/Mac hardware.
Full detail: [CA.md](CA.md).

## Verification

`scripts/phase33-ca-e2e.mjs` (`npm run test:phase33`): **48/48
pass** — CA generation + permissions, chain verification (Node +
openssl), SANs, HTTPS against root / failure without it, first
admin + login, CA API + root download without private key,
installer scripts embed root+pin, shipped agent enrolls and stores
its mTLS cert, heartbeat matrix (accept mTLS; reject no-cert,
wrong-CA, expired, revoked), live server-cert renewal, sign-code
honesty, device-removal revocation, legacy self-signed migration.
Phase 23 HTTPS suite updated to CA expectations: 28/28.
First-run setup 30/30, sidebar phase 32 22/22. Phase 25: 36/38 —
the 2 failures are the syslog-514-as-`nobody` checks, which cannot
traverse the sandbox scratch directory (environment, pre-existing,
unrelated to this phase).
