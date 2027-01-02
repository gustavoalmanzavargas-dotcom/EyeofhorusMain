# Cyverax Horus Shield Certificate Authority (your own CA)

Phase 33 (v0.33.0). Cyverax Horus Shield now runs **its own internal
Certificate Authority**. No more self-signed console certificate:
the console, the agents, and code signing all get certificates
issued by your CA, created automatically on first install/boot.

## What gets created, and where

In the CA directory (`EYEOFHORUS_CA_DIR`; the one-click installers
set it to `<config>/ca`, e.g. `/etc/eyeofhorus/ca` on Linux):

| File | What | Permissions |
| --- | --- | --- |
| `root-ca.pem` / `root-ca-key.pem` | Root CA, ECDSA P-384, 10 years, pathlen 1. Signs only the issuing CA. | 644 / **600** |
| `issuing-ca.pem` / `issuing-ca-key.pem` | Issuing (intermediate) CA, ECDSA P-384, 5 years, pathlen 0. Signs all leaf certs. | 644 / **600** |
| `codesign-cert.pem` / `codesign-key.pem` | Code-signing leaf, RSA-2048, 3 years. | 644 / **600** |
| `registry.json` | Every issued certificate: serial, type, subject, SANs, expiry, fingerprint, revocation. Public data only. | 600 |

The CA directory itself is mode 700. **Private keys never leave
the host**: no API, UI, download, or log ever returns them. Only
the root CA *certificate* (public) can be downloaded, from
**System Configuration → Certificate Authority → Download root CA
certificate** (admin only), or `GET /api/ca/root.pem` /
`/api/ca/root.crt`.

Back up the CA directory with the rest of the config (the Linux
installer's pre-upgrade backup already includes `<config>/tls`;
include `<config>/ca` in your own backups). If the root key is
lost, a new CA is generated and every endpoint must be re-trusted
and agents redeployed. If the root key is compromised, treat it
like a domain-admin credential: rotate the CA (delete the CA
directory while the console is stopped, restart, redeploy agents,
reinstall root trust everywhere).

## Certificates issued from your CA

- **Console TLS server certificate** (RSA-2048, 397 days): SANs
  cover `localhost`, the hostname, every LAN IP, and the configured
  public hostname (`EYEOFHORUS_PUBLIC_HOSTNAME` or the host of
  `PUBLIC_BASE_URL`). Served as leaf + issuing intermediate.
  Auto-renewed at boot when under 30 days remain or the LAN address
  set changes; renew anytime from the CA panel (applies live, no
  restart). Upgrading a pre-0.33 install replaces the old
  self-signed cert (backed up as `cert.pem.pre-ca`); an
  operator-supplied public-CA cert is left untouched.
- **Agent mTLS client certificates** (ECDSA P-256, 825 days): issued
  on enrollment, bound to the agent id (CN + `urn:eyeofhorus:agent:<id>`
  URI SAN). The private key is returned once over the enrollment
  connection and stored in the agent's 0600 config. From then on the
  agent must present that exact certificate — plus its per-agent
  key — on every heartbeat/command/telemetry request. Wrong-CA,
  revoked, expired, or another agent's certificate is refused with
  401. Re-enrollment revokes the previous certificate; removing a
  device revokes its certificate. Legacy agents enrolled before
  v0.33 keep key-only auth until they re-enroll.
- **Code-signing certificate**: see Signing below.

## Trust: who needs what

- **Agents: nothing manual.** The Deploy Agent installer scripts
  embed the root CA certificate and its pin. Downloads verify the
  chain to that root (`curl --cacert root-ca.pem` on Linux/macOS,
  chain-build to the embedded root on Windows), enrollment verifies
  chain + pinned root before credentials are sent, and heartbeats
  present the mTLS client certificate. There is no global TLS
  bypass anywhere in this flow.
- **Operator browsers/workstations:** install the root once to get
  a warning-free console:
  - Windows (elevated PowerShell): `scripts\install-root-ca.ps1 .\eyeofhorus-root-ca.pem`
    (`Import-Certificate` into Local Machine Root, `certutil` fallback).
  - macOS: `./scripts/install-root-ca.sh eyeofhorus-root-ca.pem`
    (`security add-trusted-cert` into the System keychain).
  - Linux: `sudo ./scripts/install-root-ca.sh eyeofhorus-root-ca.pem`
    (`update-ca-certificates` / `update-ca-trust` / `trust anchor`).
  Verify the downloaded root's SHA-256 fingerprint against the CA
  panel (or the boot log) before installing it.
- **Public hostname / Cloudflare Tunnel:** unchanged. Agents use
  normal public CA verification for the public name; the internal
  root is not embedded in that mode.

## Signing release artifacts

```sh
EYEOFHORUS_CA_DIR=/etc/eyeofhorus/ca node scripts/sign-code.mjs eyeofhorus-agent-...-setup.exe
```

- Windows binaries: Authenticode via `osslsigncode` (Linux/macOS)
  or `signtool` (Windows SDK), SHA-256, with the issuing + root
  chain embedded.
- macOS: `codesign` with the `Cyverax Horus Shield Code Signing` identity
  (import `codesign-cert.pem` + key into the keychain first, or set
  `EYEOFHORUS_CODESIGN_IDENTITY`).
- No signing tool available: the script prints `UNSIGNED` and
  exits 3. It never claims an artifact was signed when it wasn't.

## Honest limits

- This is a **private/internal CA**. Browsers and operating systems
  do not trust it until an operator installs the root certificate
  on each machine. That is the correct model for a self-hosted
  console and managed endpoints — and the wrong model for public
  distribution.
- It does **not** pass Microsoft SmartScreen or Apple Gatekeeper
  public trust, and self-signed/self-issued installers will still
  warn on unmanaged machines. Public distribution still needs a
  paid OV/EV code-signing certificate (Windows) and an Apple
  Developer ID + notarization (macOS).
- Revocation is enforced server-side on every agent request
  (registry check). There is no public CRL/OCSP responder; a
  revoked agent certificate is refused by the console itself,
  which is the only relying party for agent certs.
- The root key lives on the console host (mode 600, CA dir 700),
  not offline in an HSM. The root only signs the issuing
  intermediate, so day-to-day issuance never touches it beyond
  boot-time loading; for a stricter posture, move `root-ca-key.pem`
  offline after first boot and restore it only to re-issue the
  intermediate (the console runs without it until the intermediate
  needs renewal — note boot currently loads it, so test before
  relying on this).
