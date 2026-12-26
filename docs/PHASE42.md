# Phase 42 — update-server/sign-code/installer caps, blocklist expiry, login identifier cap (v0.42.0)

Design unchanged; no UI change. Closes the post-phase-41 audit backlog.

## The gaps

- **Update server unbounded reads** (`update-server/server.mjs`,
  `update-server/cli.mjs`): the signing key, the JSON state file, and
  served artifacts (plus the CLI's publish artifact / offline signing
  key / public key) were read with `fs.readFileSync` and no bound. A
  substituted or simply huge file could OOM the update server at boot
  or on an agent fetch.
- **Corrupt state silently reset**: any state-file read/parse error was
  caught as "first boot", dropping every release/channel/agent record —
  and the next `persist()` overwrote the corrupt file, destroying the
  evidence and the recovery path.
- **sign-code unbounded child processes** (`scripts/sign-code.mjs`):
  every `spawnSync` (`which`/`where`, `osslsigncode`, `openssl`,
  `signtool`, `codesign`) had no timeout and no `maxBuffer`; a hung or
  spewing signing tool could wedge the release build or balloon memory.
  The transient PFX (private key material for signtool) was removed
  only on the happy path — an openssl/signtool failure left it in the
  temp directory.
- **Installer cert/config reads unbounded**
  (`installer/gen-self-signed-cert.cjs`,
  `installer/windows/scripts/console-get.js` + `ensure-db.js`, and the
  embedded Node snippets in the Linux/macOS `install.sh` /
  `eyeofhorusctl.sh`): existing cert/key, loopback-probe CA,
  root-CA fingerprint, and installer config files were buffered whole
  with no bound.
- **Blocklist `expiresAt` unclamped** (`server/blocklistFeed.ts`):
  `expiresInDays` was clamped to 3,650 days, but an explicit
  `expiresAt` was accepted unclamped — a feed token could be parked
  effectively forever (e.g. year 9999), defeating the intended maximum
  lifetime.
- **Login identifier uncapped** (`server/auth.ts`): a non-email
  identifier forced `resolveLoginAccount` to load and scan every
  `auth_users` row, and the identifier itself was bounded only by the
  JSON body limit — an unauthenticated multi-megabyte identifier made
  that scan/compare arbitrarily expensive on every attempt (and was
  stored raw in the lockout/audit key).

## The fix

- Update server + CLI: descriptor-capped reads
  (`readFileCappedSync`, at most cap+1 bytes) — signing/public keys
  1 MiB, state 16 MiB, artifacts 32 MiB (the existing publish cap).
  An oversize artifact on disk is refused with the same 500 integrity
  error as a hash mismatch, never buffered or served.
- Corrupt/oversize/invalid-shape state now **refuses to start** with a
  clear error and leaves the file untouched for operator recovery
  (restore from backup or move it aside). Only a missing file is a
  first boot.
- sign-code: every `spawnSync` carries an explicit `timeout` and
  `maxBuffer` (`which` 5 s/64 KiB, openssl 30 s/1 MiB, signing tools
  120 s/1 MiB); the transient PFX is removed in a `finally` on success,
  failure, and throw (failures exit after cleanup, since
  `process.exit` inside a `try` would skip `finally`); a failed
  osslsigncode run also removes its partial `.signed` output.
- Installer cert/key, console-get CA, root-CA fingerprint, and
  installer config reads are capped at 1 MiB; an oversize cert pair
  is simply unusable and regenerates, as before.
- Blocklist feed tokens: explicit `expiresAt` more than 3,650 days out
  is refused with an honest 400 (`validateBlocklistExpiry`);
  `expiresInDays` keeps its 3,650-day clamp. Past dates stay allowed
  (an already-expired token, as before).
- Login identifiers capped at 254 characters (maximum email length;
  covers usernames/display names) in `resolveLoginAccount`,
  `verifyCredentials`, and `findAuthUserByEmail` — oversize resolves
  to no account before any DB scan, fails generically with a dummy
  hash for timing, and the lockout/audit key is bounded. No real
  account can have an identifier this long.

## Honest limits (unchanged)

Windows/macOS installers/agents are unsigned/un-notarized and still
need real-machine test runs; the own CA is internal trust only (no
SmartScreen/Gatekeeper); integrations/SAML remain not-configured
until their URLs/keys/IdP are provided. Linux self-hosted / Linux
endpoints only for production claims.

## Tests

`npm run test:phase42` (`scripts/phase42-update-sign-caps-e2e.mjs`):
static guards (no unbounded `readFileSync` in update-server/installer
cert paths, every sign-code `spawnSync` bounded, PFX `finally`);
update-server unit/live (capped read exact/over, corrupt/invalid/
oversize state refuses start with the file preserved, oversize signing
key refuses, publish → serve → oversize artifact 500, valid state
reloads); installer cert (oversize pair regenerates, then kept);
sign-code with fake openssl/signtool (PFX removed on failure and on
success); unit child (blocklist expiry ceiling/past/invalid,
identifier cap); booted console (oversize identifier generic 401,
email + username login intact, blocklist year-9999 `expiresAt` 400,
within-ceiling accepted, `expiresInDays` clamped, past accepted).
Plus `test:security`, `test:phase41`, `test:phase40` equivalents run
before release.
