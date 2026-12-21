# Phase 20 — persisted ephemeral security state (v0.22.0)

Short-lived security state that used to live only in process memory now
persists in the database (`app_state`, via `server/ephemeralStore.ts`), so
a console restart — or a second replica — neither invalidates an
in-flight SSO login nor resets a brute-force lockout an attacker had
already earned. This completes the restart-proofing started in phase 19
(SAML SLO session bindings, federation nonce replay cache).

## What persists now

- **SAML request/assertion replay IDs** (`p20.samlReplay`, cap 5,000,
  10-minute expiry): an in-flight SP-initiated login survives a restart,
  and a replayed assertion is still refused after a restart inside its
  validity window. `saveIfAbsent` fails closed — if the database is
  unavailable the assertion is refused as a replay, never accepted.
- **OIDC pending flows** (`p20.oidcFlows`, cap 1,000, 10 minutes):
  state/nonce/PKCE verifier survive a restart mid-login; the callback
  consumes the flow single-use across restarts/replicas.
- **SSO exchange codes** (`p20.oidcExchange` / `p20.samlExchange`,
  cap 1,000, 60 seconds): the one-time code the login page swaps for a
  session survives a restart, and is still single-use afterwards.
- **Brute-force failure lockouts** (`p20.lockout.login-failures` /
  `p20.lockout.enrollment-failures`, cap 5,000 IPs): buckets are read
  fresh on every login/enrollment attempt and written through on every
  failure, so restarting the console no longer hands an attacker a
  fresh guessing budget. An in-memory mirror keeps counting if the
  database is briefly unavailable (the login/enrollment handlers
  themselves need the database, so an outage already fails those
  requests).

Status endpoints report it: `GET /api/auth/oidc/status` →
`flowsPersisted: true`; `GET /api/auth/saml/status` →
`replayCachePersisted: true` (alongside phase 19's
`sessionBindingsPersisted`).

## Storage protections

- Keys are stored as SHA-256 hashes — the raw state/exchange code/IP is
  never in the database, so a database read alone cannot replay it.
- Values are AES-256-GCM encrypted with a key derived from the auth
  signing secret (`JWT_SECRET`/`AUTH_SECRET`, or the generated secret
  stored in the database) — exchange-code session tokens and PKCE
  verifiers are not stored in plaintext.
- Expired entries are pruned on every access and never returned; lists
  are capped with oldest-first eviction; mutations are serialized
  per store in-process.

## Honest limits

- Concurrent replicas mutating the same store simultaneously can
  last-write-wins the whole list. The entries are short-lived; the worst
  case is an SSO flow restarting or a lockout count under-reading by the
  concurrent writes — never acceptance of expired or replayed material,
  because consume deletes before returning and expiry is checked on the
  stored entry itself. Lockout counts merge by max within a window.
- The general per-IP/per-credential request rate buckets stay
  in-process (high-churn); per-process limits multiply by replica count
  — move those to the reverse proxy for multi-replica deployments, as
  documented in `server/hardening.ts`.
- SAML/OIDC remain mock-IdP verified; live IdP registration is still an
  operator step. Windows/macOS remain unsigned and untested on real
  machines. The 15-device unlicensed lock, code protection, and rate
  limits are unchanged; the one-click GUI first-run setup installer
  standard is unchanged.

## Verification

`scripts/phase20-persisted-auth-state-e2e.mjs` (`npm run test:phase20`):
OIDC flow started → console restart → callback → exchange code →
console restart → exchange succeeds once, replay refused; 3 failed
logins lock the IP, correct login 429 before and after a restart; SAML
status flag; raw state/exchange code/session token absent from the
database file bytes. Plus the existing OIDC, SAML, phase-17, phase-19,
first-run-setup, and security-regression suites.

## Phase 21 follow-on (merged after v0.22.0, shipped in v0.23.0)

The remaining in-memory auth buckets now persist the same way: the
per-IP+email login pair lockout (`p21.lockout.login-pair`, 5 failures /
15 min, cleared on success) and the first-run setup attempt limit
(`p21.lockout.setup`, 10 attempts / 15 min per IP), via
`getPersistedBucket`/`hitPersistedBucket`/`clearPersistedBucket` in
`server/ephemeralStore.ts`. In-memory mirrors remain as fallback.
Verified by `scripts/phase21-persisted-login-lockout-e2e.mjs`: success
clears the pair bucket, 5 failures lock the pair, the lockout and the
setup limit both survive a restart, and a different email pair from the
same IP is not locked. The general request rate buckets and the
blocklist-feed poll buckets stay in-process (high-churn polling;
documented replica trade-off). Phase 22 (also v0.23.0, see
docs/PHASE22.md) persists the blocklist-feed auth-failure bucket.
