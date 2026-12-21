# Phase 24 — Persisted tight rate buckets (v0.25.0)

Fresh gap survey on main `f88ab81` (v0.24.0), rebased onto the
v0.24.1 system-install-permissions hotfix: the failure-based
lockouts already persisted (phases 20–22: login, enrollment, login
pair, first-run setup, blocklist-feed auth failures), but the tight
fixed-window rate buckets in `server/hardening.ts` and the LDAP
per-IP+username attempt limit in `server/ldap.ts` were still
in-process only. Restarting the console — or a second replica —
reset them, handing a credential guesser a fresh budget. The agent
command waiters are connection-local by nature (the command records
themselves already persist and are pollable), so they were not the
gap to fix.

## What landed

- **Auth bucket** (`RATE_LIMIT_AUTH_MAX`, default 30/15 min per IP:
  login, register, setup, MFA, change-password, LDAP login),
  **SSO bucket** (`RATE_LIMIT_SSO_MAX`, default 300/15 min per IP:
  OIDC/SAML flow endpoints) and **command bucket**
  (`RATE_LIMIT_COMMAND_MAX`, default 120/15 min per credential
  fingerprint: agent command dispatch, unlock verify, live-query
  execute) now persist in `app_state` as `p24.rate.auth` /
  `p24.rate.sso` / `p24.rate.command`.
- **LDAP attempts** (20/15 min per IP+username) persist as
  `p24.rate.ldap-login`; its 429 now also carries `Retry-After` /
  `retryAfterSeconds`, like every other limiter.
- Storage follows phases 20–22 exactly (`server/ephemeralStore.ts`):
  SHA-256-hashed bucket keys (raw IPs, usernames and credential
  fingerprints never land in the database), AES-256-GCM-encrypted
  values keyed from the auth signing secret, expiry-pruned, capped
  at 5,000 entries per store, count merged by max so concurrent
  replicas cannot under-count each other away. The in-memory bucket
  remains the mirror/fallback if the database is briefly
  unavailable; the effective count is the max of both, and the
  persisted window start is authoritative after a restart.
- **Deliberately unchanged**: the general API buckets
  (`RATE_LIMIT_API_MAX` / `RATE_LIMIT_TOKEN_MAX`, 900/15 min) and
  the blocklist-feed poll buckets stay in-process. Persisting every
  API request would serialize all traffic through one `app_state`
  row; those buckets bound volume, not credential guessing. Every
  guessing/dispatch surface now persists. Multi-replica deployments
  should still limit general API volume at the reverse proxy, and
  the app remains one instance per database (in-memory read model).

## Verification

`scripts/phase24-persisted-rate-buckets-e2e.mjs` (`npm run
test:phase24`): exhausts the command, SSO and LDAP buckets, restarts
the console and proves all three still return 429 (LDAP with its own
message, proving the LDAP bucket itself persisted, not just the auth
bucket in front of it), then exhausts the auth bucket, restarts
again and proves a correct-credential login is still 429 while
health still serves; finally checks all four `p24.rate.*` stores are
in the database and the raw LDAP bucket key (IP+username) / bearer
token are not (the audit log still records attempted usernames, as
before).
Plus phase 20/21/22, LDAP, security-regression and first-run E2Es,
typecheck, production build, i18n, and the clean Linux install proof
from the shipped tarball.

Design unchanged, no fake data; 15-device unlicensed lock, code
protection, one-click GUI first-run setup and HTTPS-by-default are
untouched. Windows/macOS remain unsigned/un-notarized and untested
on real machines; LDAP here is verified against an unreachable
directory for the limiter and the existing mock-directory E2E —
a live AD/OpenLDAP still needs operator credentials.
