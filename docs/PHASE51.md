# Phase 51 — API-key lifecycle bounds + session TTL clamp (v0.51.0)

Design unchanged. No fake data.

API keys already had expiry, IP allowlist, rotation, usage counting,
instance scoping and audit (phase 15), and client admins kept
own-workspace keys under phase-46 confinement. What was missing was
any bound: creation accumulated without limit per workspace, the list
response spread the stored record (only `token`/`tokenHash` were
stripped, so any future internal field would leak), an empty/invalid
`scopes` list silently fell back to the ingest default at use time,
and a rejected update could half-apply (a valid `expiresAt` stuck
even when `ipAllowlist` then failed validation). Separately,
`AUTH_TOKEN_TTL_HOURS` was only floored at 1h: a huge value minted
effectively never-expiring sessions and NaN/Infinity produced a null
`exp`.

## Bounded API keys

- At most **50 retained API keys per workspace**
  (`API_KEY_MAX_PER_INSTANCE` override, clamped 1–1000). Creating
  past the cap is refused **409** with delete-an-unused-key guidance;
  existing keys keep working and none is silently evicted (phase-47
  fail-closed pattern). Revoked/disabled keys still count until
  deleted, so create/revoke churn cannot grow the store; deleting
  frees a slot. The cap is per workspace: one client at its cap does
  not block another workspace, and the master is capped per selected
  workspace the same way.
- `GET /api/api-keys` is metadata-only via an explicit allowlist
  (`id`, `name`, `prefix`, `created`, `lastUsed`, `useCount`,
  `status`, `scopes`, `instanceId`, `expiresAt`, `ipAllowlist`,
  `rotatedAt`, masked `token`) — the stored record is never spread,
  so `tokenHash` or any internal field cannot leak. The plaintext is
  still shown exactly once, at create/rotate. The list is bounded at
  500 rows (the master `all` view; one workspace stays under its cap).
- Scoping parity with phase-50 bindings: a client admin manages keys
  only in their own workspace, the master manages any workspace by
  selecting it (default view stays scoped to `default`), viewers and
  operators get 403, and cross-tenant update/rotate/delete answer the
  identical `404 API key not found` as an unknown id.
- `scopes`, when present, must be a non-empty array containing
  `ingest` and/or `neural` on create and update (400 otherwise);
  omitted still defaults to `['ingest']` as before.
- Updates validate everything before mutating anything: a rejected
  PUT leaves expiry, allowlist, scopes, status and name exactly as
  they were.
- Create/update/rotate/delete remain audit-logged (`api-key.*`);
  rotation still kills the old secret immediately and reactivates a
  revoked/disabled key with the new secret (phase-15 behavior).

## Session TTL clamp

- `AUTH_TOKEN_TTL_HOURS` is clamped fail-safe: unset, empty, invalid
  or non-finite → 12h default; finite values clamp to **1–168h**
  (7 days). `verifyToken` enforces the same lifetime bound (plus the
  existing 30s clock skew) and rejects non-finite `exp`/`iat`, so a
  token minted under a looser past config cannot outlive the clamp.
  The compliance session-security check reports the clamped
  effective TTL. Operators who set a TTL above 168h now get 168h
  sessions; nothing else changes.

## Terms & Conditions + license conditions

Gustavo directive (2026-12-28) included in v0.51.0: `TERMS.md` +
expanded `LICENSE` sections 11-13 and in-app `services/terms.ts`
(version 2026-12-28) state proprietary Cyverax ownership, paid
per-endpoint licensing with no permanent free tier, the exactly
2-calendar-month trial (one per client, master +1-month extension,
expiry stops service with data preserved, same-workspace conversion),
no abuse/misuse of licenses/products, that abuse or misuse may bring
legal repercussions, and that Cyverax will pursue all available legal
remedies (general wording, no specific threats; not legal advice).
Acceptance/viewing: first-run setup shows the expandable terms and
requires an explicit acceptance checkbox; the server refuses setup
without `termsAccepted: true` (400, audit-logged, acceptance recorded
in the create-admin audit entry) and `setup-status` reports
`termsVersion`. The same expandable terms are viewable on sign-in and
in Suite & Licensing, and `install.sh` prints the acceptance notice
before installing. Design unchanged.

## Verification

`scripts/phase51-api-key-lifecycle-e2e.mjs` (`npm run test:phase51`,
cap 3 and `AUTH_TOKEN_TTL_HOURS=99999` via env): clamped 168h login
token, own-workspace create with token-once, invalid/empty scopes
400 consuming no slot, cap 409 with guidance and existing key still
ingesting, other workspace unaffected, metadata-only list with no
hash/plaintext re-display, viewer 403, cross-tenant PUT/rotate/
DELETE identical 404, atomic rejected update, revoked key still
counting, delete freeing a slot, rotation old-secret death, master
scoped/workspace list parity and cross-workspace delete, and a
correctly-signed over-lifetime token refused 401. Phase
15/45/46/48/49/50 regressions re-run.

Tenancy unchanged: paid per-endpoint, 2-month free trial (one per
client, master +1-month extension, expiry stops service with data
preserved, conversion in the same workspace), no free tier, no
15-device lock in Horus (NexusRMM only). Desktop agent/tray separate
from mobile; Android/iPhone shells reuse the mobile web build plus
native hooks. Signatures real verified sources only. One-click
installer, GUI first-admin, no install token, username-or-email
login, own CA internal trust only.

Limits unchanged: Windows/macOS installers unsigned/un-notarized and
untested on real hardware, integration keys/IdP/APNs/FCM/signing
pending, mobile untested on real devices, not full production. The
trial is offerable once Gustavo upgrades/tests his container
(6 CPU / 16 GB / 300 GB plan).
