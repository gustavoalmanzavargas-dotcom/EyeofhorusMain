# Phase 15: audit hash chain, API-key lifecycle, SAML signed requests

## Operator audit-log hash chain

Every new audit entry carries `seq` (monotonic), `prevHash`, and a
SHA-256 `hash` over its canonical fields (`server/auditChain.ts`).
`GET /api/audit-log/verify` (admin) recomputes the retained chain and
returns `200 {ok:true, checked, legacyUnchained, anchor, headSeq,
headHash}` or `409` with `brokenAtSeq` + `reason` (content modified,
sequence gap, broken link, missing genesis/anchor link).

- The 2,000-entry cap folds evicted chained entries into a persisted
  anchor `{seq, hash, evicted}` (kv `auditChain`), so the retained
  window verifies from a known point — never a fake genesis.
- Entries written before this phase have no hash: counted as
  `legacyUnchained`, explicitly **not** verified. The first chained
  entry links over the legacy head (`LEGACY:<id>`).
- CEF export/forwarding carries `cn1=auditSeq`, `cs2=auditHash`,
  `cs3=auditPrevHash`; syslog structured data carries `seq`/`hash`/
  `prevHash`; JSONL carries the fields natively.
- Honest limit: tamper-**evidence**, not tamper-proofing. A database
  attacker can recompute a consistent chain; the value is that quiet
  edits break verification unless every later hash — and every
  exported/forwarded copy — is also rewritten.

## API-key lifecycle

Ingestion/neural API keys (`/api/api-keys`, admin) now support:

- `expiresAt` (future ISO time, or `null`): enforced on every use —
  expired keys get a distinct `401 ... API key expired`.
- `ipAllowlist` (≤32 IPs/CIDRs, IPv4+IPv6): enforced on every use —
  non-listed sources get `403`. Empty/absent = any source (unchanged
  default for existing keys).
- `POST /api/api-keys/:id/rotate`: new secret for the same record
  (scopes/instance/expiry/allowlist preserved); the old secret stops
  working immediately, no overlap window. Rotating a revoked/disabled
  key reactivates it with the new secret.
- `useCount` + `lastUsed` tracked; create/update/rotate/delete are
  audit-logged (`api-key.*`).
- Instance scoping: list/update/rotate/delete only see keys in the
  selected instance (`x-instance-id`); other tenants' keys are 404,
  not leaked. Admins select `all` to span instances as elsewhere.

## SAML signed AuthnRequests

Set both `SAML_SP_PRIVATE_KEY` and `SAML_SP_CERT` (PEM or bare base64,
literal `\n` escapes accepted) and AuthnRequests are signed
(HTTP-Redirect binding, RSA-SHA256) for IdPs that mandate it; the SP
metadata advertises the signing certificate and
`GET /api/auth/saml/status` reports `signedAuthnRequests`. Setting only
one of the pair refuses the whole SAML config (fail closed) instead of
silently sending unsigned/unverifiable requests. Without either,
requests stay unsigned as before. Still no encrypted assertions or
Single Logout.

## Tests

`npm run build && npm run test:phase15` — 26 checks: key
expiry/allowlist validation + enforcement (incl. real expiry wait),
rotation old-secret death, usage counting, tenant scoping, audit chain
fields/verify/CEF hashes, direct-SQLite audit tamper detected after
restart (409, exact seq), SAML signed redirect signature verified
against the SP cert, metadata cert, half-configured signing refused.
