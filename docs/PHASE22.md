# Phase 22 — persisted blocklist-feed auth-failure limit (v0.23.0)

v0.23.0 ships phase 21 (per-IP+email login pair lockout and first-run
setup attempt limit persisted across restarts; see docs/PHASE20.md)
plus phase 22: the signed blocklist feed's auth-failure bucket now
persists the same way.

Previously the feed's failed-authentication limit
(`BLOCKLIST_FEED_AUTH_FAILURE_LIMIT_PER_MIN`, default 30/min per IP)
lived only in process memory, so restarting the console handed a
token guesser a fresh guessing budget — the last security bucket with
that property. Each failed feed authentication now also writes
through to `app_state` via `hitPersistedBucket`
(store `p22.lockout.feed-authfail`, SHA-256-hashed IP key,
AES-256-GCM value; server/ephemeralStore.ts), and the persisted count
decides alongside the in-memory mirror: the effective count is the
max of both, so a restart or second replica does not reset an earned
limit. If the database is briefly unavailable the mirror keeps
counting (same fallback model as the phase-20/21 lockouts). A valid
feed token is unaffected by the failure bucket, exactly as before.

The high-churn per-token/per-IP feed poll buckets and the general
request rate buckets stay in-process by design (documented replica
trade-off: per-process poll limits multiply by replica count).

Verified by `scripts/phase22-persisted-feed-authfail-e2e.mjs`:
3 bad tokens 401, 4th 429 + Retry-After, valid token still serves,
limit still 429 after a console restart, valid token still serves
after restart, persisted store present in the database, guessed
token absent from database bytes. Plus phase-21, blocklist-feed,
phase-20, first-run-setup, and security-regression suites.
