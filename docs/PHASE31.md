# Phase 31 (v0.31.0): bounded fail-closed bucket/cache maps

The shared Nova Engine `RateLimiter` (vendored v0.2.2) is strictly
bounded and fail-closed, but the host's own fixed-window buckets were
plain `Map`s. The per-credential API bucket is keyed by a fingerprint
of the presented token, so rotating random tokens minted a new entry
per request and grew console memory until the 15-minute window sweep
— a fresh-key flood was a memory DoS. The same shape existed in the
per-IP API bucket, the failure-lockout mirrors, the login-pair and
setup-attempt mirrors (keyed by IP+email / IP), and the blocklist
feed buckets (whose sweep only removed expired entries, so a flood
inside one 60 s window was unbounded). The alert dedupe index was
never swept at all: unique rule/host/user combinations accumulated
for the life of the process.

## What changed

- `server/boundedBuckets.ts` — `BoundedBucketMap` with shared-engine
  semantics: never exceeds `maxKeys`; when full, only **expired**
  buckets may be evicted (recreating one yields the same fresh
  window, so nobody gains quota); if none is expired, a **new key is
  denied fail-closed** instead of evicting a live bucket, which would
  reset that client's rate-limit quota or brute-force lockout.
  Existing keys are never denied by the bound. `BoundedCacheMap`
  (oldest-evict, refresh-on-set) covers pure caches where a miss
  recomputes or falls back to a scan.
- Wired into: hardening rate limits (auth, sso, command, api-ip,
  api-token — new-key denial is the same honest 429 + `Retry-After`,
  audited as `<scope>-bucket-full`), failure-lockout mirrors,
  login-pair mirror, setup-attempt mirror, blocklist-feed poll
  buckets (denial = limited), alert dedupe index
  (`DEDUPE_INDEX_MAX_KEYS`, default 50000; miss still falls back to
  the full alert scan), and the feed render cache
  (`RENDER_CACHE_MAX_KEYS`, default 1000).
- Bound size: `RATE_LIMIT_MAX_KEYS`, default 100000 (same as the
  shared limiter). Persisted buckets (phases 20/21/22/24) remain
  authoritative where they exist; a full mirror only loses the
  database-down fallback for that new key, never the persisted
  lockout itself.
- `GET /api/metrics` → `buckets`: per-scope size/maxKeys/
  deniedNewKeys/evictedExpired plus login/setup mirrors and the
  dedupe index. All measured, nothing estimated.

Design unchanged, no fake data, 15-device unlicensed lock,
username-or-email login, favicon/PWA/mobile, Cloudflare/public
domain, real-source threat map, and severity routing (AI 1–6,
Gustavo 7+) intact. Proprietary, all rights reserved, not open
source.

## Verification

`scripts/phase31-bounded-buckets-e2e.mjs` (`npm run test:phase31`,
after `npm run build`): unit checks on the real module (bound,
expired-only eviction, fail-closed denial with live buckets intact,
existing-key updates, 100k-key flood against bound 100, cache
oldest-evict/refresh) plus a live server with
`RATE_LIMIT_MAX_KEYS=8` (40 rotating bearer tokens: only bound-many
admitted, excess 429 + Retry-After, pre-flood admin token unaffected,
metrics measured, engine pin 0.2.2).

## Honest limits

Trade-off, same as the shared engine: under a sustained fresh-key
flood, legitimate **new** keys are denied until some bucket expires;
size `RATE_LIMIT_MAX_KEYS` for the real key population. General API
buckets remain per-process (documented phase-24 trade-off).
Production-ready claim remains **Linux self-hosted console + Linux
endpoints only**; Windows/macOS installers/agents are
unsigned/un-notarized and untested on real machines.
Integrations/SAML/OIDC remain mock-verified pending real keys/IdP
registration.
