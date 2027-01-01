# Phase 65 (v0.65.0) — AI-parsed record ingest actually stores

Every-button verification found a dead button: Data Health &
Schema → HSC Schema & AI Log Parser → "Ingest parsed record"
POSTed to `/api/horus-search/events`, but only a GET existed
there. Every click failed with 404 and the parsed record was
never stored.

## What changed

- **`POST /api/horus-search/events`** (new): ingests one parsed
  HSC record through the full pipeline — normalize → decoders →
  CDB → event filters → suppression/exceptions → HSC store →
  rule engine → alerts — in the operator's own instance scope
  (`createInstanceId` confines the target workspace; viewer role
  stays read-only in the auth gate; unauthenticated is 401).
  Validation mirrors REST ingest: non-empty JSON object, 256 KiB
  per-event cap, nothing ingested on refusal. Answers honestly:
  201 `ingested:true`, 200 duplicate (same producer id, nothing
  copied), 202 filtered (dropped by an active filter, not
  stored) or suppressed (stored, not alerted). Persistence uses
  the same incremental ingest save as REST ingest, awaited
  before responding.
- **Nested HSC preservation** (`server/siem/engine.ts`
  `normalizeEvent`): the AI parser emits nested
  event/host/user/process/source/destination/threat. Before
  this, `event.severity`, `event.dataset`, `event.time`,
  `host.os`, `host.ip`, `user.domain`, `process.pid`,
  `source.port` and `threat.indicator/technique/tactic` were
  silently dropped — a parsed record would have landed at
  level 0 with half its evidence missing. All are now kept
  (severity clamped 0–15); nothing is invented when absent.
- **UI**: the ingest button now shows the server's own result
  message; duplicate/filtered keeps the record on screen with
  the honest reason instead of the old "Ingest not available
  yet" dead end. Design unchanged.
- **i18n**: removed a duplicate `'My Account'` translation key
  (same value) that made `tsc --noEmit` fail; typecheck is
  clean again.
- **Version/cache-bust:** 0.65.0 everywhere (package, mobile,
  shell, logo/manifest icon bust, service worker cache).

## Verification

`scripts/phase65-parsed-ingest-e2e.mjs`
(`npm run test:phase65` after `npm run build`), functional
only, 16/16: static route/validation/normalize/UI/sidebar/
logo/version checks; live boot — admin login, the exact nested
HSC shape the AI parser emits ingests with 201 and every nested
field preserved (severity 11, host, user domain, process pid,
source port, MITRE technique/tactic), the record is found by
Horus Search and by HQL (`FROM auth.ssh`), re-ingest of the
same producer id is an honest duplicate, empty record is 400,
unauthenticated is 401. `tsc --noEmit` clean, production build
clean. Phase 59 ingest-integrity regression: 26 pass, 1 fail —
the fail is that script's stale `v0.62.0` version string, not
ingest behavior. Phase 64 script's version checks are
superseded by 0.65.0 (its modal/map checks passed at v0.64.0
before this phase).

Invariants unchanged: B+C logo exact, complete sidebar,
Dashboard title, compact login, 2FA QR first, dark/light/
system, AI severity 1–6 / Gustavo 7+, Oracle Horus-only
(HorusSupport is ticketing), paid per-endpoint with exactly a
2-month trial, no free tier, no 15-device lock in Horus, no
fake data, own-CA internal trust only, Sentinel removal from
console/SOC only.

## Honest limits

Linux runtime-verified (live server boot in the e2e); the AI
parser itself still needs a configured AI key to produce a
record — without one it stays honest 501 and nothing is
invented. Gustavo's upgraded container is the visual check.
Windows/macOS installers and Sentinel are unsigned/
un-notarized and untested on real machines. Not full
production; the 2-month trial is offerable once Gustavo
upgrades and tests his container.
