# Phase 59 (v0.59.0): SIEM ingest integrity, Sentinel scan cancel

Design unchanged, no fake data, functional verification only.
Licensing unchanged: paid per-endpoint, exactly one 2-month free
trial per client, no free tier, no 15-device lock in Horus
(NexusRMM only), Terms & Conditions unchanged, own-CA internal
trust only, AI severity 1-6 / Gustavo 7+, only the top
sidebar-collapse control, Sentinel removal only from the web
console/SOC, no System Optimizer.

## Ingest idempotency

- A producer may attach an explicit event id (`sourceEventId`,
  `event_id`, `idempotencyKey`, or ECS `event.id`; RFC 5424 syslog
  structured-data `eventId="..."`). A redelivery with the same id
  in the same tenant from the same source returns the original
  event (`duplicate: true`, HTTP 200 single / `duplicates` count in
  batch) and creates nothing: no duplicate alert/case and no
  double-count toward threshold correlation.
- Events **without** an explicit id are never deduped — identical
  repeated telemetry (e.g. RFC 3164 syslog lines) is real and still
  counts toward thresholds. The same id in another tenant ingests
  normally. Duplicates are counted in data-health
  (`summary.duplicates`, per-source `duplicates`), not as new ingest.

## Atomic ingest validation

- The whole REST ingest request is validated before any item is
  ingested: body must be an object, `events` an array of 1..500
  non-empty objects, each event at most 256 KiB, `sourceEventId`
  a bounded string/number. A malformed item mid-batch previously
  left earlier items stored/alerted behind the error; now the
  request fails closed (400/413) with **nothing ingested**, and the
  rejection is counted as a parser error in data-health
  (`summary.parserErrors`, per-source) — never a fake success.

## Stable pagination + search totals

- `GET /api/security-events` pages in a stable total order
  (timestamp desc, id desc tiebreak), so same-timestamp batches
  page with no dup/skip; `X-Total-Count` is the tenant-scoped total.
- `GET /api/search` was unbounded; it now pages each collection
  (`?limit=` default 100, max 500, `?offset=`) and returns
  tenant-scoped `totals` per collection.

## Signatures + Sentinel

- Agents view signature line now surfaces per-source
  `oldestUpdatedAt` and `degradedAgents` from the phase-58
  aggregates, so a degraded source is visible in the fleet view,
  never presented as fresh. abuse.ch without an Auth-Key remains
  honestly not-configured.
- **Sentinel scan cancel**: `POST /api/scan/cancel` (same loopback
  guard header) cooperatively stops the running scan between
  files/engines and frees the single-flight slot. A cancelled scan
  reports `cancelled: true` with the partial hashed count and does
  **not** overwrite the last completed scan record. Cancel with no
  scan running answers honestly. The Scan page shows a Cancel scan
  button while a scan runs.
- **Quarantine audit**: Sentinel quarantine restore/delete now
  reports to the console (`kind: 'quarantine'` telemetry); the
  console keeps a capped audit trail on the agent record.

## Verification

- `scripts/phase59-ingest-integrity-sentinel-e2e.mjs` plus
  phase-58/57/55/48/49 regressions; stale version pins in the
  phase-55/58 static checks now assert semver instead of a frozen
  version, so they stop failing on every bump.
- Honest limits: Windows/macOS unsigned/un-notarized; real-device
  Sentinel/container upgrade is Gustavo-side; SMTP/Google/
  integration keys pending. Not full production.
