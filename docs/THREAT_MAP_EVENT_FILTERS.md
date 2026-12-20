# Threat map & event filters — honesty contract (phase 13)

## Threat map (`GET /api/threats/realtime-attacks`)

The map shows **observed feed indicators only**. This console applies no
perimeter enforcement for them (`enforcement: "none"` on every item and in
stats); `attacksBlocked24h` and `activeSensorsOnline` stay `0` for that
reason. Adding an IP to the blacklist is a record the operator/agent paths
act on separately — the map itself blocks nothing.

- Response is an envelope: `{ attacks, total, limit, offset, returned,
  truncated, includeExpired, excludedExpired, excludedNonIp, sort, scope,
  caps, enforcementNote, generatedAt }`. Limit cap 500; invalid parameters
  are `400`, never silently reinterpreted.
- Expired IOCs are excluded unless `includeExpired=true` (then
  `status: "EXPIRED"`, confidence `0`). Non-IP IOCs (domain/url/hash/cidr/
  cve) are counted in `excludedNonIp`, not hidden.
- `status` is `OBSERVED` only when **this tenant's** telemetry matched the
  IOC, otherwise `FEED-ONLY`. The IOC store is deployment-global shared
  intelligence, but hit counts, `observedInTelemetry`, stats match figures
  and the match log are tenant-scoped (from the retained match log, cap
  1000, stated in `caps`). One tenant never learns another tenant's
  telemetry touched an IOC.
- `threatType`/`mitreTactic`/`mitreTechnique` are exactly what the feed
  asserted; empty means not provided. Nothing is defaulted or invented.
- Every item carries provenance (`provenance.primarySource/sources/
  corroborations/referenceUrl/firstSeenAt/lastSeenAt/expiresAt`),
  `freshness` (`fresh` ≤1d, `aging` ≤7d, `stale` >7d, `expired`),
  `ageDays`, and `confidenceBreakdown` (source base + corroboration +
  observed-hit bonus, decayed by age; expired = 0).
- `geoAssessed: false` means no GeoIP result — the IOC is unlocated, not
  located at 0,0. Stats `geoCoverage` is `null` (not assessed) when there
  are no live IP IOCs. Stats `verifiedSources` lists only sources actually
  present in the live store; `feedFreshness` reports per-feed last
  success/age and flags feeds stale after 24h without a success.
- Operator imports can never claim to be a feed: a supplied source label
  is stored namespaced as `manual (<label>)`, so confidence provenance
  cannot be spoofed. Invalid severity/TTL on import is `400`.
- Filters: `severity`, `source`, `country`, `q` (value/malware/threat
  type/source/severity/country/ASN/org), `minConfidence`, `maxAgeHours`,
  `observedOnly`, `geoOnly`, `includeExpired`, `sort`
  (`lastSeen|confidence|hits|severity`), `limit`/`offset`.
- `GET /api/threats/pulse` returns the most recent **live** indicator, or
  an honest null with the excluded-expired count.

Limits: GeoIP is best-effort keyless enrichment (city or coarse country
centroid, labelled); scoped hit counts cover the retained 1000-entry match
log; abuse.ch URLhaus/ThreatFox/MalwareBazaar still need an operator
Auth-Key; no perimeter enforcement is claimed or performed by the map.

## Event filters (`/api/event-filters`)

Storage-reduction filters over the ingest pipeline. `Active` drops and
counts measured bytes; `Simulating` counts would-drop events/bytes and
lets them through; `Disabled`/`Expired` are inert. Unknown legacy statuses
fail safe to Disabled.

- **Protected-event guardrail:** an Active filter never drops an event at
  level ≥ 12 or from a blacklisted source.
  Bypasses are counted (`protectedBypassCount`, `lastProtectedReason`) so
  storage reduction can never silently erase critical evidence.
- Operators: `== != contains notContains startsWith endsWith > >= < <=
  in notIn cidr notCidr exists notExists` (AND-combined, max 10; no regex).
  Array fields match any-element for positive operators and no-element for
  negative ones. CIDR values are validated at create/preview.
- A typo'd status on create is `400` (never silently Active). Optional
  `expiresAt` (future, ≤366 days) makes a filter inert after expiry;
  `effectiveStatus` reports `Expired`.
- Savings are measured, never estimated: `measuredReductionGbDay` is
  dropped bytes ÷ accumulated **Active** days, and is `null` (not assessed)
  until one full Active day — time Simulating/Disabled/Expired never
  inflates the rate. Editing conditions/dataSource resets counters and
  bumps `conditionVersion`, so past drops are never attributed to a new
  condition. Last filtered/simulated samples (bounded metadata) are kept.
- Preview (`POST /api/event-filters/preview`) honors dataSource scoping
  exactly like ingest and reports `scanned/totalStored/truncated`,
  would-filter count/bytes/percent, per-condition matches, protected
  matches, and the caveat that already-dropped events are not stored.
  `limit` (1–50000) and `sinceHours` (1–8760) are validated.
- Caps stated in responses: 200 filters per instance; duplicate enabled
  condition+dataSource is `409`. Delete of a missing/cross-tenant filter
  is `404` and successful deletes are audited.
