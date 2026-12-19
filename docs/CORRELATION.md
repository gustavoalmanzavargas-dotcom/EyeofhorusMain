# Alert correlation — incident graph, attack stories, clusters (7D-C, scale 8B)

Deterministic correlation over stored alerts, shared by the incident
graph and attack-discovery stories so they can never disagree. Two
alerts link only when they share a concrete entity (host, user,
source/destination IP, domain, file hash, IOC indicator, or case)
**and** occur within the correlation window. A shared MITRE technique
or killchain-ordered tactic progression only strengthens an existing
entity link; technique alone never creates one. Every edge carries a
score and human-readable reasons. This is deterministic correlation,
not ML/AI, and it does not attribute activity to any threat actor
(`threatActor: "Unknown (not attributed)"`).

## Scale (Phase 8B)

- Consideration: most recent **5,000 alerts by default** (was 500),
  up to **20,000** via `limit`; `offset` pages into older alerts.
  Responses state `totalAlerts`, `consideredAlerts`, `truncated`,
  `nextOffset` — truncation is never silent.
- Algorithm: an entity index (one bucket per host/user/IP/domain/
  hash/IOC/case) with consecutive-in-time chaining inside each bucket,
  rarity-weighted scoring, union-find components, and one-pass edge
  bucketing. Work grows with alerts x entities-per-alert, never with
  alert pairs. Responses report measured `computeMs`,
  `entityBuckets`, and `candidatePairs`.
- Rendering paginates independently of consideration: graph clusters
  page with `clusterLimit`/`clusterOffset` (default 50), alert nodes
  cap at `nodeLimit` (default 500) plus the 25 most recent singletons
  (`nodesTruncated` stated); stories page with
  `storyLimit`/`storyOffset` (default 100, `X-Total-Count` header)
  and cap rendered stages at 500 (`totalStages`/`stagesTruncated`
  stated, full `alertIds` always present).
- Verified live with 5,000 seeded alerts (100 groups x 50) in
  `scripts/oracle-correlation-scale-e2e.mjs`: default recompute
  considers 5,000, finds the seeded clusters, and reports its measured
  `computeMs` (see the phase 8B queue/audit entries for the number).

## Persisted incident clusters + stable IDs (Phase 8B)

Clusters register in a tenant-scoped, database-backed registry
(`correlationClusters`, cap 2,000 per instance). A cluster's ID is a
deterministic fingerprint of its exact membership
(`cluster-<sha256[:12]>`); on recompute, a cluster overlapping a
registered one (largest overlap wins) **keeps the registered ID** even
as membership grows or shrinks, and the attack story keeps its
original `HD-…` story ID. When two registered clusters merge into
one, the largest-overlap ID survives and the absorbed record is
marked `status: "merged"`, `mergedInto: <surviving id>`. Registry
records carry `alertIds`, `alertCount`, `windowHours`, `firstSeenAt`,
`lastSeenAt`, `lastComputedAt`, `storyId`, and `recomputes`, and
survive restarts.

## Endpoints (authenticated; tenant-scoped; viewer may read)

| Endpoint | Purpose |
|---|---|
| `GET /api/incident-graph?windowHours=&limit=&offset=&minLevel=&clusterLimit=&clusterOffset=&nodeLimit=` | Graph nodes/edges + paginated clusters with stable IDs |
| `GET /api/attack-discovery?windowHours=&limit=&offset=&minLevel=&storyLimit=&storyOffset=` | Attack stories (stable story + cluster IDs) |
| `POST /api/attack-discovery/:id/contain` | Contain by story ID or cluster ID (case + acknowledge; isolation honestly not performed) |
| `GET /api/correlation/clusters?q=&status=&limit=&offset=` (+ correlation params) | Recompute + list/search the persisted cluster registry |
| `GET /api/correlation/clusters/:id` | One persisted cluster (by cluster ID or story ID); out-of-scope is 404 |
| `POST /api/correlation/recompute {windowHours,limit,offset,minLevel}` | Recompute + register; returns timing/buckets/pairs/clusters (operator+) |

Invalid parameters are `400`, never silently reinterpreted
(`windowHours` 1–720, `limit` 1–20000, `offset` 0–100000,
`minLevel` 0–15, `clusterLimit` 1–500, `nodeLimit` 1–5000,
`storyLimit` 1–500).

## Limits

- Deterministic entity correlation, not ML; no attribution, no root
  cause. A ubiquitous entity (one busy host) is rarity-discounted and
  can be too weak to link alone (score floor 15).
- Consideration is a most-recent window: alerts beyond `limit` (or
  outside the time window) do not link until paged in with `offset` /
  a wider `windowHours`. Clusters spanning a page boundary appear as
  separate clusters per page; the registry overlap matching keeps IDs
  stable when the full set is recomputed.
- Older alerts ingested before entity fields existed may lack
  dstip/domain/hash and link only on what they carry.
