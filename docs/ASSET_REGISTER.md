# Asset Register (Phase 12)

One tenant-scoped register unified **live** from the sources the console
already holds — enrolled agents (plus identity signals from their reported
inventory), MDM devices, and shadow-IT discovered assets — plus operator
manual / CSV-imported records. Agent/MDM/shadow rows are read from their
owning stores on every request; this module persists only manual/imported
records, operator profile overrides, and the per-tenant stale threshold,
so the register cannot drift from source truth. The UI lives in the
existing Agents / HORUS ASSETS view (EN/ES).

## Dedupe

Records in the same tenant merge when they share an identity signal:

- **Strong (high confidence):** serial, machineId, MAC. Placeholder
  serials (`UNKNOWN`, `To be filled by O.E.M.`, …) and null/broadcast MACs
  never merge.
- **Medium:** non-generic hostname, or IP **only** when at least one side
  is a discovered/imported record (shadow-IT or manual/CSV). Two managed
  devices behind one NAT address never merge on IP alone, and profile
  overrides are never keyed by IP.
- Merges never cross tenants. Every entry reports `dedupeSignals` and
  `dedupeConfidence`; verify medium-confidence merges before acting.

## Profiles, lifecycle, stale

Each entry carries `owner`, `criticality`
(`critical|high|medium|low|unknown`), `tags`, `lifecycleStatus`
(`in-service|spare|maintenance|retired|decommissioned|unknown`), and
notes. Values inherit from sources where recorded (MDM owner, exposure
asset-profile criticality, manual/CSV fields); operator edits are stored
as overrides keyed by source refs + strong/hostname signals so they
survive source churn. Unknown stays unknown — nothing is invented.

An entry is **stale** when its newest last-seen across sources is older
than the tenant threshold (default 30 days,
`PUT /api/assets-register/settings`), or it has never been seen and was
first recorded longer ago than the threshold. Retired/decommissioned
entries are not flagged. Manual/CSV `lastSeenAt` is operator-supplied and
labelled as such in `sources[].lastSeenSource`.

## API

- `GET /api/assets-register` — filters: `q`, `source`
  (`agent|mdm|shadow-it|manual|csv-import`), `criticality`,
  `lifecycleStatus`, `owner`, `tag`, `stale=true|false`,
  `staleAfterDays` (per-request override, 0–3650). Returns `assets`,
  `summary`, `limits`.
- `GET /api/assets-register/export.csv` — tenant-scoped CSV (viewer role
  cannot export); spreadsheet formula-injection guarded.
- `POST /api/assets-register` — record a manual asset (printers, network
  gear, spares). It still dedupes against live sources.
- `POST /api/assets-register/import` — `{csv}` text, ≤1 MB / 1000 rows.
  Header aliases are accepted (`hostname`, `serialNumber`, `macAddress`,
  `lifecycle`, …); `name` or `hostname` is required. Rows upsert manual
  records matched within the tenant by identity signals and never modify
  agent/MDM/shadow source records. A CSV `instanceId` cannot write into
  another tenant. Response reports `created/updated/skipped` + per-row
  errors.
- `PUT /api/assets-register/:id` — profile override for any unified
  entry (cross-tenant id = 404).
- `DELETE /api/assets-register/:id` — removes only manual/imported
  records in the entry; live sources are removed in their own modules
  (409 when there is nothing manual to delete).
- `PUT /api/assets-register/settings` — `{staleAfterDays}` per tenant.

Reads require `read:agents` under access policies; writes require
`write:remediation`; viewer is read-only and cannot export.

## Limits

The register creates no new discovery: a host no agent/MDM/shadow scan
ever reported appears only if an operator records or imports it. Shadow-IT
evidence is only as fresh as the last scan. MAC/serial/hostname signals
are self-reported by agents/devices; randomized MACs and cloned images
can split or (for hostname/IP) wrongly join records — confidence is
reported per entry for exactly that reason.

## Tests

`npm run build && npm run test:assets-register` — 51 checks: dedupe
(serial agent+MDM, IP manual+shadow, no agent-vs-agent IP merge, no
cross-tenant merge), profiles + inheritance, stale flagging/threshold/
retired exemption, CSV import upsert + export guard, tenant isolation,
viewer read-only, restart persistence.
