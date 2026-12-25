# Phase 40 — caps + database timeouts (v0.40.0)

Design unchanged; no UI change. Closes sandbox-fixable production
gaps from the post-phase-39 audit backlog.

## The gaps

- **Evidence ZIP writer** (`server/zip.ts`): classic ZIP with no caps.
  Entry count and name length are UInt16 fields, sizes/offsets UInt32;
  past those `writeUInt*` threw a raw RangeError mid-build, and there
  was no entry/size/total bound at all.
- **Gunzip** (`server/siem/scaleDepth.ts`, `server/backup.ts`): the
  cold-archive read-back decompressed with no `maxOutputLength` (a
  substituted S3 object could gzip-bomb the console); backup parsing
  allowed a flat 1 GiB expansion regardless of file size.
- **StateStore fingerprint** (`server/db/stateStore.ts`): change
  detection stopped two levels down, so a mutation deeper than that
  inside an already-persisted record — or any field other than
  id/status/completedAt/y/at inside a KV array element — was silently
  not persisted until some other field changed.
- **PostgreSQL waits** (`server/db/config.ts`, `server/db/index.ts`):
  no connect, query, statement, idle-in-transaction, pool-idle or
  pool-acquire timeout anywhere; a hung database could wedge requests
  and the persist queue indefinitely.
- **Base64 imports**: evidence upload, neural file scoring/import and
  email-archive parts decoded the full buffer first and checked the
  size second (the neural plain-`content` path had no cap at all).
- **S3 backup read-back** (`server/backup.ts`): buffered
  `res.arrayBuffer()` behind only a Content-Length check, so a
  chunked or gzip-expanding endpoint could stream unbounded into
  memory. The local backup file was likewise read whole before its
  size/hash were checked.

## The fix

- ZIP: 4,096 entries, 1,024-byte names, 128 MiB per entry, 256 MiB
  total, classic-ZIP offset guard — checked before headers are
  written; the evidence endpoint returns an honest 413.
- Gunzip: cold-archive read-back bounded to the exact plaintext
  length uploaded (and the object GET to the exact gzip length);
  backup decompression bounded by 100:1 ratio with a 32 MiB floor
  and the existing 1 GiB absolute cap.
- StateStore: recursive fingerprint (primitives by value at every
  level, depth 6, 8,192-entry budget per record); records too
  deep/large to fingerprint are re-serialized and hash-compared every
  persist — slower for that record, never wrong. KV array elements
  hash every primitive field; past depth 6 the hash decides.
- PostgreSQL: connect 10 s, query 120 s, statement 120 s,
  idle-in-transaction 300 s, pool acquire 30 s, pool idle 60 s —
  all tunable (`DB_CONNECT_TIMEOUT_MS`, `DB_QUERY_TIMEOUT_MS`,
  `DB_STATEMENT_TIMEOUT_MS`, `DB_IDLE_TX_TIMEOUT_MS`,
  `DB_POOL_ACQUIRE_TIMEOUT_MS`, `DB_POOL_IDLE_TIMEOUT_MS`; 0 disables
  the query/statement/idle-tx bounds). SQL Server/MySQL get connect
  (and request) timeouts too.
- Base64: `decodeBase64Capped` refuses from the encoded length
  before allocating; wired into evidence upload/download, neural
  file decode, and archive message parts (25 MB, matching the
  upload cap).
- S3 backup: every response stream-capped while receiving; object
  GETs capped at the exact recorded backup size, PUT/DELETE/probe
  replies at 1 MiB / 64 KiB. A local backup file whose size differs
  from the record is refused from `stat`, unread.

## Honest limits (unchanged)

Windows/macOS installers/agents are unsigned/un-notarized and still
need real-machine test runs; the own CA is internal trust only (no
SmartScreen/Gatekeeper); integrations/SAML remain not-configured
until their URLs/keys/IdP are provided. Linux self-hosted / Linux
endpoints only for production claims.

## Tests

`npm run test:phase40` (`scripts/phase40-caps-timeouts-e2e.mjs`):
static guards; unit child (ZIP caps, base64 cap, PostgreSQL timeout
wiring + env override, deep record/array/KV mutations persist and
reload); booted console (oversize evidence 413 pre-decode, small
evidence accepted, neural scoring intact, ballooning chunked S3
read-back fails offsite honestly while the local backup completes).
Plus `test:security`, `test:phase39`, `test:phase38`,
`test:phase17-backup` equivalents run before release.
