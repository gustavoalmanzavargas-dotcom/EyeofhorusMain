# Phase 41 — agent bounds, DB timeout parity, limit/password caps (v0.41.0)

Design unchanged; no UI change. Closes the post-phase-40 audit backlog.

## The gaps

- **Agent child processes** (`agent/eyeofhorus-agent.mjs`): several
  `spawnSync` probes (`ioreg`, `reg query`, `sw_vers`, `which`/`where`,
  `id`) had no timeout and no `maxBuffer`, and the rest had a timeout
  but unbounded output. A hung or spewing probe could wedge the daemon
  (synchronous call) or balloon its memory.
- **Database timeout parity** (`server/db/config.ts`,
  `server/db/index.ts`): phase 40 bounded PostgreSQL (and SQL Server)
  connect/query/statement waits. MySQL/MariaDB had connect only;
  SQLite had nothing.
- **Negative-limit cap bypass**: `GET /api/neural/actions?limit=-1`
  passed `Math.min(1000, -1)` untouched and `slice(0, -1)` returned
  all-but-one actions — the 1,000 cap was bypassable with a negative
  number. The audit-log limit had the same shape (saved only by a
  second clamp downstream).
- **Unbounded local-file reads**: `fs.readFileSync` buffered whole
  local files with no bound across the console (TLS cert/key, CA
  registry/keypairs, LDAP CA, integrity manifest + bundle files,
  content packs, compliance host files + doc download, agent-bundle
  serving, backup key/read-back, legacy JSON state, archive manifest)
  and the agent (config/state, hosts file, dnsmasq log, canary/ELF/
  entropy targets, update backup/copy/hash). A substituted or simply
  huge file could OOM the console or endpoint agent.
- **Password length**: passwords were unbounded (only the JSON body
  limit applied), so an unauthenticated login attempt could force
  argon2 to hash a multi-megabyte "password" on every attempt.

## The fix

- Agent: every `spawnSync` now carries an explicit `timeout` and
  `maxBuffer` (probe-appropriate: 5–30 s, 64 KiB–4 MiB).
- MySQL/MariaDB: keep-alive plus per-pooled-connection session limits
  — `innodb_lock_wait_timeout` from `DB_STATEMENT_TIMEOUT_MS`,
  `max_execution_time` (MySQL 8) / `max_statement_time` (MariaDB)
  from `DB_QUERY_TIMEOUT_MS`; the flavor-unknown variable errors and
  is ignored. SQLite: `PRAGMA busy_timeout` from
  `DB_CONNECT_TIMEOUT_MS`, capped at 5 s because better-sqlite3 is
  synchronous (a busy wait blocks the console process; 5 s is the
  driver default). SQLite has no statement-timeout/interrupt API in
  better-sqlite3 — stated, not faked. 0 still disables the
  query/statement bounds as an explicit operator choice.
- `clampLimit(value, def, max)` in `server/security.ts` clamps into
  [1, max] (non-numeric/0 → default); wired into the neural-actions
  and audit-log limits.
- `readFileCappedSync(file, maxBytes)` (console + agent): descriptor
  read of at most cap+1 bytes, honest refusal past the cap (stat size
  alone lies for `/proc` and growing files). Caps are per-file-class
  (certs/keys/CA 1 MiB, packs 16 MiB, registry 16 MiB, integrity
  files 64 MiB, legacy state 64 MiB, backup read-back exact recorded
  size, agent config/state 1/16 MiB, hosts 16 MiB). Compliance doc
  download and agent-bundle serving now stream with a size cap
  instead of buffering. The archive manifest is scanned in bounded
  chunks with exact counts. On the agent, hashing/copying is chunked
  (canary/native-sidecar/update backup), entropy/maps/cmdline probes
  read only the head they use, and the dnsmasq log parses at most its
  last 16 MiB.
- Passwords capped at 1,024 characters (matching the LDAP bind cap):
  setup/register/user-create/user-update/change-password/invite-accept
  return an honest 400; `createAuthUser`/`setAuthUserPassword(ById)`
  refuse; login refuses before argon2 sees the oversize input (dummy
  hash keeps timing non-enumerating); an oversize `ADMIN_PASSWORD`
  refuses to seed with a clear log line. **Existing passwords longer
  than 1,024 characters can no longer sign in and must be reset by an
  admin.**

## Honest limits (unchanged)

Windows/macOS installers/agents are unsigned/un-notarized and still
need real-machine test runs; the own CA is internal trust only (no
SmartScreen/Gatekeeper); integrations/SAML remain not-configured
until their URLs/keys/IdP are provided. MySQL session limits are
unit-proven (statement construction) but not live-tested against a
real MySQL/MariaDB server in this phase; SQLite busy_timeout is
live-proven via PRAGMA read-back. Linux self-hosted / Linux
endpoints only for production claims.

## Tests

`npm run test:phase41` (`scripts/phase41-agent-db-caps-e2e.mjs`):
static guards (every agent `spawnSync` bounded, no unbounded
`readFileSync` left in console/agent source); unit child
(`readFileCappedSync` exact/over, `clampLimit` negative/zero/over,
MySQL session statements + env/0 handling, SQLite busy_timeout
clamp + live PRAGMA, password cap validators); booted console
(oversize login refused 401 generically, normal login intact,
oversize change-password/user-create 400, negative neural-actions
limit clamped to 1, agent bundle streams intact).
Plus `test:security`, `test:phase40`, `test:phase39` equivalents run
before release.
