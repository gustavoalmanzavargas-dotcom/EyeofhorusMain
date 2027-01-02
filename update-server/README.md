# Cyverax Horus Shield Update Server

The **separate** update-framework server for Cyverax Horus Shield agents (by design it
does not run inside the console instance). Agents poll this server for
Ed25519-signed update manifests, verify the signature against the public key
pinned via the console, verify the artifact SHA-256, then apply — keeping the
previous build for local rollback. Zero dependencies, Node ≥ 18.

What it does:

- **Signed manifest publishing** — Ed25519 over the canonical bytes
  `{version, channel, url, sha256, releasedAt}` (+ `rollback: true` for a
  signed rollback). Versions are immutable: republishing a version with a
  different artifact hash is refused (409).
- **Offline signing (recommended)** — `cli.mjs keygen` + `cli.mjs publish
  --key …` signs on your machine; the server holds only the public key and
  verifies before accepting. A wrong-key publish is refused. Alternatively
  the server can hold the private key and sign on publish (first boot with
  no keys auto-generates a keypair into the data dir, 0600) — convenient,
  but then server compromise = signing compromise.
- **Staged rollout rings** — per-release percentage (deterministic
  `sha256(agentId:version)` bucket, same as the console) plus tenant
  allowlist / exclude list. Agents outside the ring get `204` and wait.
- **Health-gated halt** — agents report outcomes to `POST /report`; when a
  release's failure rate (`refused`/`failed` reports) exceeds its threshold
  after a minimum number of reports, the rollout auto-halts (manifest stops
  being offered) until an admin resumes it. Manual halt/resume too.
- **Rollback, two ways** — republish an older artifact as a *signed*
  rollback manifest (`publish --rollback`); agents apply it and report
  `rolled-back`. An unsigned downgrade can never be forced: older
  non-rollback manifests are not applied, and the rollback flag is inside
  the signed bytes (older agents fail verification — fail-closed). Agents
  also keep a local backup build (`rollback-update` CLI / console command).
- **Admin API + minimal UI** (`/admin`, EN/ES) + CLI. Admin API requires
  `UPDATE_ADMIN_TOKEN`; without it the admin API is disabled (503).
- **Optional agent token** — set `UPDATE_AGENT_TOKEN` and agents must send
  `x-update-token` (agent config `updateToken` / `EOH_UPDATE_TOKEN`).
  Rollout targeting uses self-reported agent/tenant ids, so treat rings as
  availability control, not access control; the signature is the integrity
  anchor either way.

## Run it

Docker (recommended for deployment):

```sh
cd update-server
UPDATE_ADMIN_TOKEN=$(openssl rand -hex 32) docker compose up -d --build
curl http://127.0.0.1:8919/health
```

Or plain Node:

```sh
cd update-server && ./run.sh        # generates + stores an admin token
# or: UPDATE_ADMIN_TOKEN=... node server.mjs
```

Put it behind HTTPS (reverse proxy / NovaCloud ingress) before exposing it
beyond a trusted network — manifests are signed, but the admin token and
agent token travel as bearer headers.

## Publish an update (offline signing)

```sh
node cli.mjs keygen --out-dir ~/.eyeofhorus-update-keys   # once; keep private key offline
# start the server with UPDATE_SIGNING_PUBLIC_KEY_PEM=<public key PEM>
export UPDATE_SERVER_URL=https://updates.example.com UPDATE_ADMIN_TOKEN=...
node cli.mjs publish --file ../agent/eyeofhorus-agent.mjs --version 1.1.0 \
  --key ~/.eyeofhorus-update-keys/update-signing-private-key.pem \
  --rollout 10 --notes "canary ring"
node cli.mjs rollout stable@1.1.0 --percent 50     # widen the ring
node cli.mjs status                                 # reports, failures, audit
node cli.mjs halt stable@1.1.0 --reason "bad build" # stop offering it
node cli.mjs publish --file agent-1.0.0.mjs --version 1.0.0 --rollback \
  --key ~/.eyeofhorus-update-keys/update-signing-private-key.pem
```

Rings: `--rollout <pct>` and/or `--tenants tenant-a,tenant-b`
(`--exclude-tenants` to hold specific tenants back). Health gate defaults:
auto-halt when failure rate > 20% after ≥ 5 reports
(`--failure-threshold`, `--min-reports`).

## Connect the console + agents

1. Console: set `UPDATE_SERVER_URL`, `UPDATE_SIGNING_PUBLIC_KEY_PEM`
   (the public key from keygen / `GET /public-key`), channel, target
   version and rollout % — env or `PUT /api/agent-updates/config`.
   Agents receive the URL + pinned key on heartbeat.
2. Agents poll `GET /manifest?channel&currentVersion&agentId&instanceId`,
   download `GET /artifacts/<channel>/<version>/eyeofhorus-agent.mjs`,
   verify, apply, and report to both the console and `POST /report` here.
   `POST /checkin` records agent version/tenant/last-seen.

## API

| Route | Auth | Purpose |
|---|---|---|
| `GET /health` | — | status, channel currents, mode flags |
| `GET /public-key` | — | Ed25519 public key PEM to pin |
| `GET /manifest?…` | agent token* | signed manifest or `204` (not targeted / current / halted) |
| `GET /artifacts/<channel>/<version>/eyeofhorus-agent.mjs` | agent token* | artifact bytes (server re-verifies SHA-256 before serving) |
| `POST /report`, `POST /checkin` | agent token* | outcome reports (health gate) / agent check-in |
| `GET/POST /admin/releases` | admin | list / publish (base64 artifact, optional pre-signed) |
| `POST /admin/releases/<channel@version>/rollout\|halt\|resume\|activate\|rollback` | admin | ring + lifecycle control |
| `GET /admin` | — (token entered in UI) | minimal EN/ES admin UI |

\* only when `UPDATE_AGENT_TOKEN` is set.

State is a JSON file + artifact files under `UPDATE_DATA_DIR` (default
`./data`, Docker volume `/data`) — back that directory up; it is the whole
server. Single-instance by design; put a CDN/reverse proxy in front for
artifact fan-out if the fleet grows.

## Test

```sh
node test/e2e.mjs   # 32 checks: keygen→publish→agent apply/report,
                    # tamper refusal, rings, auto-halt, rollback, auth
```

Honest limits: no HSM/KMS signing, no per-agent credentials (shared agent
token), no delta updates, artifact is the single-file agent build, and
deployment (hosting/TLS/domain) is an operator decision — this is the
server, ready to deploy, not a hosted service.
