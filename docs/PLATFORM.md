# Platform depth (phase 6): billing, federation, audit export, HA

## Billing / payment abstraction

Invoices are real local records generated from **measured** suite usage
(`POST /api/billing/invoices`, admin): draft -> finalize (`open`, due date)
-> `paid` / `past_due` (automatic when overdue) / `void` / `uncollectible`.
One invoice per period per deployment unless `allowDuplicate:true`.
`GET /api/billing/invoices/:id/pdf` returns a real PDF invoice.

- **No keys configured** (`STRIPE_SECRET_KEY` unset): `paymentProcessing:
  not_configured`. Collect payment externally and `mark-paid`, or use the
  billing export. Nothing pretends a payment happened.
- **Stripe configured**: `POST /api/billing/invoices/:id/stripe-sync`
  creates/reuses the Stripe customer, adds invoice items (amounts in cents,
  idempotency keys per invoice), creates + finalizes a `send_invoice`
  invoice with `metadata[eyeofhorus_invoice_id]`, and sends it when a
  customer email is present. The hosted invoice URL is stored on the local
  invoice. `STRIPE_API_BASE` can point at a mock/proxy for verification;
  production default is `https://api.stripe.com`.
- **Webhooks**: `POST /api/billing/stripe/webhook` verifies the
  `Stripe-Signature` HMAC against the raw body with `STRIPE_WEBHOOK_SECRET`
  (300 s tolerance), is idempotent per event id, and reconciles
  `invoice.paid` / `payment_failed` / `voided` / `marked_uncollectible` /
  `finalized` onto the local invoice. Without the secret it returns 501.
- **Dunning**: stages at due date, +3d, +7d, +14d (grace ended), +30d
  (suspension *recommended*). `POST /api/billing/dunning/run` (admin) and a
  6-hour timer record each stage once and optionally POST
  `{type:"billing.dunning", stage, invoice}` to
  `BILLING_DUNNING_WEBHOOK_URL`. Dunning **never auto-suspends** a tenant;
  that is an operator decision.

Needs Gustavo: a Stripe account + `STRIPE_SECRET_KEY` /
`STRIPE_WEBHOOK_SECRET` (test keys first), tax treatment, and the dunning
destination (email/webhook) before live collection.

## Multi-instance federation (master -> child)

A master instance aggregates **aggregate-only** summaries from child
Cyverax Horus Shield instances (agents/alerts/cases/compliance readiness/suite
usage). No tenant records leave a child.

1. On the child (admin): `PUT /api/federation/identity`
   `{childId, secret}` (secret >= 24 chars; only its SHA-256 hash is stored).
   Alternatively set `FEDERATION_CHILD_ID` + `FEDERATION_CHILD_SECRET`.
2. On the master (admin): `POST /api/federation/children`
   `{name, childId, baseUrl, secret}`. `baseUrl` must be https unless
   `allowInsecureHttp:true` is passed explicitly for a LAN child; metadata
   endpoints and credentialed URLs are refused. The secret is stored
   AES-256-GCM-encrypted (key from `FEDERATION_ENCRYPTION_KEY`, else
   `JWT_SECRET`) and never returned by the API.
3. The master polls `GET /api/federation/summary` on the child with an
   HMAC-SHA256 signature over `childId.timestamp.nonce.GET./api/federation/summary`
   (key = SHA-256 of the secret, so the child verifies from its stored
   hash). Timestamps must be within 300 s; nonces are single-use.
4. `GET /api/federation/dashboard` (admin) polls every enabled child and
   returns per-child status plus totals. Only children whose latest
   summary was **accepted** are counted; others are excluded and totals
   are flagged `partial:true`. A child's last accepted summary is shown
   marked `stale`. `?cached=1` skips polling and reports the last real
   poll outcome (an old summary alone never counts as reporting).

### Child health state machine + sync conflicts (phase 16C)

Every child carries a persisted health state earned only from real polls
(`GET /api/federation/health`, admin, returns states + thresholds):

- `unknown` — never polled (or health tracking just started).
- `healthy` — last poll returned a clean, accepted summary.
- `degraded` — reachable but not cleanly syncing: HTTP/auth error,
  rejected/conflicting summary, slow peer (`FEDERATION_SLOW_POLL_MS`,
  default 3000), version regression, a healthy verdict gone stale
  (`FEDERATION_STALE_AFTER_MS`, default 15 min), or the first clean poll
  after an outage (recovery hysteresis: two consecutive clean polls are
  required to leave `unreachable`).
- `unreachable` — repeated **transport** failures only
  (`FEDERATION_UNREACHABLE_AFTER`, default 3). A peer that answers with
  an HTTP error is degraded, never unreachable.
- `disabled` — operator-disabled; not polled, excluded from totals.

Summaries are validated before they may replace the last accepted one.
Fatal sync conflicts reject the summary (last accepted data is kept and
marked stale): `identity_mismatch`, `instance_changed` (a different
`instanceId` behind the same URL), `duplicate_summary`,
`stale_summary` (out-of-order/replayed), `clock_skew` (>5 min future),
`malformed_summary`, `inconsistent_summary` (e.g. active > total),
`auth_rejected`, `peer_http_error`. Warnings accept the summary but
degrade health: `version_regression`, `slow_peer`. Summaries now carry
`summaryId` + `instanceId` so duplicates and instance swaps are
detectable; older children without them are checked by `generatedAt`.

Operator handling: `GET /api/federation/conflicts` lists conflicts;
`POST /api/federation/children/:id/conflicts/ack` acknowledges them
(awareness only — health improves only on a clean poll);
`PATCH /api/federation/children/:id` fixes name/childId/baseUrl/secret,
enables/disables, or `resetIdentity:true` after an intentional instance
swap, then re-polls. Registering the same `baseUrl` twice is refused
(`409 duplicate_peer`) because it would double-count federation totals.

## Audit-log export & forwarding

- `GET /api/audit-log/export?format=cef|syslog|jsonl&limit=N` (admin):
  CEF:0 lines, RFC 5424 syslog lines, or JSON lines from the real audit log.
- Forwarding (admin): `PUT /api/audit-log/forwarding`
  `{enabled, host, port, protocol: udp|tcp, format: cef|syslog, facility}`,
  `POST /api/audit-log/forwarding/test` sends one test line (UDP has no
  delivery acknowledgment — confirm on the collector). Once enabled, every
  new audit entry is forwarded fire-and-forget; sent/failed counters and
  the last error are persisted. Forwarding failures never break auditing.

## Compliance evidence & framework depth

- `GET /api/compliance/evidence.zip` (admin): ZIP with `scan.json`,
  `gap-register.csv`, `attestations.json`, `freshness.json`,
  `cross-mapping.json`, `README.txt`, and `manifest.json` (SHA-256 per
  file). 409 until a scan exists.
- `GET /api/compliance/frameworks/:id/depth`: family/domain rollup (CMMC
  domains, PCI DSS Requirements 1-12), mapped-control pass rate
  (explicitly **not** an official SPRS score or QSA result), and a POA&M
  list for FAIL / NOT ASSESSED checks and unattested manual controls with
  severity-based target dates.

## Penetration-testing safe-check depth

In addition to the existing DNS/TCP/banner/TLS/header checks, authorized
scope runs now also check (read-only, in-scope targets only): SPF presence
and `+all`, DMARC presence and `p=none`, CAA records, TLS certificates
expiring within 30 days, cleartext HTTP -> HTTPS redirect, and session
cookie `HttpOnly`/`SameSite` flags from a single `GET /`. Still no
exploitation, brute force, or payloads.

## HA / read replica

See [HA.md](HA.md). `GET /api/platform/ha-status` (admin) reports the
primary DB and whether `DATABASE_REPLICA_URL` is configured;
`?probe=1` live-probes a PostgreSQL replica (`pg_is_in_recovery`, replay
lag). Writes always go to the primary. The response includes the
phase-16C `readiness` failover verdict (see HA.md): an honest readiness
assessment only — `automaticFailover` is always `false`, because
Cyverax Horus Shield has no built-in automatic failover.
