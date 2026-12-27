# Phase 48 — 2-month free trial, then paid (v0.48.0)

Design unchanged. No fake data.

Gustavo's pitch offer: "try this for free for 2 months, then tell me
what you're thinking" — then paid per-endpoint. There is still no
permanent free tier and no 15-device lock in Horus (NexusRMM only).

- A trial is a signed license of kind `trial`
  (`server/masterLicensing.ts`): exactly **2 calendar months** from
  its start (UTC, day clamped to the target month's last day —
  Jan 31 → Mar 31, Dec 31 → Feb 28), a master-set endpoint count
  (default 10, or the suite's included count), overage always
  refused, $0.
- Master creates it in one step: `POST /api/master/trials`
  `{clientName | instanceId, deviceLimit?, suiteId?, startsAt?}` —
  creates the client workspace under its business name when needed.
  `startsAt` is master-only backdating (audited); future starts are
  refused. The master (`default`) workspace cannot trial, and a
  client with an active paid license cannot trial.
- **One trial per client ever.** Re-trial → 409, including after
  conversion. The only extension is master-only and explicit:
  `POST /api/master/trials/:id/extend {months, reason}` (reason
  required), capped at **+1 calendar month total**, re-signed and
  audited — a trial cannot run indefinitely.
- Trial status is visible to master and client everywhere license
  status already shows (usage API, `license-status`,
  `GET /api/master/clients/:id/trial`, Suites license view):
  active/expired/converted, start, expiry date, days remaining,
  endpoint count, and a plain message. During the trial enrollment
  and client self-install work within the trial endpoint count;
  binding-token TTL is capped at the trial end.
- **At expiry the service stops unless converted to paid:** new and
  re-enrollment, agent heartbeat/telemetry, agent-download minting,
  API-key ingest, client login and client console access are
  refused with a clear conversion message (trial status reads stay
  open so the client sees why). Workspace, endpoints and data are
  preserved untouched. Paid-license expiry is unchanged (existing
  devices keep working) — only trial expiry stops the service.
  The master is never blocked.
- Conversion is seamless: `POST /api/master/trials/:id/convert
  {deviceLimit?, suiteId?, termMonths?, overagePolicy?}` issues the
  paid per-endpoint license in place — same workspace, same
  endpoints (agents re-pointed at the paid license), same data —
  during the trial or after expiry. Issuing a paid license directly
  also marks the trial converted.
- Audit: `trial_created`, `trial_expired` (once, lazy + hourly
  sweep), `trial_extended`, `trial_converted` in the master audit
  and license history.
- Verified: `scripts/phase48-trial-e2e.mjs` (42 checks, booted
  server): calendar-month math incl. clamping, workspace+license
  creation, client visibility/confinement, enrollment within/beyond
  trial count, extension cap, expired-trial blocks (login, console,
  enrollment, download) with data preserved, conversion from both
  active and expired trials, audit trail.
- Limits unchanged: Windows/macOS unsigned and untested on real
  hardware, own CA is internal trust only (not SmartScreen/
  Gatekeeper), integration keys/IdP/APNs/FCM/signing pending,
  mobile untested on real devices, not full production. Desktop
  agent+tray separate from mobile; Android/iPhone shells reuse the
  mobile web build. Trial expiry enforcement is server-side on the
  master instance; an agent already installed keeps its local
  protection but stops reporting until conversion.
