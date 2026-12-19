# Client portal & SOC operations (Phase 4E)

Console view: **Client Portal & SOC Ops** (Horus Suite group). Server module:
`server/clientSoc.ts`. Everything below is tenant-scoped server-side: a
client user only ever sees records whose `instanceId` is in their assigned
instances (admins may select one instance or all). E2E proof:
`npm run build && node scripts/client-soc-test.mjs` (57 checks, incl.
client-A-cannot-see-client-B across every surface below + restart
persistence).

## Client self-service

- **Portal summary** (`GET /api/client/portal`): endpoint/alert/case/
  vulnerability counts, recent alerts, open cases with SLA state, and
  license usage computed **only from the caller's instance(s)**. Suite
  usage (`/api/suites/usage`, `/api/suites/license`, billing export) is
  scoped the same way — agents and MDM devices from other clients are
  never counted — and the license view redacts assignment history/notes
  for non-admins. A stale stored instance selection in the header is
  reset when the signed-in user cannot access it.
- **Users & invites** (`/api/client/users`, `/api/client/invites`):
  client operators see/manage non-admin users in their own instance
  (role operator/viewer, disable/enable; granting admin and touching
  multi-instance or admin accounts stays administrator-only). Invites
  are single-use, expiring, hash-stored tokens shown once; acceptance
  (`POST /api/client/invites/accept`, or the login screen's Accept
  Invite tab / `?invite=` link) creates a real login confined to the
  invited instance. Email delivery is attempted over the configured
  SMTP integration and reported honestly (`configured: false` when
  SMTP is not set up — the invite link is then shared manually). If
  `ALLOWED_USER_EMAILS` is set and excludes the invitee, creation
  returns a warning.
- **Reports** (`/api/additions/reports*`): client users list and
  download (PDF/HTML/MD/JSON/CSV) reports for their own instance —
  including read-only viewers; generation/schedules stay operator/admin.
- **Support tickets** (`/api/support/tickets*`, Horus Support
  connection-ready API): create/comment/status/sync from the portal.
  When Horus Support is not configured (URL/API key unset), tickets are
  stored locally with a visible `not_configured`/`queued` sync status
  and the missing settings are named — never shown as delivered.

## SOC operations depth

- **Shift handover** (`/api/soc/handover`): summary + open/watch items
  with a queue snapshot computed from real data at handover time
  (open/breached cases, open/critical/unassigned alerts); incoming
  analysts acknowledge.
- **Case templates** (`/api/soc/case-templates`): four built-in
  definitions (malware, credential attack, ransomware, phishing) plus
  operator-created per-instance templates. Instantiating creates a real
  case with `{{host}}`/`{{user}}`/`{{subject}}` substitution and a
  checklist that analysts tick off on the case
  (`POST /api/soc/cases/:id/checklist/:index`).
- **Evidence** (`/api/soc/cases/:id/evidence`,
  `/api/soc/evidence/:id/download`): upload (base64, max 1 MB/file,
  stored in the database), SHA-256 recorded at upload and re-verified
  on download (mismatch refuses the download), attachment written to
  the case audit trail. Deletes are admin-only.
- **SLA escalation automation** (`/api/soc/sla-policy`,
  `POST /api/soc/sla/run`, background sweep every 5 min by default,
  `SLA_ESCALATION_INTERVAL_MS`): per-instance policy (enabled, at-risk
  window, escalation owner, priority bump on breach, dispatch toggle).
  At-risk and breached stages each fire once per case/alert:
  reassignment, case priority bump on breach, note + audit trail, and
  dispatch through the real alert channels with deliveries recorded —
  including honest "no channel configured" results.
- **Workload/queue metrics** (`GET /api/soc/workload`): per-analyst
  open/critical/breached load and average acknowledgement time, plus
  queue totals and oldest open item — computed from stored
  alerts/cases in scope; averages cover alerts with recorded ack
  timestamps only.
- **MITRE ATT&CK coverage** (`GET /api/soc/mitre-coverage`): generated
  from the actual built-in rule library, rules installed in the
  caller's instance, and techniques observed on stored alerts. All 14
  enterprise tactics are shown; tactics with no library/installed rule
  (e.g. Resource Development) are explicit gaps, library rules not yet
  installed are labelled as such, and no percentage of the full ATT&CK
  matrix is claimed.

## Honest limits

- Evidence is database-stored and capped at 1 MB/file; it is not a
  forensic vault (no WORM/object-lock, no malware scanning of uploads).
- SLA escalation dispatch uses the existing alert channels; with none
  configured it records in-console only and says so.
- MITRE coverage reflects the starter rule library + installed rules,
  not a full Sigma/Wazuh ruleset or an ATT&CK evaluation.
- Client "admin" is the operator role confined to the client's
  instance(s); the global administrator role remains Cyverax-only
  unless an administrator explicitly grants it.
