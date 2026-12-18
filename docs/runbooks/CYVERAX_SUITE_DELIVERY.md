# Playbook: Cyverax suite delivery (Business / Enterprise)

What Cyverax sells, what Horus actually delivers today, and how each
service is delivered and verified. Companion docs: `docs/SUITES.md`
(implementation + limits), `docs/runbooks/CLIENT_ONBOARDING.md`,
`docs/runbooks/OPERATIONS_ESCALATION.md`.

## The suites

| | Business | Enterprise |
|---|---|---|
| Price | **$2,500/mo** | **$4,500/mo** |
| Included endpoints | **10** | **50** |
| Extra endpoint | **$75/mo** | **$55/mo** |
| SIEM integration + monitoring | ✓ | ✓ |
| EDR (endpoint protection, detection, response) | ✓ | ✓ |
| MDM | ✓ | ✓ |
| Intense logging | ✓ | ✓ |
| Email archiving | ✓ | ✓ |
| Tier 3 backup | ✓ | ✓ |
| 24/7 support | ✓ | ✓ (remote) |
| Annual penetration testing (external + internal) | — | ✓ |

Endpoint counting is real: enrolled agents (pre-registered but never
connected are listed, not billed) plus enrolled MDM devices. Overage
math is live (`GET /api/suites/usage`); feature gating is enforced
(e.g. penetration testing returns 403 on Business; an expired term
blocks suite features). No payment processing in-product — billing
export (JSON/CSV) feeds invoicing elsewhere. Never quote a feature
as included that the client's suite gates off.

## Service-by-service delivery

### SIEM integration + monitoring
- Ingest: REST with per-source API keys, syslog (source-IP
  firewalled), Wazuh ingest. Events normalize into the HSC dataset;
  decoders/CDB lists/suppression/exceptions apply in the pipeline;
  detection + correlation rules produce alerts; ack/notes/auto-case/
  SLA run the SOC loop.
- Deliver: connect each agreed log source, prove events in Horus
  Search, enable the detection set, agree suppression rules with the
  client (suppressed = retained + searchable + audited, never
  deleted), configure alert channels and test-fire them.
- Verify monthly: ingestion volume per source (a silent source is a
  finding, not a quiet month), rule coverage, open cases vs SLA.

### EDR / endpoint protection
- Agent daemon with heartbeat/offline detection, inventory, command
  channel (scan, quarantine, isolate/release, kill process, block
  IP, live query), ClamAV/freshclam + YARA + hash-IOC scanning,
  signature freshness in console, quarantine vault, tamper lock
  (uninstall only from the console or with a console-issued unlock
  token), ransomware canaries with snapshot rollback, auto-isolate
  on critical detections (policy-controlled).
- Deliver: pilot → EICAR proof → batch rollout (onboarding runbook);
  scan schedule set; signature staleness watched via agent health.
- Honest limits: Linux live-tested; Windows/macOS agents built,
  unsigned, not yet verified on real hardware — say so. Signature/
  YARA/hash detection is not NGAV/exploit/behavioral prevention; do
  not sell it as Cortex-class prevention. Host isolation depends on
  the endpoint firewall tooling; a failed isolate alerts and the
  host is not marked isolated.

### MDM
- Enrollment codes (hash-only storage, expiry/use limits), device
  check-in inventory, policies (passcode, encryption, app lists, OS
  floor), server-side compliance, lock/wipe/locate/retire command
  queue with acknowledgements.
- Honest limit: forced lock/wipe/locate on stock iOS/Android needs
  Apple Business Manager + APNs and Android Enterprise enrollment.
  Until Cyverax completes those programs, delivery is the
  unmanaged-agent path and `GET /api/mdm/status` says so in-product.
  Do not promise forced wipe before the programs exist.

### Intense logging
- Agent telemetry + SIEM ingestion with retention lifecycle settings.
  Agree retention with the client in writing (disk cost is real);
  verify retention is enforced, and that the monthly report shows
  log volume so "intense" is measurable, not a slogan.

### Email archiving
- `.eml`/`mbox` import, journaling webhook, IMAP sync; SHA-256
  dedupe/integrity, full-text search, `.eml`/`mbox`/JSON export,
  retention dates stamped at ingest, legal holds block deletion.
- Deliver: journaling or import running, retention + legal-hold
  process agreed with a named client owner, search/export demoed.
- Limit: raw mail stored in the app database — right for SMB scale;
  very large archives need the object-storage decision first.

### Tier 3 backup
- Scheduled AES-256-GCM encrypted database backup, daily/weekly/
  monthly retention tiers, local + S3-compatible targets (LightNas
  preset available), restore-test, confirmed restore.
- Deliver: schedule on, offsite target configured, first backup +
  restore-test passed in front of the record, `EYEOFHORUS_BACKUP_KEY`
  escrowed outside the server. A backup that has never passed a
  restore-test is not delivered — re-test monthly.

### 24/7 support
- AI severity triage runs around the clock: severity 1–6 handled
  autonomously with audit trail; severity 7+ escalates to Gustavo
  with full context (operations runbook). Tickets are created inside
  Horus and flow to Horus Support with status sync back, once that
  integration is connected (connection-ready; needs URLs/keys).
- Honest limit: there is no staffed human SOC yet. Sell "24/7 AI
  triage + direct escalation to the founder for serious incidents",
  not "24/7 human SOC". When staffing exists, update this playbook
  and the contracts together.

### Annual penetration testing (Enterprise only)
- Both **external and internal**, every year of the term; scheduling
  and due tracking in the pentest module; next-due date visible in
  the console.
- Hard gate: recorded authorization (who authorized, statement,
  expiry) and a defined scope **before any scan**. No authorization,
  no test — reschedule, never improvise.
- Built-in checks are safe/non-destructive only (DNS, TCP connect to
  in-scope ports, banner read, TLS inspection, HTTP security
  headers). No exploitation, brute force, or payloads from the
  module. Deeper manual testing is recorded as findings by the
  tester with severity, evidence, remediation, status.
- Deliver: scope + authorization on file → external run → internal
  run (agent-assisted where applicable) → findings triaged with the
  client → Markdown/JSON report issued → remediation retest date
  set → next annual date booked before closing the engagement.

## Monthly delivery rhythm (every client)

1. Monthly client value report generated from real data (alerts,
   detections, endpoints vs license, backup/restore-test status,
   compliance posture, open findings) and sent on schedule.
2. Agent health review: stale signatures, offline agents, version
   compliance, update rollout state.
3. Backup restore-test; archive integrity spot-check; SIEM source
   silence check.
4. Billing export vs contract (base + overage); license term /
   renewal dates checked 60/30 days out.
5. Enterprise: pen-test due date, findings aging, insurance-readiness
   and compliance gap movement.

## Upgrade / downgrade / overage conversations

- Sustained overage on Business (e.g. 25+ endpoints) → Enterprise
  math usually wins ($4,500/50 + $55 vs $2,500/10 + $75) and adds
  pen testing; present the numbers from `GET /api/master/usage`,
  not from memory.
- Downgrade Enterprise → Business removes pen testing entitlement;
  confirm no test is mid-flight and the annual obligation is closed
  or waived in writing first.
- Any suite change is admin-only (`PUT /api/suites/license` /
  master license re-issue) and takes effect in gating immediately —
  schedule it with the client, not as a surprise.
