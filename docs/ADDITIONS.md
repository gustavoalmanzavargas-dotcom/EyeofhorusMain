# Approved additions (2026-12-17)

Eight modules under **Advanced Protection Additions** in the console,
implemented in `server/additions.ts`, `server/additionsMore.ts`, and the
endpoint agent (`agent/eyeofhorus-agent.mjs`). State persists in the
database (`additions_v1` app-state value). No fabricated data: every
module acts on real telemetry/feeds or reports an honest
not-configured / NOT ASSESSED / failed state.

## 1. Ransomware canary + rollback
- `POST /api/additions/canaries/deploy {agentId, dirs?, autoIsolate}` —
  agent plants canary files (default: Documents/Desktop/home), records
  SHA-256, checks every 10s in the daemon.
- Trigger (canary modified/deleted, or ≥20 high-entropy /
  ransomware-extension files changed in 60s in watched dirs) →
  `POST /api/agents/:id/canary-event` → level-15 alert + critical case +
  auto-isolate command when enabled.
- `POST /api/additions/snapshots {agentId, paths}` captures protected
  copies on the agent; `POST /api/additions/snapshots/:id/rollback`
  quarantines current (changed) files and restores, hash-verified.
- **Limits:** canaries detect, they do not prevent encryption of other
  files. Snapshots are agent-local protected copies, not immutable or
  off-host backup; rollback restores only snapshotted paths.

## 2. Identity monitoring (AD / Microsoft 365)
- Connectors: `POST /api/additions/identity/connectors {type: ad|m365|generic, mode: webhook|syslog|poll}`.
  Webhook ingestion at `POST /api/additions/identity/webhook/:id` with
  `x-webhook-secret` (shown once, hash stored). Syslog lines via
  `POST /api/additions/identity/syslog` (Windows Event IDs 4624/4625/
  4720/4728/4732/4756/4672 parsed).
- Detections: impossible travel (coordinates >900 km/h, or country
  change <1h), privilege escalation, dormant account (90d), MFA
  disabled/not-used, brute force (5 fails/10m).
- **Limits:** direct AD/Graph polling needs tenant/domain credentials
  and directory network access; a `poll` connector without credentials
  reports `needs-credentials` and ingests nothing.
- Phase 4C depth: session/token anomalies (same session fingerprint from a
  new IP/device, 3+ concurrent IPs/hour, >12h sessions; raw session ids are
  never stored, only a truncated SHA-256 fingerprint), legacy/basic auth,
  anonymized sign-in, new ASN/user-agent, MFA method downgrade, high-risk
  OAuth scopes, detection velocity (3+ rules/24h). Risk is explainable by
  category with 7-day trend + confidence basis; privileged users score
  x1.5. `GET /api/additions/identity/coverage` maps each detection to the
  fields/source it needs and which sources are needs-credentials.
  Just-in-time privileged access (`/api/additions/identity/privileged-requests`):
  request with justification -> second-admin approve/deny (self-approval
  refused; break-glass alerts+cases) -> time-boxed grant window matched
  against directory privilege events (approved = recorded, unapproved =
  alerted) -> expire/revoke. Granting/removing the role in the directory
  itself needs directory write credentials and is not claimed. Polling
  dedupes by provider externalId; AD summary adds privileged
  password-never-expires / dormant-90d / stale-password-365d counts.
  Verified against local mock M365/Google/AD servers
  (`scripts/identity-mdm-e2e.mjs`, 44/44) — not a real tenant/domain.

- Phase 6B ITDR depth: audit-log **decoders** so providers can send
  their native shapes -- Microsoft 365 unified audit records
  (`Operation`/`UserId`/`Parameters`: New/Set-InboxRule, Set-Mailbox
  forwarding, transport rules, consent, role/group adds), Microsoft
  Graph `directoryAudits` (consent with scopes, delegated-permission /
  app-role grants, role membership, service-principal credentials;
  also polled when credentials exist, permission failures reported in
  the poll summary), Google Workspace Admin SDK activity records
  (login/token/admin/gmail; token+admin applications also polled), and
  Windows Security events structured (`EventID`/`EventData`) or as
  syslog KV/label lines (4624/4625/4648/4672/4728/4732/4756/4768/
  4769/4771/4662/5136/1102/4719 with logon type, auth package, ticket
  encryption/lifetime, service, member/group, workstation). New
  detections: external mailbox forwarding, suspicious inbox rule
  (external forward or delete/hide), transport-rule forwarding, MFA
  push volume (5/10m) and MFA-fatigue success (login after 3+ denials),
  golden-ticket heuristic (ticket lifetime >10h or krbtgt service
  ticket), possible pass-the-hash (NTLM 4624 type 3/9), overpass-the-
  hash heuristic (RC4/DES TGT for a privileged account), kerberoasting
  burst (5+ services/10m), Kerberos pre-auth failures (4771 x5/10m),
  audit log cleared (1102), audit policy changed (4719), explicit
  credentials to a privileged account (4648), revoked-session reuse,
  token use after password reset, cross-user session reuse, and new
  privileged attack path. Impossible travel now compares against every
  sign-in point in the prior 12h (reachable-from-any suppresses;
  out-of-order events never move last-known location backwards).
  **Attack-path graph**: `GET /api/additions/identity/attack-paths`
  BFS over ingested group memberships (AD poll `memberOf`, operator
  import `POST .../identity/memberships`, group-add/snapshot events;
  nested groups resolve when group principals are ingested) to
  privileged groups; a newly appearing path alerts/cases. **Session
  revocation**: `POST .../identity/users/revoke-sessions` (admin)
  calls Graph `revokeSignInSessions` or Google Directory `signOut`
  when a configured connector exists; without credentials it records
  `not_performed` (409) and never claims success -- AD has no
  revocation API and says so. Known session fingerprints are marked
  revoked locally either way, so reuse alerts. Heuristics are labeled
  heuristics: signals to investigate, not proof. Verified against
  local mock directory servers (`scripts/identity-itdr-e2e.mjs`) --
  not a real tenant/domain; live M365/Google/AD still needs Gustavo's
  tenant/domain credentials and consented permissions
  (AuditLog.Read.All, User.RevokeSessions.All / directory security
  scope, LDAPS bind).

## 3. Vulnerability + patch management
- `POST /api/additions/vuln/scan {agentId, ecosystem?, refreshInventory}`
  matches the agent's real package inventory against OSV
  (api.osv.dev querybatch + enrichment). Unknown ecosystem (e.g.
  Windows) → 422, never reported clean.
- `POST /api/additions/vuln/match {packages, feed}` for air-gapped
  local CVE feeds (version-compared).
- `POST /api/additions/vuln/:id/patch` dispatches `patch_package` to the
  agent (apt-get/dnf/yum/apk/brew/winget). Status becomes
  `Patched (agent-verified)` only when the post-patch version reaches
  the fixed version. Record-only patching was removed: `PUT
  /api/vulnerabilities/:id` refuses Patched/Fixed.
- **Limits:** distro backports can cause OSV false positives.

## 4. Dark-web credential monitoring
- Breach-check API (Have I Been Pwned v3 shape): set key via
  `PUT /api/additions/darkweb/config` (admin) or `HIBP_API_KEY`;
  monitor domains; `POST /api/additions/darkweb/check {email|domain}`.
  Exposures raise alert + case.
- **Limits:** without a key → 501 not-configured, nothing checked. No
  dark-web scraping is performed.

## 5. Phishing simulation + training
- Templates (`{{name}}`, `{{link}}`), campaigns with per-target tokens,
  launch via configured SMTP (honest not-sent state without it),
  open/click/report tracking at `/api/phishing/track/:token/*`.
  Landing page is educational and collects **no credentials**.
- Training modules + completion records; per-campaign click/report rates.
- **Limits:** open-pixel tracking depends on mail-client image loading.

## 6. Shadow-IT / asset discovery
- `POST /api/additions/shadow/scan {targets, ports?, authorized:true}` —
  TCP connect scan from the server, capped 512 hosts/32 ports, compared
  against managed agent IPs; unmanaged assets alert.
- `POST /api/additions/shadow/saas-logs {text|lines, allowlist?}` —
  SaaS discovery from supplied DNS/proxy logs.
- **Limits:** server-vantage scan only; not a full internal sweep
  unless the server is on that network.

## 7. Client value report + scheduled reporting
- `POST /api/additions/reports/generate {client, instanceId, periodDays,
  emailTo?, branding?}` from real alerts/cases/endpoints/vulns/
  compliance/phishing/shadow-IT data, with an explicit period window.
  Downloads: real server-side multi-page PDF (zero-dependency renderer,
  `server/reportPdf.ts`) plus HTML/Markdown/JSON/CSV
  (`/api/additions/reports/:id.pdf|.html|.md|.json|.csv`), all rendered
  from the same stored record so formats never disagree. Legacy reports
  gain PDF download too.
- **Per-client branding:** console branding (org name/accent/hide
  powered-by) is the default; a schedule (`brandName`, `brandAccent`
  preset or `#rrggbb`, `brandHidePoweredBy`) or a single generate
  request (`branding: {orgName, accent, hidePoweredBy}`) overrides it.
  Resolved branding is snapshotted onto the report record, so later
  console rebranding never changes an already-issued report.
- **Data completeness:** every report carries a `dataCompleteness`
  section (also in Markdown/PDF/CSV) marking each area ok / empty /
  partial / not-assessed — e.g. no compliance or shadow-IT scan means
  "not assessed", a period longer than log retention is "partial",
  stale endpoints are counted. Current-state sections (endpoints,
  vulnerabilities) are labelled as such; phishing campaigns count only
  those created in the period.
- Schedules (`/api/additions/reports/schedules`) run daily/weekly/
  monthly and email via SMTP when configured. The email carries the
  real generated PDF as a MIME attachment (`eyeofhorus-report-<id>.pdf`,
  same render/branding snapshot as the console download) with the
  Markdown report as the text part. Delivery is retried in-run
  (3 attempts) and, on failure, kept as a `pendingDelivery` for the
  same report record: the hourly tick retries with growing backoff
  (max 5 rounds), or an operator forces
  `POST /api/additions/reports/schedules/:id/retry-delivery`. Rounds
  exhausted parks the delivery as a `deadLetterDelivery` (never
  auto-retried); the same retry-delivery endpoint redrives it with a
  fresh round budget once SMTP is fixed. Every attempt is kept in the
  schedule `deliveryHistory` and on the report's `deliveries`, labelled
  `delivered` / `failed` / `not_configured` / `dead_letter` with the
  attachment filename/size plus `attachmentOutcome`
  (`attached` only when the email was actually accepted, `not_sent`
  on failure/not-configured — Phase 13); not-configured SMTP is
  reported honestly and stays pending until configured. Subjects are
  RFC 2047 encoded (accented client names survive strict SMTP
  servers; no raw 8-bit headers) and bodies base64. A PDF rendering
  failure is recorded as an honest failed attempt with nothing sent
  instead of throwing and losing the delivery record. Concurrent run/retry of one
  schedule is refused (409). Report retention is 50 per client
  instance (500 total), so one tenant cannot evict another's history.
- Limits: real SMTP delivery needs operator SMTP credentials (mock-
  verified in tests); PDF text is WinAnsi/Helvetica (Spanish accents
  render, other scripts transliterate or show `?`); delivery retry
  state is in the additions store and survives restart, but the hourly
  tick is in-process (single console process, like other schedulers).

## 8. Cyber-insurance readiness
- `GET /api/additions/insurance` — evidence-based checks (MFA, EDR
  coverage, patching, backup, training, logging) + attested answers
  (`PUT /api/additions/insurance/answers`) mapped to common carrier
  requirements. Score covers assessed items only; the rest are
  `NOT ASSESSED`, never counted as met. Not a guarantee of insurability.
