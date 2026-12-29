# Runbook: client onboarding (Cyverax suites on Horus)

Owner: Cyverax operations. Goal: a signed client goes from contract to
monitored endpoints with no step depending on memory. Companion docs:
`docs/MASTER_LICENSING.md`, `docs/SUITES.md`,
`docs/runbooks/CYVERAX_SUITE_DELIVERY.md`,
`docs/runbooks/OPERATIONS_ESCALATION.md`.

**Honest limits to state to the client up front** (in the proposal,
not after signature): Linux agents are live-tested; Windows/macOS
agents are built but not yet verified on real client hardware and are
unsigned (SmartScreen/Gatekeeper prompts expected) until signing
certificates land. Native iOS/Android MDM control needs Apple
Business Manager/APNs + Android Enterprise enrollment. There is no
in-product payment collection — invoicing is by billing export.
24/7 support means AI triage around the clock plus escalation to
Gustavo for severity 7+ (see operations runbook); it is not yet a
staffed human SOC, and must not be sold as one.

## 1. Intake (before touching the console)

- [ ] Signed agreement: suite (Business/Enterprise), endpoint count,
      term, overage policy (`refuse` vs `allow_overage`), data
      region, authorized contacts, escalation contacts + hours.
- [ ] Endpoint inventory from the client: hostname, OS, owner,
      location for every device to enroll; MDM device list if in
      scope; email archive scope (mailboxes, journaling vs import);
      log sources for SIEM (syslog senders, firewall/AD/M365).
- [ ] For Enterprise: penetration-test authorization contact and
      first annual test window (external + internal; see delivery
      playbook). No scan without recorded authorization.
- [ ] Client admin named (one person) + backup contact. MFA required
      for client admins.

## 2. Create the client in the master instance

1. Create the client instance/tenant. Client users are operator/
   viewer accounts assigned to that one instance — they only ever see
   their own license, usage, downloads, and agent health (enforced
   server-side). Gustavo's unscoped `admin` is the super-admin.
2. Issue the signed license:
   `POST /api/master/licenses`
   `{"instanceId":"...","clientName":"...","suiteId":"business|enterprise","overagePolicy":"refuse|allow_overage","termMonths":12}`
   Defaults: Business 10 devices / $75 extra; Enterprise 50 / $55
   extra. The signed token is shown in full only at issuance — store
   it in the client record in escrow, not in email.
3. Assign the suite in the client instance (Admin & Settings →
   Cyverax Suites & Services, or `PUT /api/suites/license`).
   Confirm `GET /api/suites/usage` shows the right included count
   and $0 overage before any agent enrolls.
4. Create client users; send credentials through a secure channel;
   force password change + MFA enrollment at first login; verify a
   client user cannot see another client's instance (spot-check).

## 3. Distribute and enroll agents

1. Generate client-bound downloads:
   `POST /api/master/clients/:instanceId/agent-download`
   (`ttlDays` short — days, not months; the binding token is a
   credential until it expires). Per-OS direct downloads and one-line
   scripts auto-enroll into the right client/license:
   ```bash
   curl -fsSL "https://<console>/api/master/agent-download/linux?token=<redacted>" | sudo bash
   ```
   ```powershell
   # Windows: download eyeofhorus-agent-install.cmd from the binding
# download link and double-click it (approve the admin prompt).
# No PowerShell needed; delete the .cmd after install (contains token).
   ```
2. Pilot first: 1–2 endpoints (one per OS in scope). Verify in the
   console: agent Active with real hostname/OS/version, heartbeat
   current, inventory present, AV engine + signature freshness
   reported, tamper lock enabled (local uninstall refused; do not
   test this on a production client machine without telling them).
3. EICAR proof on the pilot: console scan detects + quarantines the
   EICAR test file and raises the SOC alert. Show the client — this
   is the "it works" moment, with a test file, not real malware.
4. Roll out to the full inventory in batches; track enrolled vs
   licensed (`GET /api/master/clients/:id/usage`) after each batch.
   At the limit: `refuse` licenses reject new enrollment with 403
   (expected — sell the overage or upgrade); `allow_overage` admits,
   flags, audits, and bills at the license rate.
5. Revoke unused binding tokens
   (`POST /api/master/bindings/:jti/revoke`) when rollout completes.

## 4. Turn on the suite services (per delivery playbook)

- [ ] SIEM: API key per log source (scope `ingest`), syslog senders
      pointed at the console with source-IP firewall rules, first
      events visible in Horus Search (HSC), detection rules enabled,
      suppression/exceptions agreed with the client (never silently
      drop — suppressed stays searchable/auditable).
- [ ] EDR/protection: scan schedule, auto-isolate policy confirmed
      (on by default for critical detections; client told what
      isolation does and how release works), canaries deployed.
- [ ] MDM: enrollment codes issued, devices checked in, policies
      applied; native-control limits restated if Apple/Google
      programs are not yet enrolled.
- [ ] Email archiving: journaling webhook or import done, retention
      policy + legal-hold process agreed, search/export demonstrated.
- [ ] Tier 3 backup: schedule on, target configured, first backup +
      restore-test passed, backup key escrow confirmed.
- [ ] Compliance (if in scope): framework selected with the client,
      first host scan run, gap list reviewed — NOT ASSESSED items
      named as needing human evidence, never presented as passed.
- [ ] Alerting/escalation: channels configured and test-fired;
      severity 1–6 AI / 7+ Gustavo explained to the client contacts;
      Horus Support ticket path shown (tickets from inside Horus,
      status syncs back) once the integration is connected.

## 5. Handover

- [ ] Client admin walkthrough (their instance only): dashboard,
      agents, alerts/cases, suites usage, how to open a support
      ticket, what isolation/quarantine messages mean.
- [ ] Written summary to the client: what is monitored, endpoint
      count vs license, known limits (above), escalation path,
      first monthly report date, Enterprise pen-test window.
- [ ] Internal record updated: license id, token escrow location,
      binding tokens revoked, contacts, renewal/term dates, backup
      target, open items with owners and dates.
- [ ] Billing: first invoice lines from
      `GET /api/suites/billing-export?format=csv` checked against the
      contract (base + overage) before sending.

## Offboarding (plan it at onboarding)

Revoke license (`POST /api/master/licenses/:id/revoke` — new
enrollments refused; enrolled agents keep reporting until removed),
uninstall agents from the console per device (tamper lock means the
console path is the clean path), export client data (archive export,
reports, billing), disable client users, revoke API keys and binding
tokens, then delete/retain the instance per the contract's data
terms. Confirm in writing what was deleted and what was retained.
