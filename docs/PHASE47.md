# Phase 47 — remaining global surfaces + per-instance caps (v0.47.0)

Design unchanged. No fake data.

- Missing `test:phase46` package script added; `test:phase47` added.
- Remaining deployment-global surfaces are master-admin only for
  client admins (central RBAC + handler checks where applicable):
  DevTools simulate/test-log, data-health retention + cold-archive
  runs, threat refresh, SCA schedule write (global system config),
  neural model mutations, master auto-isolate policy (read+write),
  master audit, binding revoke, EPSS refresh.
- `'all'`-scope fallback fixed: a multi-workspace client admin
  selecting `all` previously resolved several handlers to the master
  (`default`) workspace (exposure SLA policy/check, SCA/DNS/content
  packs, compliance status, SOC SLA policy, master license-status,
  SIEM library, Oracle summary records recorded as `all`). These now
  resolve inside the caller's own allowed workspaces; Oracle summaries
  are stamped with a real workspace, never `all`.
- Suites license view: client admins no longer receive internal
  notes/history/assignedBy; license history capped (500).
- Per-instance bounded retention (one tenant's volume cannot evict
  another tenant's evidence): MDM audit (1000/instance), MDM terminal
  commands (2000/instance, pending/delivered never pruned, command
  history 50), exposure breach markers (5000/instance), additions
  canary events (500), identity events (1000), memberships (5000),
  privileged requests (500), revocations (500), report history
  (50/instance, global slice removed), Oracle delivery attempts (50),
  billing invoice history/dunning (200/invoice).
- Fail-closed creation caps per workspace: MDM policies/groups (500),
  enrollment tokens/apps (1000), Oracle schedules (100), report
  schedules (100) — 409 with a plain message, nothing silently evicted.
- Scheduler single-flight: MDM command sweeper and report-schedule
  tick no longer stack overlapping iterations (per-schedule report
  guard already prevented double generation/delivery).
- Paid per-endpoint tenancy unchanged: no free tier, no 15-device
  lock in Horus (NexusRMM only); master creates client
  workspaces/licenses; clients self-install agents within paid count.
- Signatures unchanged, verified sources only: ClamAV ~3.64M +
  YARA 5,094 (incl. YARA-Forge core). No new source added — none with
  clear licensing was verified this phase; Sanesecurity/ET-Open stay
  excluded per phase 45.
- Desktop agent+tray separate from mobile; Android/iPhone Capacitor
  shells reuse the mobile web build + native notification hooks,
  honest not-configured without APNs/FCM/signing.
- Limits unchanged: Windows/macOS unsigned and untested on real
  hardware, own CA is internal trust only (not SmartScreen/
  Gatekeeper), integration keys/IdP/APNs/FCM/signing pending,
  mobile untested on real devices, not full production.
