# Phase 46 — client-admin confinement (v0.46.0)

Design unchanged. No fake data.

Audit found client admins (admin assigned only to client workspace(s))
could still reach deployment-global surfaces because those handlers
only checked `role === 'admin'`. Phase 46 gates them master-admin
only, at both the central RBAC middleware (`server.ts` masterOnly
list) and handler level (`requireMasterAdmin` in
`server/suitesStore.ts`, applied in platform/agentUpdates/integrations/
backup/pentest/suites/archive modules and inline checks in
threatFeed/ca/blocklistFeed/additions):

- Global config (`PUT /api/config`), branding write, integrations
  (config, health-check, NexusRMM/LightNas/NovaCloud actions, support
  sync), billing (read, create, finalize, mark-paid, void,
  stripe-sync, dunning), audit export/forwarding/verify, agent
  updates (config read/write, rollout, rollback, check-manifest,
  push), threat-feed config/refresh and global IOC add/delete,
  backup/restore/download, CA registry/renew/revoke, blocklist
  signing-key rotate, pentest (unscoped), archive global jobs
  (IMAP, retention/integrity jobs, purge), darkweb API-key config,
  suites license write + billing export.

Tenant confinement (client admin keeps own-workspace function):
- Delivery config: list/read/write/delete confined to own
  workspace(s); other tenants hidden (404 read) / denied (403 write).
- Alerting/integrations test-send: own workspace only.
- `GET /api/config`: other clients' delivery overrides and the
  global webhook are stripped for client admins.
- Blocklist feed tokens and support tickets: cannot bind to another
  client's workspace.
- Own-workspace surfaces unchanged: agents, users in scope, API
  keys, content packs, agent self-install within paid count,
  agent-updates status (scoped), audit-log list (scoped).

Verified by `scripts/phase46-client-admin-confinement-e2e.mjs`:
client admin denied every global surface above, cross-tenant
delivery/alerting denied, own workspace works, master admin still
works. Limits unchanged: Windows/macOS unsigned and untested on real
hardware, own CA is internal trust only, integration keys/IdP
pending, not full production.
