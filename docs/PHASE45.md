# Phase 45 — caps, mobile shells, paid tenancy, more signatures (v0.45.0)

Design unchanged (mobile web design kept; desktop separate). No fake
data or counts.

## Bounded-work fixes (audit: alertDeliveries, integrations,
agentChannel, threatFeed, identityPoll, syslog, backup, archive)

- **Syslog per-IP map** was a plain `Map` whose size check sat after
  the new-IP early return (distinct-IP flood grew it unbounded) and
  `clear()`ed all quotas when it fired. Now `BoundedBucketMap`
  (10,000 sources, expired-only eviction, new source fails closed
  while full, live quota never reset).
- **Alert deliveries**: redrive appended attempts forever; retained
  attempts capped at the most recent 50 (redriveCount still counts
  all), attempt/last errors capped, Oracle summary facts size-capped.
- **Threat-feed pending matches** were unbounded inside the 2 s
  coalescing window; capped at 1,000 entries / 100 hits each with
  early flush instead of dropping.
- **Backup scheduler + archive jobs timers** had no single-flight
  guard; overlapping ticks could double-run backup/prune/drill or
  stack retention/integrity mutates. Ticks now skip while running.
- **Support tickets**: history (500) / comments (2,000) retained
  caps, remote comment pull capped per sync (500), new tickets
  (5,000) and pending sync events (1,000/ticket) fail closed 429
  instead of silently dropping customer records.
- **Identity polling**: nested upstream arrays were iterated whole
  inside the byte cap; processed records capped (500/list, 1,000
  events/poll).
- **Agent unlock tokens**: used/expired pruned on issue, hard cap.

Already bounded and verified (no change): integration retries/
timeouts/body caps, ticket-queue and threat-feed refresh
single-flight, agent command waiters, AD LDAP caps, IMAP caps.

## Mobile apps (Android + iOS), desktop separate

Desktop stays the endpoint agent + tray. Android/iPhone reuse the
mobile web-app build (`dist/`, same design/code) in Capacitor-style
shells (`mobile/`), with native pieces on top: one-time
health-checked console-address connect screen, server-URL API
routing (web/PWA unchanged same-origin), fixed app origins allowed
server-side, and push/biometric/secure-storage hooks that report
not-configured without plugins/credentials. See `mobile/README.md`.
Native projects generated+synced from the in-repo configuration
(2026-12-26, Capacitor 7) and regenerate via `cap add`; not
device-tested. Android keystore / Apple
Developer signing and APNs/FCM credentials are Gustavo-side.

## Paid tenancy (replaces the 15-device lock)

The 15-device lock is NexusRMM-only and is removed from Horus.
There is no free tier: clients pay per endpoint, the master admin
(Gustavo) creates each client workspace under its business name and
issues its signed license (`deviceLimit` = paid endpoints, overage
policy unchanged). Without a valid signed license the limit is 0 —
new enrollment (agent, pre-registration, MDM) is refused with a
clear paid-license message; existing devices keep working. Clients
may install their own agents into their own workspace within their
paid count. Client admins (admin assigned only to client
workspace(s)) are confined to those workspaces: they cannot create
clients, issue/revoke licenses, or delete/demote/disable
master-side accounts. Code protection and rate limits unchanged.
See `docs/MASTER_LICENSING.md`.

Upgrade note: an existing console with enrolled agents but no
signed license keeps those agents working, but new enrollments are
refused until the master admin issues a license covering them.

## More virus signatures

Agent `update-signatures` now fetches, counts, and labels by source
+ timestamp: ClamAV via freshclam (official DBs; signature counts
read from the CVD headers), Neo23x0 signature-base YARA (DRL 1.1),
**YARA-Forge** rule package (core by default;
`EOH_YARA_FORGE_PACKAGE=extended|full|off`; per-rule upstream
licenses, fetched at update time, never bundled — 5,088 core rules
counted on the 2026-12-26 verification fetch), and abuse.ch hash
IOCs from MalwareBazaar + ThreatFox + URLhaus payloads when an
Auth-Key is configured (honest not-configured without one).
Sanesecurity unofficial ClamAV signatures were not added (rsync/GPG
mirror terms not clear for commercial bundling; operators can use
clamav-unofficial-sigs). Emerging Threats Open is network IDS
rules (needs a Suricata/Snort sensor; the console already ingests
the ET compromised-IP list) — not counted as file signatures.
Scanner proof: EICAR + test-hash detections with the fetched YARA
rules loaded.

## Honest limits

Windows/macOS installers/agents unsigned/un-notarized, untested on
real hardware; own CA is internal trust only; integrations/SAML and
abuse.ch hash feeds pending keys/IdP; mobile shells untested on
real devices, store signing Gustavo-side. Not full production.

## Tests

`npm run test:phase45`: static guards (caps, mobile shells, paid
gate, master-admin rules, signature sources), unit checks
(server-URL normalization, syslog bucket bound), booted console
(unlicensed enrollment refused, master creates client + license,
client admin confined / cannot create client / cannot delete or
demote master / can fetch own agent download / cross-tenant
isolation, paid-limit enrollment), agent signature status shape.
Phase 14 test updated to the paid model.
