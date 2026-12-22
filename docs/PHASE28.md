# Phase 28 (v0.29.0): DevTools threat simulation — full-pipeline dry run

The last honest-501 stub in the product (`POST /api/devtools/simulate-threat`)
is now a real feature: an admin can run a hypothetical event through the
**same decisions the ingest pipeline would make** and see exactly what
would happen — without anything happening.

## What it previews (same order and helpers as ingest)

1. Normalization, decoders, CDB list matches
2. IP blacklist/whitelist (including the blacklist level raise to 12)
3. Event filters: would-drop, Simulating would-count-only, and the
   protected-event bypass (level ≥ protected threshold or blacklisted
   source is never dropped)
4. Whole-event suppression rules and security exceptions
5. Threat-intel IOC matching against the persistent IOC store
   (read-only; match recording is not called)
6. Rule engine: plain rules + detection rules (incl. HQL-query rules),
   threshold/correlation state (`recentMatching + simulated` vs required),
   per-alert exception preview
7. Fallback alert logic (explicit alert / blacklisted / alert threshold)
8. Per would-be alert: dedupe into an existing open alert, auto-case
   (level ≥ 12), neural severity + routing (**AI handles 1–6, severity
   7+ always escalates to Gustavo**), learned white-noise decision, and
   SOAR auto-trigger playbooks that would fire (listed, never executed)

Verdicts: `would-alert`, `no-alert`, `suppressed`, `filtered`,
`excepted`, `below-threshold`.

## Dry-run purity (no fake data)

A simulation stores **nothing** and moves **no counters**: no HSC event,
no alert, no case, no notification, no SOAR execution, and the
ingestion / filter / suppression / exception / IOC-match / neural
counters (including drift observations) are untouched. This is enforced
by construction — `suppressionReason(..., { dryRun: true })`,
`scoreEvent(..., { dryRun: true })`, `previewTriage()` (no annotation,
counters, action log, or auto-remediation), the pure
`matchSecurityException` matcher instead of the recording variant, and
never calling `recordIocMatches` / `createAlertFromEvent`. The only
record kept is the audit entry that an admin ran a simulation
(`devtools.simulate-threat`), which is a real operator action.

Admin-only, via the existing `/devtools/` RBAC gate. Input is either a
raw `logLine` (parsed as syslog) or a structured `message` with optional
`level` (0–15), `host`, `user`, `srcip`, `dstip`, `domainName`,
`processName`, `hash`, `filePath`, `technique`, `tactic`, `rule`,
`ruleId`, `category`, and `explicitAlert`. The console DevTools view
gains a matching "Threat Simulation (Dry Run)" card in the existing
style (EN/ES).

## Verification

`scripts/phase28-simulation-e2e.mjs` (32 checks): auth/validation,
high-level would-alert with severity 7+ → Gustavo + auto-case, low-level
no-alert, explicit low alert AI-routed, rule match, SOAR would-fire with
executions still empty, suppression/filter/blacklist/whitelist previews
with their counters verified untouched, dedupe preview against a real
ingested alert, and the purity proof — stores and ingestion counters
identical before/after all simulations.

## Honest limits

The preview mirrors ingest decisions at simulation time; it does not
predict delivery outcomes (channels may be unconfigured or fail), agent
command results, or correlation rules that need future events beyond the
stated threshold counts. Windows/macOS remain unsigned/un-notarized and
untested on real machines, as before.
