# Built-in Compliance Automation

Flow: **select framework(s) → scan the whole host/system → gap list →
one-click "I can do that for you" remediation (with approval) → generate
all compliance documentation.**

## Frameworks

SOC 2 (TSC), ISO/IEC 27001:2022, HIPAA Security Rule, PCI DSS v4.0,
NIST CSF 2.0, NIST SP 800-53 Rev. 5, GDPR, CMMC 2.0, CIS Controls v8.
37 evidence checks are cross-mapped to controls in every framework, so
one real check can satisfy many frameworks at once. Each framework also
lists manual-only controls (governance, training, physical security,
vendor management, …) that a scanner cannot observe.

## Honesty rules

- PASS/FAIL only with collected evidence (host files/commands, console
  state, auth DB, agent-reported inventory). Anything unobservable is
  **NOT ASSESSED** with the reason — never a guessed score.
- Readiness % = PASS/(PASS+FAIL) among assessed automated checks.
  Coverage % counts manual-only controls in the denominator.
- Manual-only controls stay NOT ASSESSED until a human records a
  self-attestation (labelled self-reported/unverified) or an auditor
  assesses them.
- This is a readiness tool, **not a certification**. SOC 2 needs a CPA
  firm, ISO 27001 a certification body, PCI DSS a QSA/SAQ, CMMC a C3PAO.

## Scan scope

The console host is scanned locally (SSH, firewall, AV/signatures,
patching, encryption, logging, accounts, ports, kernel baseline, …).
Enrolled endpoints contribute agent-reported inventory/freshness; hosts
without a reporting agent are NOT ASSESSED for endpoint controls. If an
agent command channel is present in agent records, its reported data is
used; otherwise the scan degrades honestly to console-host + inventory.

## One-click remediation

Automated only where safely fixable inside Eyeofhorus/this host, always
behind an approval confirm and audit-logged, then re-verified by
re-running the check: password policy (≥14), log retention (365d),
system identity, stale API-key revocation, sensitive-file permissions,
enabling alerting where a destination already exists, backup snapshot
(secret-redacted), documentation-pack generation. Everything else is
labelled **manual action required** with guidance. AI guidance uses
Gemini only when `GEMINI_API_KEY` is set; otherwise deterministic
built-in guidance is returned and labelled as such.

## Documentation

Generated from the latest real scan into `data/compliance-docs/<pack>/`
(downloadable from the console, Markdown + print-ready HTML + CSV):
readiness report, gap & remediation report, evidence pack, gap-register
CSV, and 12 policy drafts (information security, access control,
password/MFA, incident response, backup/recovery, change management,
data retention/privacy, vulnerability/patching, logging/monitoring,
encryption, acceptable use, vendor management). Drafts carry
`[TO COMPLETE: …]` placeholders for approvers/dates and never invent
attestations.

## API

`GET /api/compliance/frameworks|status|scans|export.csv`,
`POST /api/compliance/scan|remediate|guidance|attest|docs/generate`,
`GET /api/compliance/docs/:packId/:file`. All require operator auth.

## Depth: cross-mapping, evidence freshness, regressions

- **Cross-mapping** (`GET /api/compliance/cross-mapping`): per-check
  framework/control coverage, per-framework mapped vs manual controls,
  single-evidence controls (one check is the only evidence), pairwise
  framework overlap (shared checks + Jaccard), and a **leverage ranking**
  of non-PASS checks (severity weight × frameworks mapped) so the fix that
  evidences the most frameworks at once comes first.
- **Evidence freshness** (`GET /api/compliance/freshness`, also in
  `status`): each check records `collectedAt`/`evidenceExpiresAt` with a
  severity TTL (critical 7d, high 30d, medium 90d, low 180d;
  `COMPLIANCE_EVIDENCE_TTL_<SEVERITY>_DAYS` overrides; attestations 365d).
  PASS results resting on expired evidence are flagged `stale-evidence`
  with `relyOnEvidence: false` — historical scans are never mutated.
- **Regressions** (`GET /api/compliance/regressions`): every scan is
  diffed against the previous scan of the instance. PASS→FAIL is a
  regression, PASS→NOT_ASSESSED is evidence loss, FAIL→PASS an
  improvement, with per-framework readiness deltas. Critical/high
  regressions raise real alerts through the normal pipeline (neural
  triage + dispatch/escalation) and are audit-logged.
Scans/remediations/audit/attestations persist in the database
(write-through state, `kv.compliance`); the 20 most recent scans are kept.
