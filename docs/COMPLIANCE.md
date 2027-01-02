# Built-in Compliance Automation

Flow: **select framework(s) → scan the whole host/system → gap list →
one-click "I can do that for you" remediation (with approval) → generate
all compliance documentation.**

## Frameworks

SOC 2 (TSC), ISO/IEC 27001:2022, HIPAA Security Rule, PCI DSS v4.0,
NIST CSF 2.0, NIST SP 800-53 Rev. 5, GDPR, CMMC 2.0, CIS Controls v8,
FedRAMP (Rev. 5 baselines, baseline not selected), FERPA
(20 U.S.C. 1232g / 34 CFR Part 99), COPPA (15 U.S.C. 6501-6506 /
16 CFR Part 312), CIPA (47 U.S.C. 254(h)) — 13 frameworks.
38 evidence checks are cross-mapped to controls in every framework, so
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
- FedRAMP/FERPA/COPPA/CIPA start **NOT ASSESSED**; a scan only
  evidences mapped automated checks (FedRAMP reuses the SP 800-53
  mapping, parameter values not assessed; CIPA maps only real DNS
  filtering config). Applicability is the operator/school
  determination. Nothing here is compliant, certified, or authorized:
  FedRAMP needs a 3PAO + Board/agency ATO (own-CA crypto is not
  FIPS-validated); FERPA/COPPA consent, rights, and policy duties and
  CIPA policy/certification/filtering-efficacy duties rest with the
  deploying school/operator. Horus has no education-record,
  parental-consent, or age-screening workflow.

## Scan scope

The console host is scanned locally (SSH, firewall, AV/signatures,
patching, encryption, logging, accounts, ports, kernel baseline, …).
Enrolled endpoints contribute agent-reported inventory/freshness; hosts
without a reporting agent are NOT ASSESSED for endpoint controls. If an
agent command channel is present in agent records, its reported data is
used; otherwise the scan degrades honestly to console-host + inventory.

## One-click remediation

Automated only where safely fixable inside Cyverax Horus Shield/this host, always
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

## Evidence depth (phase 13)

- **Tenant-scoped evidence**: a scan's tenant records (agents,
  vulnerabilities, cases, alerts, FIM, API keys, IP lists, attestations,
  compliance audit/settings) are filtered to the scanned instance;
  console-host and console-global checks (auth DB, directory roles,
  detection rules, system config) are labelled in `scan.evidenceScope`.
  Retention caps (20 scans, 20 doc packs, 100 regression records, 500
  audit/remediation/attestation records) are **per instance**, so one
  tenant's volume cannot evict another's evidence history.
- **Attestation lifecycle**: attestations carry `expiresAt` (365d TTL),
  optional `evidenceRef`, and a state — `current`, `superseded` (kept
  when re-attested, never deleted), `revoked`
  (`POST /api/compliance/attest/revoke`, admin-only, reason recorded),
  or `expired`. Only current+unexpired attestations count toward
  coverage, POA&M closure, CSV/doc-pack credit, or the console's
  attested display; expired ones return the control to NOT ASSESSED.
- **Stale evidence at the point of reliance**: framework status is
  `STALE` (with `stalePass`/`readinessReliable`) when PASS evidence has
  expired; CSV rows read `PASS (STALE EVIDENCE - re-collect)` with
  collected/expires columns; framework depth counts stale controls as
  not assessed (not passing) and POA&M gains a re-collect item;
  cross-mapping leverage includes stale PASS checks; doc packs and
  evidence ZIPs carry a stale warning. Per-framework status/depth use
  the latest scan that actually assessed that framework — a framework
  never selected is NOT ASSESSED, with no mapping arithmetic invented
  from another framework's scan.
- **History + integrity**: every scan records a SHA-256 `contentHash`
  over its results/evidence, chained via `previousScanHash` to the
  previous scan of the instance. `GET /api/compliance/scans/:id/verify`
  recomputes it (legacy unhashed scans verify as unhashed, never valid;
  a previous scan aged out of retention yields `chainValid: null`, not
  a tamper claim). `GET /api/compliance/history[?checkId=]` returns the
  retained readiness trend, per-check timeline, attestation history,
  regressions (improvements are recorded too, not only regressions),
  and remediations. `export.csv`/`evidence.zip` accept `?scanId=` for a
  specific retained scan (tenant-scoped, 404 out of scope); the ZIP
  also bundles history/remediations/audit/regressions and the manifest
  carries the scan hash + stale list.
- **Collector honesty fixes**: IP-list maintenance alone is NOT
  ASSESSED (enforcement unverified), not PASS; agent-reported AV must
  state enabled/healthy (disabled = FAIL, unrecognized = NOT
  ASSESSED); `TRUST_PROXY` alone is not TLS evidence; API-key hygiene
  reads the console's `created` field and ignores revoked/disabled
  keys; remediation responses carry `verifiedPass` (executing a change
  ≠ the check passing) and verification re-runs tenant-scoped.
