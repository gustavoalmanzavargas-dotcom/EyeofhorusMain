# Cyverax Horus Shield Neural Engine + AI White-Noise Triage

Self-hosted ML inside Cyverax Horus Shield (`server/neural/`). No external ML
service, no new runtime dependency, works fully offline and without a
Gemini key. Gemini is optional enrichment only and is always labelled.

## Severity policy (uniform across Cyverax Horus Shield, Horus Support ticketing and
all Cyverax Nova software)

Every alert / event / ticket is scored **severity 1–10**:

- **1–6 — the AI handles it autonomously**: auto-triage, dedupe,
  suppress-with-audit for white noise, and safe auto-remediation where
  enabled. No outbound alert noise is generated.
- **7+ — escalates to Gustavo** with full context (record, reasons,
  guardrails, top contributing features, model version) over every
  configured channel: webhook, Slack, Teams, PagerDuty, Jira, email,
  plus a dedicated escalation webhook.

Suppressed items are **never silently dropped**: they keep their full
record with status `AI-Suppressed`, are searchable via
`GET /api/neural/suppressed?q=…` and the normal security-events search,
and every AI action is in the audit log (`GET /api/neural/actions`).

Guardrails the model cannot override: critical-indicator keywords,
blacklisted sources and source level ≥ 12 force severity ≥ 7 (level ≥ 14
forces ≥ 9); known-noise patterns (heartbeat/health-check/routine) at low
level cap severity at 3; repeat storms (20×/100× deduped) add +1/+2 and
re-score, so noise that keeps firing can still escalate.

## Models

| Model | Algorithm | Input |
|---|---|---|
| Malware classification | MLP (12 hidden tanh units, Adam) | Static file features: entropy (whole/chunk/section), printable/zero/high-byte ratios, string stats, suspicious-string ratio, URL/IP counts, PE header/sections/imports/overlay, ELF/script detection, extension mismatch, packed indicators, base64-blob ratio, hash reputation |
| Severity / triage | MLP (12 hidden tanh units, Adam) | Event features: level, critical/malware/auth-failure/urgency/noise keywords, outcome, off-hours/weekend, host/user rarity vs. stored telemetry, repeat count, MITRE technique presence, category, blacklist/external-IP |
| Behavioral anomaly | Isolation forest (100 trees) | Per user/host vectors from real stored telemetry: volume, failure ratio, level stats, distinct peers/categories, night/external ratios, alert count |

File verdicts combine the model with hash reputation: a hash in the
threat-intel database is `malicious`; the EICAR test file is labelled
`test-file` (not real malware) and escalated for verification.

## Training data and honest metrics

Every model carries a **model card** (`GET /api/neural/models`, and the
model-card panel under HORUS ORACLE AI in the console):
training-set composition by source, and test-split
accuracy/precision/recall/F1/false-positive-rate/AUC. Training uses a
proper stratified **train/validation/test split (60/20/20)**: weights fit
on train, the decision threshold is picked on validation (max F1, ties
toward lower FPR), and reported metrics come from the test split, touched
once. Real-data-only test metrics are reported separately when ≥20 real
test samples with both classes exist.

Sources, in order of authority:

1. **Analyst feedback / dispositions** — `POST /api/neural/feedback`
   (true/false positive per alert, benign/malicious per file), plus
   **harvested** ground truth (`POST /api/neural/datasets/harvest`, also run
   automatically before every train): alert analyst dispositions, case
   dispositions, agent AV detections/quarantine entries carrying measured
   file features, and agent-reported known-good scanned files (features +
   hash only, never file content). Weighted 5×, deduped by source+ref.
   Auto-retrains after `NEURAL_RETRAIN_AFTER` (default 25) new labels.
   Threat-feed IOC hashes drive known-bad reputation immediately and train
   the feature model when an agent detection of that hash carries features
   (`threat-feed-ioc-detection`); no features are fabricated for hash-only
   IOCs. EICAR is a known-answer evaluation probe (`GET /api/neural/evaluate`),
   deliberately not a training sample.
   Feedback integrity (phase 11): labels are strict — only
   `true_positive`/`false_positive` (or label 1/0 and documented synonyms)
   are accepted; anything else (`unconfirmed`, free text) is refused with
   400 and records nothing, and negative phrases win over the positive
   substrings they contain (`not_malicious` is negative). Repeats of the
   same alert/file/record update one sample (alert feedback and its
   harvested disposition copy are one ground truth, not two). A second
   admin disagreeing does not flip the label: the sample is quarantined
   from training (`GET /api/neural/feedback?quarantined=1`, counted in
   `GET /api/neural/datasets`) until an admin resolves it
   (`POST /api/neural/feedback/:id/resolve`) or retracts it
   (`DELETE /api/neural/feedback/:id`).
2. **Imported labeled datasets** — `POST /api/neural/datasets/import`
   with feature vectors, labeled files, or labeled events (e.g. a public
   corpus converted offline; provenance string recorded per sample).
3. **Real telemetry** — the anomaly baseline fits this deployment's own
   user/host behavior. Unsupervised: no precision/recall is claimed.
4. **Bootstrap synthetic seed** — so the engine works before real labels
   exist, classifiers pre-train on synthetic feature vectors sampled from
   documented, deliberately overlapping class-conditional distributions
   (benign documents/binaries vs packed malware/scripts; routine noise vs
   escalation-worthy events — see `bootstrapMalware`/`bootstrapTriage` in
   `server/neural/engine.ts`). It is **clearly separated**
   (`source=bootstrap-synthetic-seed` on every card) and **removable**:
   it scales linearly to zero as real labeled data reaches
   `NEURAL_BOOTSTRAP_MIN_REAL_PER_CLASS` (default 100) samples in the
   smaller class, and can be dropped immediately with
   `POST /api/neural/train {"bootstrap":"off"}` or `NEURAL_BOOTSTRAP=off`
   (training then refuses, keeping the previous model, if real data is
   insufficient or single-class). **Test metrics over a mixed split
   describe seed+real performance, not pure field accuracy**, and the
   model card says so.

Retrain any time: `POST /api/neural/train` (admin, optional
`{"bootstrap":"auto|off|on"}`) or offline with
`npm run train:neural -- [--no-bootstrap] dataset.jsonl`.

**Champion/challenger gate:** a retrain never silently replaces the serving
model. The challenger is judged against the champion on the *same* held-out
rows (real-only when ≥20 with both classes, otherwise the mixed test split,
labelled `judgedOn`) and must not regress F1 / false-positive rate / recall /
Brier beyond tolerances (`NEURAL_GATE_MAX_F1_REGRESSION` 0.02,
`NEURAL_GATE_MAX_FPR_REGRESSION` 0.02, `NEURAL_GATE_MAX_RECALL_REGRESSION`
0.05, `NEURAL_GATE_MAX_BRIER_REGRESSION` 0.05). A rejected challenger is
retained (`GET /api/neural/models/challengers`), the champion keeps serving,
and the decision with both metric sets is on the model card (`gate`) and in
the action log. Admin `{"force":true}` overrides and is logged as forced.

**Calibration:** raw MLP scores are Platt-scaled on the validation split;
thresholds, test metrics and live scoring all use calibrated probabilities
(raw score kept as `pEscalateRaw`/`pMaliciousRaw`). Model cards carry
reliability reports (ECE, max calibration error, Brier, per-bin
predicted-vs-observed) for validation/test/real-test. Severity calibration
from real outcomes — analyst-confirmed escalation rate per assigned
severity 1–10, with the 1–6 vs 7+ policy check — is at
`GET /api/neural/calibration` (empty buckets reported empty).

**Explanations:** every score carries a plain-language `explanation`
(gradient×input factors with direction and distance from the training mean,
plus the smallest single-feature counterfactual crossing the decision
threshold, labelled model-level because guardrails may still floor
severity). `POST /api/neural/explain` returns it for a record or file.
Models are versioned (`v1`, `v2`, …); the last 5 replaced versions keep
their weights as **rollback targets**
(`POST /api/neural/models/:kind/rollback`, reversible). **Drift
monitoring** (`GET /api/neural/drift`) compares the rolling window of
scored inputs against each card's training feature baseline (shift in
training-std units; ≥1.0 drift, ≥0.5 watch, honest insufficient-data
below 30 scored inputs) and audit-logs drift at most hourly. Weights +
snapshots + samples + action log persist in the database — split since
phase 8C so hot records don't rewrite the model blob: cold
models/samples/snapshots and tiny runtime counters in KV, action/
escalation/drift-observation records as per-record diffed collections
(legacy single-blob state migrates on load). Since phase 16 the triage
hot path persists **incrementally**: `POST /api/neural/triage` (and
`/batch`, one write for the whole batch however many items escalate)
awaits a partial persist of only the neural collections/KV before
responding, scoring coalesces through a 250 ms window, and escalation
delivery receipts upsert onto their alert by id — an escalating alert
no longer triggers a full-state diff of every stored alert/case. See
`docs/SCALE_AND_OPERATIONS.md`. Drift reporting
adds per-feature PSI vs the training baseline, prediction-above-threshold
rate vs training positive rate, and **concept drift** (performance on labels
recorded *after* the champion trained — never in-sample).
`POST /api/neural/drift/check` snapshots drift history and, on drift, raises
one deduped (24h/kind) severity-7+ alert + escalation so drift is acted on.

## API

Operator JWT for everything; ingestion API keys (scope `ingest` or
`neural`) may call triage/scoring — that is how Horus Support ticketing
and other Nova apps integrate.

| Endpoint | Purpose |
|---|---|
| `GET /api/neural/status` | Engine, policy, model cards, counters |
| `GET /api/neural/models` | Current + historical model cards with metrics |
| `POST /api/neural/train` | Retrain all models (admin; `bootstrap: auto\|off\|on`) |
| `GET /api/neural/datasets` / `POST /api/neural/datasets/harvest` | Training-data inventory / harvest real labels (admin) |
| `GET /api/neural/models/versions` / `POST /api/neural/models/:kind/rollback` | Retained versions / roll back (admin) |
| `GET /api/neural/drift` | Feature/prediction drift vs training baseline |
| `GET /api/neural/evaluate` | Known-answer probes (EICAR, known-good server files) — probes, not accuracy |
| `POST /api/neural/datasets/import` | Import labeled samples (admin) |
| `POST /api/neural/score/event` | Severity decision for one record |
| `POST /api/neural/score/file` | Malware verdict for `contentBase64` (server `BODY_LIMIT`, default 2 MB request body; raise it for larger samples) |
| `POST /api/neural/score/batch` | Score up to 500 records |
| `POST /api/neural/triage` | Uniform triage: score + auto-handle or escalate |
| `POST /api/neural/triage/batch` | Triage a noisy stream; returns summary counts |
| `POST /api/neural/feedback` | Analyst disposition → training label |
| `GET /api/neural/actions?q=&action=` | Searchable AI action audit log |
| `GET /api/neural/suppressed?q=` | Suppressed white noise (retained, searchable) |
| `GET /api/neural/escalations` | Severity 7+ escalations + delivery results |
| `POST /api/neural/anomaly/scan` / `GET /api/neural/anomalies` | Behavioral anomaly scan |
| `POST /api/neural/compliance/suggest` | Prioritized remediation suggestion for a compliance check (`checkId`) or free-form gap |
| `POST /api/neural/enrich` | Local decision + optional labelled Gemini enrichment |
| `POST /api/neural/drift/check` / `GET /api/neural/drift/history` | Record drift snapshot; raise deduped drift alert on drift |
| `GET /api/neural/calibration` | Platt reliability + analyst-confirmed rate per severity 1–10 |
| `GET /api/neural/models/challengers` | Gate-rejected challengers retained for inspection |
| `POST /api/neural/explain` | Plain-language explanation + counterfactual for a record/file |

Alert pipeline wiring: every alert created by ingestion is triaged in
`createAlertFromEvent`. Severity ≤ 6 alerts are marked `AI-Triaged` /
`AI-Suppressed` with reasons in notes + audit trail and generate no
outbound dispatch; severity ≥ 7 keep status `New` and escalate.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `NEURAL_ENABLED` | `true` | `false` restores pre-neural dispatch behavior |
| `NEURAL_ESCALATION_WEBHOOK_URL` | system `webhookUrl` | Dedicated severity 7+ destination |
| `NEURAL_AUTO_REMEDIATE` | `false` | When `true`, severity 4–6 alerts with malicious signals auto-block the source IP (blacklist add, audited; never deletes/quarantines) |
| `NEURAL_RETRAIN_AFTER` | `25` | New analyst labels before auto-retrain |
| `NEURAL_BOOTSTRAP` | `auto` | `off` removes the synthetic seed immediately |
| `NEURAL_BOOTSTRAP_MIN_REAL_PER_CLASS` | `100` | Real samples/class at which bootstrap fully phases out |
| `GEMINI_API_KEY` | unset | Optional labelled enrichment only |
| `NEURAL_GATE_MAX_*_REGRESSION` | 0.02/0.02/0.05/0.05 | Champion/challenger gate tolerances (F1/FPR/recall/Brier) |

## Honest limits

- Bootstrap classifiers are only as good as their seed distributions
  until analyst feedback / imported labeled data grounds them; model
  cards state exactly which regime a model is in.
- Static file classification is not a replacement for the AV scanner
  (signatures/ClamAV/YARA in the agent); it is the beyond-signatures
  layer. It does not execute or unpack samples.
- Anomaly scores are relative isolation within this deployment's entity
  population, not probabilities of compromise, and need ≥ 8 entities.
- Escalation delivery depends on configured channels; unconfigured
  channels report `configured: false` instead of claiming delivery.
