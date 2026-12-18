# Eyeofhorus Neural Engine + AI White-Noise Triage

Self-hosted ML inside Eyeofhorus (`server/neural/`). No external ML
service, no new runtime dependency, works fully offline and without a
Gemini key. Gemini is optional enrichment only and is always labelled.

## Severity policy (uniform across Eyeofhorus, Horus Support ticketing and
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
Models are versioned (`v1`, `v2`, …); the last 5 replaced versions keep
their weights as **rollback targets**
(`POST /api/neural/models/:kind/rollback`, reversible). **Drift
monitoring** (`GET /api/neural/drift`) compares the rolling window of
scored inputs against each card's training feature baseline (shift in
training-std units; ≥1.0 drift, ≥0.5 watch, honest insufficient-data
below 30 scored inputs) and audit-logs drift at most hourly. Weights +
snapshots + samples + action log persist in the database.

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
