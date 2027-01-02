# Runbook: operations & escalation (severity 1–6 AI / 7+ Gustavo)

The operating model for Horus alerts, incidents, and support tickets
across Cyverax Horus Shield, Horus Support, and Cyverax Nova software.
Implementation detail: `docs/NEURAL_ENGINE.md`. Delivery context:
`docs/runbooks/CYVERAX_SUITE_DELIVERY.md`.

**Honest status:** the AI triage below is built and running in Horus
(neural severity scoring, guardrails, audit log, escalation
delivery). The human side is Gustavo. There is no staffed 24/7 SOC
yet; this runbook is written so a second operator can slot in
without changing the model, and so clients are never told a human
reviewed something the AI handled.

## Severity model (uniform, 1–10)

Every alert / event / ticket is scored severity **1–10**:

- **1–6 — AI handles it autonomously.** Auto-triage, dedupe,
  suppress-with-audit for white noise, safe auto-remediation where
  enabled (e.g. auto-block of a malicious source IP at severity 4–6
  only when `NEURAL_AUTO_REMEDIATE=true`; never deletes/quarantines
  on its own). No outbound alert noise is generated.
- **7+ — escalates to Gustavo** with full context: the record,
  reasons, guardrails hit, top contributing features, model version.
  Delivered over every configured channel (webhook, Slack, Teams,
  PagerDuty, Jira, email) plus the dedicated escalation webhook
  (`NEURAL_ESCALATION_WEBHOOK_URL`). Unconfigured channels report
  `configured: false` — a silent channel is a configuration bug to
  fix, not a delivered escalation.

Guardrails the model cannot override: critical-indicator keywords,
blacklisted sources, and source level ≥ 12 force severity ≥ 7
(level ≥ 14 forces ≥ 9); known-noise patterns at low level cap at 3;
repeat storms re-score upward so persistent noise can still escalate.

**Nothing is silently dropped.** Suppressed items keep their full
record (`AI-Suppressed`), stay searchable
(`GET /api/neural/suppressed`, normal event search), and every AI
action is in the audit log (`GET /api/neural/actions`). If a client
asks "did you see X?", the answer is always findable.

## What Gustavo does on a 7+ escalation

1. **Acknowledge** in the console (alert ack preserves the record;
   never delete evidence to clear a queue). Open/attach the SOC case
   (critical alerts auto-create cases; check SLA timer).
2. **Scope:** which client/instance, which endpoints, first/last
   seen, related alerts (incident graph), agent health of affected
   hosts, whether auto-isolate already fired.
3. **Contain** as needed via the command channel: isolate host
   (release from console when clean), quarantine file, kill process,
   block IP. Verify each command's reported result — a queued or
   failed command is not containment. Failed isolation raises its
   own alert; treat the host as not isolated until proven.
4. **Eradicate/recover:** patch via agent (verified after), rollback
   canary snapshots, restore from Tier 3 backup if needed
   (restore-test first if time permits).
5. **Communicate:** client contact informed per contract (what
   happened, what was contained, what is still unknown). No
   speculation presented as fact; unknowns named as unknowns.
6. **Close the loop:** disposition recorded (true/false positive) —
   this is training data (`POST /api/neural/feedback`); case notes
   completed; if the AI scored it wrong, say so in the disposition
   so the model learns. Post-incident note for severity 9–10.

Response-time honesty: until staffing exists, do not publish SLA
numbers the single-operator model cannot meet. Contract language
must match this runbook.

## Daily / weekly operations checklist

Daily (automated where possible, eyeballed by Gustavo):
- [ ] Escalations queue (`GET /api/neural/escalations`) — every 7+
      acknowledged or acted on; none aging silently.
- [ ] Agent health across clients (`GET /api/master/agent-health`):
      offline, stale signatures, isolated hosts still isolated.
- [ ] Ingestion: each client's log sources reporting; silence =
      investigate.
- [ ] Backup last-run + failures per instance.

Weekly:
- [ ] AI actions audit spot-check (`GET /api/neural/actions`):
      suppressions sane, no client-visible miss.
- [ ] Model cards / drift (`GET /api/neural/models`,
      `GET /api/neural/drift`): bootstrap vs real-data regime known;
      retrain/rollback decisions recorded.
- [ ] Open cases vs SLA; pentest findings aging (Enterprise);
      license usage vs limits; update rollout compliance.
- [ ] Support tickets: Horus ↔ Horus Support sync healthy, no
      ticket stuck in the outbox queue.

Monthly: per the suite delivery playbook (client reports,
restore-tests, billing export, renewal lookahead).

## When the AI is wrong

- **Missed escalation (real incident scored ≤6):** treat as an
  incident about the system, not just the event. Record disposition,
  check guardrails (should a keyword/level rule have forced ≥7?),
  harvest the label, retrain, and note it in the client report if it
  affected them. Never quietly widen suppression to make queues
  look clean.
- **False escalation (noise scored 7+):** disposition as false
  positive; check repeat-storm re-scoring and noise patterns before
  touching thresholds.
- **Model drift / bad retrain:** roll back
  (`POST /api/neural/models/:kind/rollback` — reversible), then
  investigate with the model card metrics. Bootstrap-trained metrics
  describe seed+real performance, not field accuracy; quote them
  that way internally and never to clients as detection rates.

## Escalation beyond Gustavo

Until a second operator/SOC exists, the escalation chain is:
AI (1–6) → Gustavo (7+) → client contact + external help as the
incident requires (client's own IT, insurer's incident panel, law
enforcement for criminal matters). Record who was engaged and when.
If Gustavo is unreachable, configured channels keep firing and
auto-isolate/auto-remediate guardrails still act — that is the
designed degraded mode, and its limits belong in the contract.

## Ticket severity parity

Horus Support tickets use the same 1–10 model via the uniform triage
API (`POST /api/neural/triage`, API-key scope `neural`): routine
tickets are AI-handled/drafted, severity 7+ tickets reach Gustavo
with the client/device/incident context attached. A ticket about a
security incident inherits the incident's severity — never let a
7+ incident sit in a support queue scored as routine.
