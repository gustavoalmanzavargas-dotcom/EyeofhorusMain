# Horus Oracle — extractive summarization (Phase 7D-B, history/schedules 8B, delivery history/dead-letter 11A, PagerDuty/Jira channels 12)

Oracle summarizes the console's **own stored records**. Structured
summaries are always deterministic and extractive — with or without a
Gemini key — because they are an evidence record: every factual line
cites the stored record it came from (`[alert:<id>]`, `[case:<id>]`,
`[event:<id>]`, `[agent:<id>]`), and the response carries a structured
`citations` array plus numeric `facts`. Oracle never invents hosts,
scores, root cause, or actions taken. Recommended actions are
deterministic rules over those records (verify/decide wording, each
with its triggering citations); Oracle itself takes no action.

## Endpoints (authenticated; tenant-scoped; viewer may read)

| Endpoint | Summary |
|---|---|
| `GET /api/oracle/status?lang=en\|es` | Gemini configured?, severity policy, capabilities |
| `GET /api/oracle/summaries/case/:id?lang=` | Case pipeline: overview, timeline (case audit/notes + linked alerts/events), entities, MITRE, severity rationale, grounded actions |
| `GET /api/oracle/summaries/alert/:id?lang=` | Incident summary for one alert + correlated alerts (shared host/user/IP, labelled correlation, not an asserted attack chain) + linked case |
| `GET /api/oracle/summaries/shift-handover?hours=12&lang=` | Window activity (1–168 h), open severity-7+ needing human decision, open/unassigned cases, stale agents, AI-handled (1–6), posture |
| `GET /api/oracle/summaries/daily-briefing?date=YYYY-MM-DD&lang=` | One UTC calendar day (default today) with previous-day delta; future dates are honest empty days |
| `GET /api/oracle/summaries/entity?entity=<host\|user\|ip>&type=host\|user\|ip&lang=` | Entity/host/user/IP risk narrative |
| `POST /api/oracle/chat {query, lang}` | Chat intents incl. `summarize case CASE-…`, shift handover, daily briefing, entity/host risk, MITRE, investigate-first, critical, agents, cases, compliance, neural, HQL shape (EN/ES) |
| `GET /api/oracle/history?kind=&lang=&q=&from=&to=&limit=&offset=` | Persisted summary history (tenant-scoped): list + full-text search over title/text/citations/facts |
| `GET /api/oracle/history/:id` | Retrieve one persisted summary (full grounded text + citations + delivery record) |
| `POST /api/oracle/history/:id/deliver {channels}` | Re-deliver a stored summary via webhook/email/Slack/Teams/PagerDuty/Jira (operator+) |
| `GET /api/oracle/deliveries?status=&channel=&summaryId=&limit=` | Persisted delivery history for briefings/handovers (tenant-scoped; viewer may read) |
| `GET /api/oracle/deliveries/:id` | One delivery record with attempts + summary snapshot |
| `POST /api/oracle/deliveries/:id/redrive` | Redrive a dead letter against current channel config (operator+; delivered = 409, not configured = 501, nothing sent) |
| `DELETE /api/oracle/history/:id` | Delete a stored summary (admin) |
| `GET/POST /api/oracle/schedules`, `PUT/DELETE /api/oracle/schedules/:id` | Scheduled daily briefing / shift handover CRUD (viewer reads; operator writes; delete admin) |
| `POST /api/oracle/schedules/:id/run-now` | Generate + persist + deliver now (operator+) |

A case/alert/entity outside the caller's instance scope is a plain
`404` — no cross-tenant content, counts, or existence detail. All
records Oracle can cite are scope-filtered first, compliance scans
included. (Neural model/drift status in chat is deployment-global
system state, not tenant records.)

## Severity rationale

Policy (standing): neural severity **1–6 is handled autonomously by
the AI; 7+ escalates to Gustavo** for human decision. Summaries quote
the stored neural decision verbatim — severity, action, model version,
reasons, and guardrails. If no neural decision is stored on an alert,
the summary says so and does not reconstruct one.

## Entity risk score

Derived, not ML: sum of alert levels + 5 per failed stored event,
capped at 100; tiers CRITICAL ≥75 / HIGH ≥50 / MEDIUM ≥25 / LOW
otherwise — the same statistical UEBA formula as
`server/siem/engine.ts` `entityAnalytics`. The formula and its inputs
are stated in every entity summary. It is not a probability.

## Gemini

`GEMINI_API_KEY` is optional. Without it, status/chat say
**not configured** and answer extractively (`source: local-extractive`).
With it, free-form chat may use Gemini grounded on the same extractive
facts (fallback to extractive on empty/error, labelled); structured
summaries and structured chat intents stay extractive by design and
report `gemini.used: false`.

## Limits

- Extractive only: Oracle restates and counts stored records; it does
  not determine root cause or attribute activity.
- Absence of a record is not proof the estate is clean.
- Timelines cap at 50 entries (overflow counted), alert lists at
  10–20 per section, citations at 200 — caps are stated in output.
- History is capped at 1,000 summaries per instance (oldest pruned);
  the correlation cluster registry at 2,000 per instance.
- Delivery destinations resolve per tenant (phase 17B): a schedule's
  instance may override webhook/SMTP/Slack/Teams/PagerDuty/Jira
  destinations field-by-field over the deployment-global alerting
  config (`GET|PUT|DELETE /api/alerting/delivery-config/:instanceId`,
  admin-only; see `docs/PHASE17.md`). Summary content is always
  scoped to the schedule's instance, and delivery now goes to that
  tenant's destinations when configured.

## Persisted history (Phase 8B)

Every structured summary — on-demand endpoint, structured chat intent,
scheduled, or manual run — is persisted as a tenant-scoped evidence
record (`oracle-<uuid>`) with its full text, sections, citations,
facts, trigger, author, and delivery record. Responses carry
`summaryId`/`persisted`. Identical content (same kind/lang/title/text
in the same instance) deduplicates to the existing record instead of
flooding history; scheduled/manual runs always create a fresh record.
History survives restarts (database-backed state), is searchable
(`q` matches title, text, citation IDs/labels, facts), and a record
outside the caller's instance scope is a plain `404`.

## Scheduled briefings + handovers (Phase 8B)

Schedules are per-instance records:

- **Daily briefing**: `timeUtc` `HH:MM` (UTC). Runs once per UTC day
  at/after that time; enabling a schedule (or starting the server)
  after today's time runs one catch-up briefing for today, then daily.
- **Shift handover**: `everyMinutes` shift interval (1–10080, default
  720 = 12 h) with an `hours` lookback window (1–168, default 12).
  The first handover runs on the next scheduler tick after creation,
  then every interval.

The scheduler ticks with the SIEM background jobs
(`DETECTION_INTERVAL_MS`, default 60 s). Each run generates through
the same extractive pipeline, persists to history, and delivers via
the schedule's selected channels — **webhook, email (SMTP), Slack,
Teams, PagerDuty, Jira** — reusing the existing alerting
configuration (`webhookEnabled`+`webhookUrl`,
`emailNotifications`+SMTP/adminEmail, chat integrations for
Slack/Teams/PagerDuty, Jira site/email/token/project). A channel
only sends when explicitly selected on the schedule or deliver
request. Alert level thresholds do not apply to summaries, and
Jira's `autoTicket`/`minAlertLevel` govern automatic alert tickets
only — selecting the `jira` summary channel needs the Jira
credentials, not autoTicket. Every channel reports its real result
on the summary and schedule (`delivered` / `failed` /
`not-configured` with the reason); an unconfigured channel sends
nothing and says so. Empty `channels` means persist-to-history
only, stated on the record. Slack/Teams messages truncate at 3,500
chars with a pointer to the history record; webhook/email carry the
full text and citations; PagerDuty carries title/facts/citations
plus text capped at 10,000 chars, Jira files an issue whose ADF
description carries text capped at 30,000 chars (truncation stated
in EN/ES).

PagerDuty summaries are Events API v2 `trigger` events with a stable
`dedup_key` (`eyeofhorus-oracle-<summaryId>`, so retries/redrives
de-duplicate instead of paging twice) and severity derived only
from the summary facts: any severity 7+ is `critical`, any
level-12+ critical alert is `error`, otherwise `info` — a routine
briefing explicitly routed to PagerDuty does not page as an
incident it is not. The endpoint defaults to
`https://events.pagerduty.com/v2/enqueue`;
`PAGERDUTY_EVENTS_URL` (server environment only, never API/UI
settable) overrides it for the EU region. Jira summaries are REST
`POST /rest/api/3/issue` creates with basic auth (user email + API
token), the configured project/issue type, and are deliberately
not auto-retried (a retry can file a duplicate issue); PagerDuty
retries transient failures like the webhook family. Routing
key/token/Authorization values are redacted from every delivery
result, history record, and API response, even if the destination
echoes them back. Without the operator's routing key / Jira
credentials both channels report honest `not_configured` and send
nothing. SOAR playbooks can also target both explicitly with
`{type:'pagerduty'}` / `{type:'jira'}` actions (recorded in the
same delivery history; see `docs/INTEGRATIONS.md`).

## Delivery history + dead letters (Phase 11A, hardening 13)

Every *configured* briefing/handover dispatch (scheduled, run-now, or
re-deliver) is recorded in the same persistent delivery store as alert
dispatches, as kind `oracle-summary`, with per-attempt results and a
trimmed summary snapshot for re-sending (destination secrets are never
stored; redrive always uses the channel's current configuration and
honors its enabled/configured toggles). A final failure after retries
is a **dead letter** (`statusLabel: dead_letter` on the dispatch
result), visible at `GET /api/oracle/deliveries` (tenant-scoped,
viewer-readable) and in the admin history
(`GET /api/alerting/deliveries?kind=oracle-summary`). Redrive via
`POST /api/oracle/deliveries/:id/redrive` (operator+) or the admin
route appends its outcome to the same record and mirrors the attempt
onto the summary's `deliveryAttempts`; re-driving a delivered record
is refused (409), and a channel that is no longer configured sends
nothing and says so (501). Unconfigured channels are never recorded as
attempted — they report `not_configured` on the summary/schedule
instead of inventing history. Retention is 200 records per kind-group,
so Oracle briefings cannot evict the alert dead-letter queue.
Phase 13: redrives of one record are serialized in-process — concurrent
redrives send exactly once and the rest are refused 409 (no duplicate
Jira issues/emails); webhook/Slack/Teams destination URLs (themselves
secrets) and the SMTP password are redacted from results/history when
a destination echoes them; email subjects are RFC 2047 encoded and
plain bodies base64; a redrive of a snapshot whose text was capped
when recorded says so in the delivered text (EN/ES) instead of
silently sending a truncated briefing as whole. Mock-verified by
`scripts/phase13-reporting-oracle-e2e.mjs`
(`npm run test:phase13-reporting-oracle`).

## Console

The existing Horus Oracle view (design unchanged) has chips in the
existing quick-query row — **Shift handover summary**, **Daily SOC
briefing**, and **Summary history** (lists saved summaries with
delivery status) — in the console language (EN/ES). Case/alert/entity
summaries are reachable by asking in chat (e.g. “Summarize case
CASE-…”) or via API; schedules are managed via API.

## Verification

`npm run build && node scripts/oracle-summaries-e2e.mjs`
(`npm run test:oracle`): seeds real alerts/case/agent through the API
on a throwaway DB with no Gemini key and checks empty state, grounded
citations (every citation resolves to a stored record), timeline /
entities / MITRE / severity rationale, handover, briefing, entity
risk, EN/ES, chat intents, tenant isolation, viewer read-only, and
restart persistence.

`node scripts/oracle-correlation-scale-e2e.mjs`
(`npm run test:oracle-correlation`): history persistence/dedupe/
search/retrieve, schedule validation, honest not-configured delivery,
scheduled daily briefing + handover with real delivery to local
webhook/SMTP/Slack/Teams receivers, ES schedule, tenant/viewer
isolation, 5,000-alert correlation timing/pagination, stable cluster
IDs across growth + restart (see `docs/CORRELATION.md`).

`node scripts/oracle-pagerduty-jira-e2e.mjs`
(`npm run test:oracle-pagerduty-jira`, mock-verified): local
PagerDuty Events API v2 + Jira REST mock receivers check honest
not-configured, payload shape/basic auth, scheduled + re-deliver +
ES delivery, failure -> dead-letter -> redrive for both channels
(incl. redrive while unconfigured sending nothing), secret
redaction, SOAR pagerduty/jira actions, tenant/viewer isolation,
and restart persistence. Live delivery still needs the operator's
PagerDuty routing key and Jira site/email/token/project.
