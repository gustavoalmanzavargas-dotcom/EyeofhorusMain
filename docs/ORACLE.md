# Horus Oracle — extractive summarization (Phase 7D-B)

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
- Summaries are computed on demand from current stored records; they
  are not persisted, scheduled, or emailed. (Scheduled reporting is a
  separate surface.)

## Console

The existing Horus Oracle view (design unchanged) gains two chips in
the existing quick-query row — **Shift handover summary** and
**Daily SOC briefing** — which append the grounded summary to the chat
in the console language (EN/ES). Case/alert/entity summaries are
reachable by asking in chat (e.g. “Summarize case CASE-…”) or via API.

## Verification

`npm run build && node scripts/oracle-summaries-e2e.mjs`
(`npm run test:oracle`): seeds real alerts/case/agent through the API
on a throwaway DB with no Gemini key and checks empty state, grounded
citations (every citation resolves to a stored record), timeline /
entities / MITRE / severity rationale, handover, briefing, entity
risk, EN/ES, chat intents, tenant isolation, viewer read-only, and
restart persistence.
