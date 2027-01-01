# Phase 68 (v0.68.0) — Oracle model catalog/tiers + automation builder

## Oracle AI tiers

Basic Oracle (deterministic extractive, cited) is always available and
needs no model, key, or GPU. An operator may additionally download one
pinned GGUF model from the catalog and run it locally with the bundled
llama.cpp `llama-server` sidecar (CPU + Vulkan builds, b12805, digests
pinned in `installer/linux/build.sh`; localhost only, random internal
API key, bounded queue, circuit breaker to basic):

- **GPU tier** when a detected GPU has enough free VRAM for the chosen
  model (full offload; claimed only when the runtime log shows layers
  actually offloaded and a real completion probe answers).
- **RAM tier** when system RAM (cgroup limit respected) passes the
  model's total/available gates, leaving headroom for Horus/Postgres.
- **Basic** otherwise, with the exact reason shown. Forcing GPU/RAM in
  settings never fakes the tier: a failed gate falls back and says so.

Catalog (`GET /api/oracle/models`, Oracle view): Qwen3 4B (default) and
8B, Llama 3.2 3B, Mistral 7B Instruct v0.3, Gemma 3 4B IT, Phi-4 Mini,
SmolLM3 3B — each with family, size, fit for the detected hardware,
best-fit recommendation, pinned upstream revision + file bytes +
SHA-256, and license. Downloads are operator-initiated, resumable,
size- and SHA-256-verified, atomically renamed; failure leaves basic
Oracle untouched. Horus never bundles or redistributes weights.

Licenses: Qwen/Mistral/SmolLM Apache-2.0 and Phi MIT are permissive.
Llama 3.2 (Community License + AUP; >700M MAU needs a Meta license;
"Built with Llama" attribution shown) and Gemma 3 (Gemma Terms of Use +
Prohibited Use Policy) require explicit operator acceptance, recorded
with who/when, before download is allowed (403 otherwise).

Installer: `--oracle-ai=auto|basic|gpu|ram`, `--oracle-model=<id>`,
`--oracle-download` (first-boot download, never blocks install or
first-admin setup), `--oracle-accept-license=<id>`. Models live in
`$DATA_DIR/oracle-models`, preserved across upgrades; uninstall keeps
data unless `--remove-data`.

Severity policy unchanged on every tier: AI autonomous severity 1–6,
7+ escalates to Gustavo/human. The local model is advisory, grounded
on cited evidence, secrets redacted, logs treated as data not
instructions; structured summaries stay extractive.

## Automation builder + agent tasks

n8n-like automations inside Horus (`horus.automation/v1` JSON):
node catalog with side-effect class + minimum approval gate (gates can
be raised, never lowered; unsupported catalog nodes are labelled and
rejected at validation), AI draft from a plain-language ask
(template/rule-based on basic tier, labelled as such), dry-run
(reads real, writes stubbed with the gate that would fire), human
publish (dry-run required or audited override) with plain-language
gate summary, enable, manual/alert/schedule triggers, dedup + hourly
caps, run history, approvals inbox (desktop + mobile, severity-sorted,
expiry, rejection is terminal for the run). Disruptive actions
(isolate endpoint via Sentinel command channel, block IP) are per-run
approval; at severity 7+ every write needs Gustavo/admin approval and
nothing runs autonomously. AI can never publish, enable, bind
credentials, or lower a gate. Oracle agent tasks are bounded,
evidence-cited, read-only; write actions go through automations +
approvals.

Mobile: approvals and Oracle tier/model status stack first, touch
targets ≥40px, cards instead of tables; same console in the
Android/iOS shells.

## Verification

`scripts/phase68-oracle-automation-e2e.mjs` (`npm run test:phase68`
after `npm run build`), functional only: catalog pins/licenses/fit,
honest basic status, Llama/Gemma download refusal before acceptance,
forced-GPU fallback, AI draft → dry-run stubbing → publish gate →
run pauses for approval → admin approvals → isolate queued, gate
lowering rejected, agent task + chat on basic, version/sidebar.

## Honest limits

Sandbox has no GPU and insufficient RAM headroom for a real model run,
so GPU/RAM inference is **not claimed verified here** — tier logic,
gates, download verification, and fallback are tested; a real
GPU/RAM probe on Gustavo's hardware (16 GB plan qualifies for the
4B-class models; current 6 GB container stays basic) is the
confirmation. Vulkan sidecar needs a Vulkan driver + GPU passthrough
in the container/VM; without it the load probe fails and basic stays
active with the reason shown. Windows/macOS installers do not bundle
the llama runtime yet (basic + Gemini paths unchanged there).
Not full production; 2-month trial offerable once Gustavo upgrades
and tests his container.

## JIT SSO tenant landing + Horizon provision contract

Rebased onto v0.67.0 mobile main and renumbered v0.68.0 (both had
claimed v0.67.0). Oracle/automation above is unchanged in behavior.

- Signed tenant claim decides landing workspace: OIDC `horus_tenant`
  claim (OIDC_TENANT_CLAIM), SAML `horus_tenant` attribute
  (SAML_TENANT_ATTRIBUTE), LDAP `horusTenant` attribute
  (LDAP_TENANT_ATTRIBUTE). JIT accounts are created scoped to exactly
  the claimed tenant, never `default`/master. Existing accounts whose
  workspace does not match the claim are refused (no session, audited
  `auth.*.tenant-refused`). Unknown/suspended/deprovisioned tenants
  are refused. In cloud mode (HORUS_CLOUD_MODE /
  HORIZON_PROVISION_ENABLED / SSO_REQUIRE_TENANT_CLAIM) the claim is
  mandatory and a `default` claim is refused; legacy single-tenant
  installs without a claim keep landing in `default`.
- Horizon provision contract (Horus side, cloud-only):
  POST /api/horizon/provision (service credential
  HORIZON_SERVICE_TOKEN, Idempotency-Key required; same key+payload
  replays the same tenant, same key+different payload 409, master
  workspace never provisioned), GET /api/horizon/tenants/:id,
  POST .../suspend|resume|deprovision. Suspend/deprovision disables
  tenant accounts and revokes live sessions (token-version bump);
  resume re-enables accounts suspended by Horizon. Optional
  adminEmail creates a client-admin scoped to the tenant only; an
  existing account in another workspace is never moved (409).
- Embed: HORIZON_EMBED_ORIGINS exact origins only (wildcards dropped)
  drive CSP frame-ancestors; unset keeps frame-ancestors 'none'.
- Tests: scripts/phase68-jit-horizon-e2e.mjs (mock IdP, claimed-tenant
  landing, master invisible, cross-tenant/missing/unknown/master
  claim refusals, idempotent provision, suspend/resume/deprovision
  session revocation). Horizon-side spec was not present locally;
  confirm this contract against Nova Horizon before cloud launch.
