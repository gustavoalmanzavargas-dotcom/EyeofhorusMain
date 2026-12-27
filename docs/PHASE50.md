# Phase 50 — Client self-install binding lifecycle (v0.50.0)

Design unchanged. No fake data.

Client admins could mint agent binding (self-install) tokens for
their own workspace since phase 45, but could not see or kill them:
there was no list endpoint and revoke was master-only, so a leaked
token waited on Gustavo. Bindings also accumulated without bound,
minting gave no seat/license readiness signal, revokes wrote no
audit entry, and the trial-expiry audit sweep could stack concurrent
runs (hourly timer + boot + lazy usage/trial reads).

## Binding list + scoped revoke

- `GET /api/master/clients/:instanceId/bindings` — workspace admins
  (master for any workspace, client admin for their own; viewers and
  operators get 403, cross-tenant 403). Metadata only: `jti`,
  instance, license id, label, `status` (`active`/`expired`/
  `revoked`), created/expires/revoked timestamps and actors. The
  signed token itself is never stored, so it cannot leak from the
  list. Response caps at 100 rows and carries total, per-status
  counts, and the active/retained limits.
- `POST /api/master/bindings/:jti/revoke` — no longer master-only
  (the phase-47 master-only gate in `server.ts` is removed; the
  handler scopes it). A client admin revokes tokens in their own
  workspace immediately; the master revokes any. Unknown and
  other-tenant tokens answer the identical `404 Binding not found`,
  so cross-tenant existence is never leaked. Repeat revoke is
  idempotent (`alreadyRevoked: true`). The first revoke is audited
  as `binding_revoked` (actor + workspace, audit capped at 500) and
  records `revokedBy`. A revoked token's download links return 401
  and its enrollment credential is refused; already-enrolled devices
  keep working.

## Bounded bindings

- At most **20 active** binding tokens per workspace
  (`BINDING_MAX_ACTIVE_PER_INSTANCE` override). Minting past the cap
  is refused **429** with revoke/expire guidance; existing tokens
  keep working and are never silently evicted. Revoking or expiry
  frees a slot.
- Expired/revoked records older than **30 days** are pruned on mint.
  Total retained records cap at **500** (`BINDING_MAX_RETAINED`
  override): oldest expired/revoked records prune first, and if
  every retained record is active the mint fails closed with 429
  instead of evicting a live token. Caps are checked inside the
  store mutation, so concurrent mints cannot race past them.

## Mint readiness

Minting before a license exists is intentional staging (installer
prepared, then the master issues the trial/paid license), so it is
still **201** — but the response now carries `readiness`
(`licenseStatus`, `licensed`, `devices {enrolled, limit, remaining,
atLimit}`, `overagePolicy`, `warning`) plus a top-level `warning`
and the new binding's metadata. The warning is explicit when
enrollment would not be admitted right now:

- no active trial/paid license: the installer will enroll only after
  the master admin issues a trial/paid license; there is no free
  tier (Horus has no 15-device lock — that is NexusRMM-only);
- endpoint limit reached with `refuse` overage policy (trials
  always refuse overage).

Trial-expired minting stays 403. With a trial/paid license and seats
remaining, `warning` is `null` and `remaining` is exact.

## Trial-expiry audit single-flight

`auditTrialExpiries()` coalesces concurrent callers (hourly sweep,
boot, usage/license-status/trial reads, trial create/extend) onto
one in-flight run, clearing in `finally` so a failure never wedges
later sweeps. Expiry auditing stays exactly-once per trial and the
phase-49 notice sweep keeps its own guard and dedup. License history
is capped at the last 100 entries on the expiry-audit path.

## Verification

`scripts/phase50-binding-lifecycle-e2e.mjs` (`npm run test:phase50`,
small caps via env override): pre-license staging mint + warning +
enrollment refused, scoped metadata-only list, cross-tenant list
403, cross-tenant/unknown revoke identical 404, viewer denied,
paid/trial readiness clearing, at-limit warning, active-cap 429 with
existing token still working, client self-revoke killing download
(401) and enrollment with one audit entry, mint-after-revoke,
master list/revoke + idempotent repeat, retained-cap pruning of the
oldest revoked record with active tokens retained, and 10 concurrent
trial/usage reads. Phase 45/46/48/49 regressions and the phase-47
expectation updated for scoped revoke.

Limits unchanged: Windows/macOS installers unsigned/un-notarized and
untested on real hardware, own CA is internal trust only, not full
production.
