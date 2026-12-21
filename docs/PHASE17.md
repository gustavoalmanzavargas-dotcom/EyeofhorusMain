# Phase 17 — SAML encrypted assertions + Single Logout, per-tenant delivery, offsite backup

## 17A SAML encrypted assertions + Single Logout (`server/saml.ts`)

Encrypted assertions:

- `SAML_SP_ENCRYPTION_KEY` + `SAML_SP_ENCRYPTION_CERT` (PEM or bare
  base64, both or neither — a half pair refuses the whole SAML config,
  same rule as the signing pair). The cert is advertised in SP metadata
  as `KeyDescriptor use="encryption"` with the AES-GCM/CBC methods the
  decryption library supports.
- `EncryptedAssertion` responses are decrypted inside
  `@node-saml/node-saml`; the assertion inside must still be signed and
  pass issuer/audience/InResponseTo/replay checks. Encryption never
  substitutes for the signature.
- `SAML_REQUIRE_ENCRYPTED_ASSERTIONS=true` refuses plaintext assertions
  outright (and refuses the config if no decryption key pair is set,
  so the misconfiguration is loud instead of locking everyone out).
- `GET /api/auth/saml/status` reports `encryptedAssertions`,
  `requireEncryptedAssertions`, `singleLogout`.

Single Logout:

- `SAML_SLO_URL` (IdP SLO endpoint, HTTPS; loopback HTTP for tests)
  enables SLO. `SAML_SLO_CALLBACK_URL` defaults to
  `<PUBLIC_BASE_URL>/api/auth/saml/slo` and is advertised in metadata
  as `SingleLogoutService`.
- SP-initiated: `POST /api/auth/saml/logout` with the session bearer
  token (authenticated in-handler, since the `/auth/saml/` prefix is
  IdP-facing). Every local session is revoked first, then the response
  carries `logoutUrl` — the IdP Redirect-binding LogoutRequest with
  the NameID/SessionIndex captured at login, signed when
  `SAML_SP_PRIVATE_KEY` is configured. Without `SAML_SLO_URL` it still
  revokes local sessions and says plainly the IdP session was not ended.
- IdP-initiated: `GET|POST /api/auth/saml/slo` accepts signed
  LogoutRequests (Redirect query signature or POST enveloped
  signature; unsigned/badly signed messages are refused), revokes that
  account's local sessions, and returns the LogoutResponse redirect to
  the IdP. Signed LogoutResponses answering a LogoutRequest this
  process issued (single-use InResponseTo) redirect to
  `/?sso_logged_out=1`; replays are refused.
- Limits: SAML session bindings (NameID/SessionIndex) are in-memory —
  a restart forgets SessionIndex, so SP-initiated logout then sends
  NameID only; local revocation is unaffected. No encrypted NameID in
  LogoutRequests. Live IdP verification needs the operator's IdP app
  registration (mock-IdP E2E only, like the rest of SAML).

## 17B Per-tenant delivery config (`server/deliveryConfig.ts`)

Alert and Oracle-summary destinations were deployment-global; each
instance (tenant) can now override them field-by-field:

- `GET /api/alerting/delivery-config` — every instance, its source
  (`tenant` override vs `global`), masked override, channel status.
- `GET|PUT|DELETE /api/alerting/delivery-config/:instanceId` —
  admin-only. PUT merges whitelisted fields
  (`webhookUrl`, `webhookEnabled`, `alertThresholdLevel`,
  `emailNotifications`, `adminEmail`, `chat{...}`, `jira{...}`,
  `email{...}`); unknown fields and non-HTTPS (non-loopback) URLs are
  refused 400. `{field: null}` removes a field (back to inheriting
  global); DELETE removes the whole override.
- Resolution is presence-based: a present field wins over global,
  including explicit `false`/empty — a tenant can deliberately disable
  a channel the global config enables. Absent fields inherit global,
  so existing deployments behave exactly as before.
- Secrets (webhook/chat URLs, PagerDuty key, Jira token, SMTP
  password) are masked in every response including `GET /api/config`;
  masked/empty updates never overwrite a stored secret.
- Resolution applies everywhere delivery happens, keyed by the
  record's instance: alert dispatch (incl. neural escalation + SOAR
  notify/webhook/pagerduty/jira), Oracle summary dispatch (scheduled,
  manual, redrive), test-sends (`instanceId` in body/query, else the
  caller's instance scope), and dead-letter redrive (the record's
  tenant's current config — never another tenant's destinations).
- Overrides persist in `systemConfig.deliveryByInstance` (database KV
  with the rest of system config; no new table).

## 17C Scheduled Tier-3 offsite backup (PR #93)

Scheduled offsite backup to S3/LightNas with verified upload, remote
restore-drill, honest not-configured, retention/delete orphan guard.
See `docs/SUITES.md`.

## Verification

`scripts/phase17-saml-delivery-e2e.mjs` (38 checks, mock IdP signing +
encrypting real assertions, local delivery receivers): plaintext
refusal under require-encrypted, encrypted login, metadata
encryption/SLO advertisement, SP-initiated SLO (NameID+SessionIndex,
signed, local revocation), signed LogoutResponse + replay refusal,
unsigned IdP logout refusal with session survival, signed IdP logout
Redirect + POST bindings with revocation; tenant override
store/mask/RBAC/validation, tenant A alert → tenant A webhook+Slack
only, tenant B disabled → nowhere, default → global, test-send and
Oracle summary tenant resolution, dead-letter redrive to tenant,
override removal back to global.
