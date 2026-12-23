# Phase 35 — SSRF DNS pinning + syslog source allowlist (v0.35.0)

Closes the two residual Mediums tracked in `docs/SECURITY_PENTEST_E.md`.
Design unchanged; no UI change (allowlist state is visible in the
existing `GET /api/config` `syslogStatus`).

## DNS-rebinding TOCTOU (SSRF guard)

`safeFetch` (`server/security.ts`) used to validate resolved IPs, then
hand the URL to global `fetch`, which resolved DNS again at connect
time — a hostile DNS server with a short TTL could rebind the name to
an internal address between check and connect.

Now each request (and each redirect hop) is resolved **once**,
validated (http(s) only, no embedded credentials, no
private/reserved/link-local/metadata/CGNAT answers, including
IPv4-mapped IPv6 in dotted and hex form), and connected through
`http`/`https.request` with a custom `lookup` that can only return
the validated addresses. TLS SNI + certificate validation and the
`Host` header keep the original hostname, so virtual hosting and
S3 SigV4 host signing behave as before. Credential headers are still
stripped on cross-origin redirects, 301/302/303 still convert to GET,
gzip/deflate/br bodies are decompressed, abort signals are honoured,
and response size caps still apply. The fixed-host ip-api GeoIP calls
(http-only free endpoint) now use the same pinned path with private
answers still rejected.

Operator-env-configured endpoints (OIDC issuer, Stripe base, dunning
webhook, federation children) remain operator-trusted configuration,
unchanged. When the operator enabled `NODE_USE_ENV_PROXY` (the same
switch Node's fetch uses), safeFetch tunnels through
`HTTPS_PROXY`/`HTTP_PROXY` with CONNECT to a validated IP, so pinning
holds behind a proxy too; loopback/private allowlisted targets and
`NO_PROXY` matches connect directly.

## Syslog source allowlist

Syslog has no authentication, so ingestion is now bounded by source
address (`server/siem/syslog.ts`, UDP + TCP):

- **Default:** loopback + private (RFC1918, ULA, link-local) sources
  only. Public internet sources are dropped.
- **`SYSLOG_ALLOW_IPS=203.0.113.7,198.51.100.0/24,2001:db8::/32`**
  replaces the default with exactly those IPs/CIDRs — admit a public
  branch sender, or narrow to known senders. Invalid entries match
  nothing (fail closed) and are warned in the log.
- **`SYSLOG_ALLOW_ALL=1`** restores accept-anyone for operators who
  firewall the port themselves.

`syslogStatus` (in `GET /api/config`) reports the active `allowlist`
(`"private"`, the configured entries, or `"all"`) and
`allowlistDropped`. Rate/line/connection caps are unchanged. Within
the allowlist there is still no per-sender authentication — a
compromised LAN host can inject lines; use the API-key ingest routes
where sender identity matters.

**Upgrade note:** a deployment receiving syslog from a public source
address must set `SYSLOG_ALLOW_IPS` for that sender (or
`SYSLOG_ALLOW_ALL=1`) or those lines will be dropped and counted in
`allowlistDropped`.

## Tests

`npm run test:phase34` (threat-map UI, now registered in package.json)
and `npm run test:phase35` (`scripts/phase35-ssrf-syslog-e2e.mjs`:
pinned POST/Host/redirect/gzip/abort, metadata/private/mapped
refusals, allowlist CIDR logic, and booted-server UDP/TCP
accept/drop under default and configured allowlists), plus
`test:security` and `test:phase33`.
