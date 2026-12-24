# Phase 38 — outbound response-body caps (v0.38.0)

Design unchanged; no UI change. Closes sandbox-fixable production
gaps found auditing every outbound HTTP response-body read.

## The gap

`safeFetch` rejected a response whose declared `Content-Length`
exceeded the cap, and most callers streamed through
`readBodyCapped`. But several paths buffered the whole body with
`res.json()` / `res.text()` / `res.arrayBuffer()` — no limit at all,
and a chunked (no `Content-Length`) or gzip-expanding upstream
bypassed the header check everywhere else. A compromised or
misbehaving upstream could OOM the console or the endpoint agent:

- OIDC discovery / JWKS / token responses (`server/oidc.ts`)
- Stripe API responses, federation child summary polls, and the
  billing dunning webhook response (buffered, never read)
  (`server/platform.ts`)
- ip-api GeoIP batch responses (`server/threatFeed.ts`,
  `server/siem/scaleDepth.ts`) and the S3 cold-archive read-back
  (`res.arrayBuffer()` under a 512 MB header-only check)
- Agent: console API responses (fetch and pinned-TLS socket paths),
  MalwareBazaar hash feed, YARA rule downloads, signed update
  manifest, update-server report response
  (`agent/eyeofhorus-agent.mjs`)

## The fix

`server/security.ts` gains `readBytesCapped` / `readJsonCapped`;
`readBodyCapped` now streams through them. The cap is enforced on
bytes actually received, cancelling the stream past the limit.
Caps: OIDC/Stripe/federation 1 MB, GeoIP 2 MB, S3 read-back keeps
its 512 MB budget but stream-enforced; dunning/update-report
webhook bodies are cancelled unread. The agent gets the same
streaming reader (`readTextCapped`): console API 16 MB (both fetch
and pinned-socket paths), hash/YARA feeds 8 MB, update manifest
512 KB. Oversize is an honest refusal/error state, never partial
data treated as real.

Also: the evidence ZIP writer (`server/zip.ts`) dropped only leading
slashes from entry names; `../`, `.` and drive-letter segments are
now dropped too, so an entry name can never escape the extraction
directory (current callers use fixed names — defence in depth).

## Honest limits (unchanged)

Windows/macOS installers/agents are unsigned/un-notarized and still
need real-machine test runs; the own CA is internal trust only (no
SmartScreen/Gatekeeper); integrations/SAML remain not-configured
until their URLs/keys/IdP are provided. Linux self-hosted / Linux
endpoints only for production claims.

## Tests

`npm run test:phase38`
(`scripts/phase38-outbound-body-caps-e2e.mjs`): static guards that
no outbound path buffers via `res.json()/text()/arrayBuffer()`;
booted console against a mock upstream streaming a 1.5 MB chunked
(no `Content-Length`) JSON body — federation child summary is not
accepted, OIDC discovery start fails cleanly, console stays healthy
after both. Plus `test:security`, `test:phase37`, `test:phase36`.
