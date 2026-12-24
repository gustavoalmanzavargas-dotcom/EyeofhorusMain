# Phase 39 — raw-protocol socket caps (v0.39.0)

Design unchanged; no UI change. Closes sandbox-fixable production
gaps found auditing every non-HTTP socket client, continuing phase
38's outbound-body caps.

## The gap

Phase 38 capped outbound HTTP response bodies while streaming. The
raw-protocol socket clients still buffered without limit, so a
misbehaving or compromised upstream server could OOM (or, via nested
BER, stack-overflow) the console:

- **IMAP archive sync** (`server/archive.ts`): the response buffer and
  the fetched-message list grew unbounded for the whole 60 s sync
  window; a literal header could declare any size and the client
  buffered toward it. Uploads were capped at 25 MB, IMAP was not.
- **LDAP login client** (`server/ldap.ts`): one PDU was capped at
  16 MB, but the pending buffer and the collected response PDUs were
  not, and BER nesting recursed without a depth limit.
- **AD identity poll** (`server/identityPoll.ts`): no length cap at
  all — indefinite lengths, giant declared lengths, unbounded pending
  buffer, queued messages and search entries (the requested size
  limit was trusted), unbounded BER nesting, and a timed-out waiter
  stayed registered and consumed a later message.
- **SMTP alert sender** (`server/siem/alerting.ts`): the reply buffer
  grew until a final reply line arrived; the socket timeout is
  inactivity-based, so a flooding server kept it alive.
- **Pentest banner grab** (`server/pentest.ts`): whole chunks were
  appended before the 1 KB banner cap was applied.
- **https-proxy CONNECT** (`server/security.ts`): neither the 16 KB
  response cap nor the timeout the plain-proxy path already had.

## The fix

Caps enforced while receiving; oversize is an honest refusal/error
state, never partial data treated as real:

- IMAP: 25 MB per message (matching the upload cap, refused from the
  literal header before buffering), 128 MB total per sync, message
  count bounded by the requested limit, 1 MB response-line cap.
- LDAP login: 32 MB pending-buffer cap, 10,000 PDUs / 32 MB per
  request, BER depth 32 and 65,536 elements per node.
- AD poll: 16 MB BER message cap (indefinite/giant lengths refused
  from the header), depth/element caps, bounded pending buffer,
  1,024 queued messages, 5,000 search entries (size limit 1,000 was
  requested; a server ignoring it gets an honest refusal), timed-out
  waiters removed.
- SMTP: 64 KB reply-buffer cap. Banner grab keeps only its 1 KB cap.
  https-proxy CONNECT: 16 KB cap + 15 s timeout, same as plain proxy.

## Honest limits (unchanged)

Windows/macOS installers/agents are unsigned/un-notarized and still
need real-machine test runs; the own CA is internal trust only (no
SmartScreen/Gatekeeper); integrations/SAML remain not-configured
until their URLs/keys/IdP are provided. Linux self-hosted / Linux
endpoints only for production claims.

## Tests

`npm run test:phase39` (`scripts/phase39-socket-caps-e2e.mjs`):
static guards for every cap; booted console against a mock IMAP
server (normal sync still archives; a 99 MB declared literal and a
newline-free greeting flood are refused cleanly) and a mock SMTP
server flooding multiline replies (test-send fails with the size
cap, console stays healthy). Plus `test:security`, `test:phase38`,
`test:phase37`, `test:ldap`.
