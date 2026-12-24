# Phase 37 — export/output encoding audit (v0.37.0)

Design unchanged; no UI change. Closes sandbox-fixable production
gaps found auditing every line-oriented / spreadsheet / download
export surface.

## CSV formula injection (`server/security.ts` shared `csvCell`)

The client value-report CSV built cells with a local quoter that had
no formula guard, and the asset-register CSV had a weaker local
guard (missed space/tab-led and `|`/`%`-led cells). A client name,
rule name, asset name/owner/note starting `=`, `+`, `-`, `@` (even
after spaces) executed as a spreadsheet formula when an operator or
client opened the export. Both now use the shared `csvCell` already
used by compliance/billing exports.

## Audit CEF/syslog log forging (`server/platform.ts`)

`auditToSyslog` interpolated actor/action/detail/id/timestamp/
hostname raw: a newline in any audit field (e.g. a report client
name, which lands in the audit detail) forged extra syslog records
in both the `.syslog` export and the forwarded TCP/UDP stream.
Now every field is single-lined (`singleLine` in
`server/security.ts`), structured-data values get RFC 5424
backslash escaping (`"`, `\`, `]`), timestamp is re-serialised from
a parsed date, hostname/message-id are space-free, and facility is
clamped to 0–23. CEF fields use the same single-lining. CEF and the
federation summary also reported a stale hardcoded version
`0.27.0`; both now report the real package version (`appVersion()`,
read from `package.json` in the repo/bundle layout).

## Evidence download headers (`server/clientSoc.ts`)

Evidence filename/Content-Type were uploader-chosen and echoed into
response headers with only `"` stripped from the filename: CRLF in
either made Node throw on `setHeader`, permanently breaking that
evidence download (500), and `text/html` could be stored as the
type. Upload now stores `safeDownloadFilename`/`safeContentType`
(strict type/subtype, never `text/html`, else octet-stream), and
download re-sanitises so legacy records are safe too, with
`Cache-Control: no-store`.

## mbox export (`server/archive.ts`)

A message body line starting `From ` split the mbox export into a
forged extra archived message. Export now applies mboxo escaping
(`>From `, preserving existing `>` quoting).

## Release hygiene

Agent packaging scripts (`build-linux-tarball.sh`,
`build-linux-deb.sh`, `build-macos-pkg.sh`,
`build-windows-exe.sh`) fell back to a stale `0.27.0` version when
`package.json` could not be read, silently mislabelling bundles;
they now honour `$VERSION` or read `package.json` and fail loudly.
Windows installer README example no longer names a stale version.

## Honest limits (unchanged)

Windows/macOS installers/agents are unsigned/un-notarized and still
need real-machine test runs; the own CA is internal trust only (no
SmartScreen/Gatekeeper); integrations/SAML remain not-configured
until their URLs/keys/IdP are provided. Linux self-hosted / Linux
endpoints only for production claims.

## Tests

`npm run test:phase37`
(`scripts/phase37-export-encoding-e2e.mjs`): booted console —
report generated with a formula/newline client name (CSV cell
neutralised, audit syslog/CEF exports contain no forged line and
CEF carries v0.37.0), evidence uploaded with CRLF filename +
`text/html` type downloads safely as octet-stream with a clean
filename, archived message with a `From ` body line exports mbox
with `>From ` escaping; static checks that no stale `0.27.0`
fallback remains and both CSV exports use the shared guard. Plus
`test:security`, `test:phase36`, `test:phase35`.
