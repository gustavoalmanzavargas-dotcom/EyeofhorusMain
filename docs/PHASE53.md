# Phase 53 — BloodHound-lite / Sigma / enrichment / flow depth (v0.53.0)

Gustavo directive (2026-12-28): Horus must cover the 24 SOC L1–L3
tools and the relevant network tools; keep working while checks run,
faster so Cyverax can offer the Horus service. Phase 52 added the
key-gated providers, Sigma subset, observables, flow ingest/search,
service checks, IPAM and static analysis. This phase deepens the
four named areas honestly — bounded everywhere, design unchanged,
no fake data. Paid per-endpoint licensing, the exactly-2-month free
trial (no permanent free tier, no 15-device lock in Horus — that
lock is NexusRMM only), client workspaces, and the Terms &
Conditions (abuse/misuse may bring legal repercussions; Cyverax
will pursue all available legal remedies) are unchanged.

## What was added

- **BloodHound-lite** (`server/socDepth.ts`, `/api/soc/graph/*`) —
  import an AD graph export: generic `{nodes, edges}`, BloodHound CE
  `{data:{nodes,edges}}`, or SharpHound collections
  (`{users, groups, computers, domains}` with Members / LocalAdmins /
  RemoteDesktopUsers / PSRemoteUsers / DcomUsers / Sessions /
  AllowedToDelegate / AllowedToAct / Aces / ContainedBy). Caps:
  10,000 nodes / 30,000 edges per workspace; dropped records are
  counted in the response, never silently merged. Queries over the
  imported graph only: shortest control path from a principal to a
  named target or to any high-value node (Domain/Enterprise/Schema
  Admins, Domain Controllers, krbtgt, or nodes flagged highValue),
  findings (every enabled principal with a path to high-value via
  reverse BFS with hop counts, kerberoastable, AS-REP roastable,
  unconstrained delegation, DCSync/GetChangesAll principals, top
  local-admin reach, password-never-expires, SID history), node
  search, delete. Severity uses Gustavo's scale (AI 1–6, Gustavo
  7+). Horus does **not** collect from your domain — the graph is
  only as fresh as the last import, and the API says so.
- **Sigma depth** (`server/socParity.ts`) — modifiers `re`, `cidr`,
  `lt/lte/gt/gte`, `exists`, trailing `|all`, `*`/`?` wildcards in
  equals/contains values, keywords (list) selections, conditions
  `all of <pattern>` / `1 of <pattern>` (e.g. `1 of selection*`),
  case-insensitive selection names, and batch evaluate
  (`{events:[...]}`, ≤500). `timeframe`/correlation and anything
  else outside the subset is still reported in `unsupported`,
  never silently dropped.
- **Enrichment depth** — `POST /api/soc/enrich/multi` fans one
  indicator out to every configured provider that supports its kind
  (VirusTotal / AbuseIPDB / urlscan / ANY.RUN) and aggregates a
  verdict **only** from fields providers actually returned
  (VirusTotal malicious ratio, AbuseIPDB confidence, urlscan /
  ANY.RUN malicious verdict). Not-configured providers are listed
  with their not-configured state and never scored; with no
  scorable field the verdict state says so instead of inventing a
  number. `GET /api/soc/enrichments` exposes the bounded history;
  `POST /api/soc/iocs/match` checks values against the phase-52
  MISP/OpenCTI IOC store.
- **Flow depth** (Zeek/ntopng/Arkime-lite) — Zeek `conn.log`
  ingest (JSON lines or TSV with `#fields`, ≤2 MB / 5,000 lines),
  `GET /api/soc/flow/analytics` (protocol and destination-port
  breakdown, top talkers, conversation aggregation, hourly
  buckets, beaconing candidates: ≥5 contacts to the same
  destination with regular interval, jitter ratio < 0.25) and
  `/api/soc/flow/conversations`. Everything is computed from
  ingested flow records only; an empty store reports empty, not
  "network quiet". This is flow-record analytics, not full packet
  session reconstruction.
- **Signature expansion** — twelve more verified Neo23x0
  signature-base YARA files (mimikatz, generic ransomware,
  webshells, metasploit payloads, PowerShell Empire, Sliver,
  impacket, kerberoasting, Linux malware indicators, Mirai,
  suspicious LNK, ProxyShell; filenames checked against the
  upstream `yara/` listing of 759 files on 2026-12-28) added to the
  agent update list, on top of ClamAV/freshclam, YARA-Forge and
  abuse.ch hash IOCs. Fetched at update time and counted per
  source; rule files are never bundled into the release.

`GET /api/soc/depth/status` reports graph import state and the
depth capabilities; `GET /api/soc/status` (phase 52) lists them too.

## Honest limits (unchanged where they were already stated)

- BloodHound-lite is import + graph queries, not SharpHound
  collection and not the full BloodHound CE query language.
- Live provider results need operator keys/instances; enrichment
  is mock-verified (`scripts/phase53-soc-depth-e2e.mjs`).
- Kernel EDR: userland agent only. Memory forensics: full
  Volatility plugin coverage is not claimed. Routing/NOS and
  network emulation belong to the LightNas/NovaCloud stack; Horus
  monitors/ingests from them.
- Windows/macOS unsigned and untested on real hardware; own CA is
  internal trust only (console `https://<ip>:3000`, GUI first
  admin, no install token). Desktop remains separate from mobile;
  Android/iPhone shells reuse the mobile web app with native
  functionality on top, untested on real devices.
- Not full production.
