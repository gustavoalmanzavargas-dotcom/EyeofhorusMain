# Phase 54 — SOC/network depth II (v0.54.0)

Gustavo directive (2026-12-28): Horus must cover the 24 SOC L1–L3
tools and the relevant network tools; keep working while checks run,
faster so Cyverax can offer the Horus service. Phases 52–53 added
key-gated enrichment/CTI, Sigma, observables, flow, checks, IPAM,
static analysis, BloodHound-lite, multi-provider verdicts and Zeek
conn analytics. This phase adds the next layer honestly — bounded
everywhere, design unchanged, no fake data. Paid per-endpoint
licensing, the exactly-2-month free trial (no permanent free tier,
no 15-device lock in Horus — that lock is NexusRMM only), client
workspaces, and the Terms & Conditions (abuse/misuse may bring legal
repercussions; Cyverax will pursue all available legal remedies)
are unchanged.

## What was added (`server/socNetwork.ts`, `/api/soc/*`)

- **Suricata EVE ingest** — `POST /api/soc/network/eve` with EVE
  JSON lines (`{text}`, ≤2 MB / 5,000 lines) or `{events[]}`.
  alert/dns/http/tls/flow/fileinfo/anomaly records are normalized
  into a bounded (10,000/workspace), tenant-scoped network-event
  store. EVE alert severity 1/2/3 maps to 9/7/5 on Gustavo's 1–10
  scale (AI handles 1–6, Gustavo 7+); counts of each routing are
  returned. Malformed lines are counted as rejected, never merged.
- **Zeek log ingest** — `POST /api/soc/network/zeek`
  `{logType, text}` for `dns`, `http`, `ssl`, `notice`, `x509`,
  `files`, `weird` (JSON lines or TSV with `#fields`; conn.log
  stays on `/api/soc/flow/zeek`). Notices route to Gustavo
  (severity 7); expired/self-signed TLS validation and HTTP 5xx
  raise severity honestly from the log fields themselves.
- **Event search + analytics** — `GET /api/soc/network/events`
  (type/source/minSeverity/text filters, exact IOC cross-check
  against the phase-52 IOC store) and
  `GET /api/soc/network/analytics` (by source/type, alerts,
  AI/Gustavo routing counts, top signatures, domains, DNS queries,
  HTTP hosts/status, TLS SNI/versions, top talkers). Everything is
  computed from ingested events only; an empty store says so.
- **PCAP summary** — `POST /api/soc/network/pcap`
  `{pcapBase64, ingestFlows?}` parses classic pcap (Ethernet,
  IPv4/IPv6, TCP/UDP/ICMP, VLAN tags, DNS query names; ≤5 MiB /
  10,000 packets) into packet/protocol/conversation/DNS counts,
  optionally ingesting per-packet flows. pcapng and non-Ethernet
  link types are refused honestly; this is a summary, not full
  session reconstruction or payload decoding.
- **Sigma correlation** — `POST /api/soc/sigma/correlate`
  `{events[], ruleId?, timeframeSeconds?, groupBy?, threshold?,
  distinctField?}` evaluates imported rules over a batch (≤2,000)
  with a grouped sliding-window count / count-distinct aggregation.
  Imported rules now keep their `tags` and `detection.timeframe`,
  and an aggregation in the condition
  (`selection | count() by Field > 5`,
  `count(Field) by Other >= 3` for distinct) is honored.
  Events without timestamps are treated as 1 second apart and the
  response says so.
- **MITRE ATT&CK coverage** — `GET /api/soc/mitre/coverage`
  aggregates `attack.tXXXX[.XXX]` techniques and `attack.<tactic>`
  tags from imported Sigma rules only. No imported rule, no claimed
  coverage.
- **BloodHound-lite owned paths** — `POST /api/soc/graph/owned`
  (admin) marks owned principals; `GET /api/soc/graph/owned-paths`
  returns the shortest control path from each owned node to a
  high-value target in the imported graph, severity by hop count.
- **Fleet artifact hunt** — `POST /api/soc/agents/hunt` (admin)
  queues the existing bounded `artifact_collect` job to up to 100
  in-scope agents at once (optional `agentIds` filter); results
  arrive per agent via the command channel. No agents matched =
  nothing queued, said plainly.
- **Signature expansion** — twelve more verified Neo23x0
  signature-base YARA files (Emotet, IcedID, Conti, REvil, Ryuk,
  DarkSide, EternalBlue, Spring4Shell, Citrix NetScaler
  exploitation, Brute Ratel C4, fake AMSI DLL, ESXi ransomware;
  filenames checked against the upstream `yara/` listing of 759
  files on 2026-12-28; 35 files total) added to the agent update
  list, on top of ClamAV/freshclam, YARA-Forge and abuse.ch hash
  IOCs. Fetched at update time and counted per source; rule files
  are never bundled into the release.

`GET /api/soc/network/status` reports event counts, endpoints and
caps.

## Honest limits (unchanged where they were already stated)

- EVE/Zeek/PCAP are ingest + analytics over what you feed Horus;
  Horus does not run Suricata/Zeek sensors or capture on your
  network itself (agent packet capture remains tcpdump-gated).
- BloodHound-lite is import + graph queries, not SharpHound
  collection and not the full BloodHound CE query language.
- Live provider results need operator keys/instances; enrichment
  remains mock-verified.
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
