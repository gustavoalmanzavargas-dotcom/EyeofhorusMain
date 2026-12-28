# Phase 52 — SOC / network parity depth (v0.52.0)

Gustavo directive (2026-12-28): Horus must cover the 24 SOC L1–L3
tools and the relevant network tools. This phase builds the
previously missing pieces honestly — key-gated where a provider key
is required, bounded everywhere, design unchanged, no fake data.
Paid per-endpoint licensing, the exactly-2-month free trial (no
permanent free tier, no 15-device lock in Horus), and the Terms &
Conditions (abuse/misuse may bring legal repercussions; Cyverax will
pursue all available legal remedies) are unchanged.

## What was added (`server/socParity.ts`, `/api/soc/*`)

- **Key-gated enrichment** — VirusTotal (API v3 ip/domain/url/hash),
  AbuseIPDB (v2 check), urlscan.io (scan submit + result status),
  ANY.RUN (analysis submit + status). Without a key the response is
  an honest `not-configured` state naming the env var / Integrations
  field; no verdict is invented. Submitted urlscan/ANY.RUN scans
  report `pending` until the provider finishes them. Keys are set
  via env (`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`,
  `URLSCAN_API_KEY`, `ANYRUN_API_KEY`) or Integrations (masked on
  read, preserved on masked round-trip, master-admin only). Calls go
  through the SSRF-safe fetch, are rate-bounded per provider
  (`SOC_PROVIDER_MIN_INTERVAL_MS`, `SOC_PROVIDER_DAILY_CAP`), and
  enrichment history is bounded and tenant-scoped.
- **CTI sync** — MISP (attribute `restSearch`, `to_ids`) and OpenCTI
  (GraphQL indicators, STIX pattern parsing) pull into a bounded,
  deduped, tenant-scoped IOC store (`GET /api/soc/iocs`). Requires
  your instance URL + key (`MISP_BASE_URL`/`OPENCTI_BASE_URL`).
- **Sigma import** — documented subset: selections of
  `field: value|[values]`, modifiers `contains`/`startswith`/
  `endswith`, conditions `<selection>`, `all of them`, `1 of them`,
  `and`/`or`/`not`/parentheses. Anything outside the subset is
  reported in `unsupported`, never silently dropped.
  `POST /api/soc/sigma/evaluate` matches imported rules against an
  event object.
- **Case observables** (TheHive-style) — add/list observables on a
  case (cross-tenant case = 404), analyze an observable through an
  enrichment provider; analyses are recorded on the observable.
- **Flow** (ntopng/Arkime-lite) — normalized JSON ingest for
  NetFlow v9/IPFIX/sFlow records, binary NetFlow v5 packet parsing,
  search by src/dst/port/text with top talkers. Bounded retention
  per workspace; this is flow-record search, not full packet
  session reconstruction.
- **Service checks** (Zabbix/PRTG/Nagios-lite) — TCP, HTTP (expected
  status), DNS, ICMP (system `ping`, no shell), SNMPv2c GET (minimal
  BER). Admin-managed, tenant-scoped, bounded sample history,
  cloud-metadata target refused, community string masked.
- **IPAM** (NetBox-lite) — IPv4 subnets with overlap refusal,
  allocations with outside-subnet / network-broadcast / duplicate-IP
  validation, optional asset link.
- **Static analysis** (Ghidra-lite) — PE/ELF parsing, sections with
  entropy and RWX flags, PE import DLLs, ASCII/UTF-16 strings,
  hashes, packer/suspicious-string indicators. The file is never
  executed and no decompilation is claimed.
- **Agent DFIR jobs** — `artifact_collect` (Velociraptor-lite:
  bounded paths, metadata + SHA-256, capped optional content,
  credential-store content refused) and `packet_capture`
  (Wireshark-lite: bounded tcpdump capture + protocol summary +
  capped pcap return; honest not-available when tcpdump is absent),
  queued through the authenticated agent command channel,
  admin-only, tenant-scoped.
- **Signature expansion** — eight more verified Neo23x0
  signature-base YARA files (Cobalt Strike, obfuscated cmd scripts,
  bad PDF, webshells, ACE-with-exe, DDE, Follina, Log4Shell) added
  to the agent update list, on top of ClamAV/freshclam, YARA-Forge,
  and abuse.ch hash IOCs. Fetched at update time and counted;
  rule files are never bundled into the release.

`GET /api/soc/status` reports every provider's configured /
not-configured state plus an honest capability map.

## Honest limits (unchanged where they were already stated)

- Kernel EDR: userland agent only; no kernel driver, AMSI, or ESF
  claim. Windows/macOS unsigned and untested on real hardware.
- Memory forensics: agent persistence/process artifacts exist; full
  Volatility plugin coverage is not claimed.
- Routing/NOS (FRR/BIRD/VyOS/OpenWrt/SONiC) and network emulation
  (GNS3/EVE-NG/CML/ns-3/CORE) are not Horus core — they belong to
  the LightNas/NovaCloud network stack; Horus monitors/ingests from
  them (syslog/SNMP/flow/service checks above).
- Live provider results need operator keys/instances; this phase is
  mock-verified (`scripts/phase52-soc-parity-e2e.mjs`).
- Desktop remains separate from mobile; Android/iPhone shells reuse
  the mobile web app with native functionality on top. Mobile
  untested on real devices. Not full production.
