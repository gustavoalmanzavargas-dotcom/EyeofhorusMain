# Global Cyber Threat Intercept Map — real data only

Rule (Gustavo, 2026-12-21): the map uses **real data from verified
reliable sources only — no fake or simulated attacks, no invented
coordinates or countries.**

## Sources (keyless unless noted)

All feeds are fetched server-side, persisted with first/last-seen,
source, expiry, and hit counts, and matched against telemetry:

| Feed | Data | Key |
|---|---|---|
| abuse.ch Feodo Tracker | Botnet C2 IPs | no |
| SANS Internet Storm Center (DShield) | Top attacking IPs + report counts | no |
| Emerging Threats compromised-ips | Compromised host IPs | no |
| blocklist.de | Reported attacker IPs | no |
| OpenPhish | Verified phishing URLs/hosts | no |
| Spamhaus DROP | Hijacked netblocks (CIDR) | no |
| ipsum level 3 | Aggregated blacklist IPs (≥3 source lists) | no |
| Tor Project exit list | Tor exit IPs (anonymity context, labelled; not proof of malice) | no |
| CISA KEV | Known-exploited CVEs (catalog fields as published) | no |
| FIRST EPSS (api.first.org) | Exploit-probability scores for KEV CVEs, as published, with model date | no |
| abuse.ch URLhaus / ThreatFox / MalwareBazaar | Malware URLs / IOCs / hashes | yes — `ABUSE_CH_AUTH_KEY`; without it they report *not-configured* and fetch nothing |
| ip-api.com (keyless) | GeoIP country/city/coordinates/ASN for IOC IPs | no |

CISA KEV CVEs and EPSS scores have no geography: they are shown as
counts/scores next to the map and in vulnerability prioritization,
**never plotted**.

## Geolocation honesty

- A marker is plotted **only** when ip-api.com returned valid
  coordinates for that IP; the coordinates are used exactly as
  returned (GeoIP is approximate, not a device location).
- If the lookup returned only a country, the IOC is listed with that
  country and `geoAccuracy: "country-only"`, lat/lng `null`, and is
  **not plotted** — no country-centroid or other invented point.
  (Legacy centroid points stored before 2026-12-21 are stripped by
  the API so they never reach the map.)
- If the lookup returned nothing, the country is shown as unknown.
  Nothing is guessed.
- Feed IOCs have no known target. The map pulses at the IOC source
  only; no arc, trajectory, target, "intercept", or "blocked" claim
  is drawn. Pulses cycle through stored IOCs in rotation — that is a
  highlight animation, **not a live attack stream**, and the map
  overlay says so.

## Freshness labelling

The map header, overlay, and per-feed health strip show, from the
server envelope (`dataProvenance` / `feedHealth`):

- sources actually present in the store (not a catalog of feeds that
  may never have run),
- last successful feed update timestamp and map generation time,
- per-feed state: count + updated time, `STALE` (>24 h without a
  successful fetch), `down` with the real error, or *not configured*,
- plotted vs listed-without-coordinates counts,
- CISA KEV catalog size / latest `dateAdded` and the highest FIRST
  EPSS score in the sampled newest KEV CVEs, with its model date.

Empty state: if no IOCs are stored (or none have coordinates), the
map says so on the canvas and offers **Sync verified feeds**. A
failed refresh keeps the last stored IOCs and reports the per-feed
errors; stale data is labelled `STALE FEED DATA`, never presented as
live.

## Refresh

- Manual: **Sync verified feeds** on the map (or
  `POST /api/threats/refresh`) re-fetches every feed server-side.
- Scheduled: the server checks hourly (first check
  `THREAT_FEED_REFRESH_DELAY_MS`, default 60 s after boot) and
  refreshes when the last successful fetch is older than
  `THREAT_FEED_REFRESH_HOURS` (default 6). Set
  `THREAT_FEED_AUTO_REFRESH=false` to disable (e.g. air-gapped
  installs — the map then honestly shows stale/empty).
- Outbound HTTPS is required for feeds; the ip-api.com free batch
  endpoint is HTTP-only and receives only the already-public IOC IPs.

## API

- `GET /api/threats/realtime-attacks` — map page of IP IOCs with
  provenance, freshness, confidence breakdown, `plotted` /
  `geoAccuracy` / `geoNote` per IOC, and the `dataProvenance`
  envelope (sources, feed health, geo source, generated-at).
- `GET /api/threats/stats` — totals, geo coverage (real coordinates
  only), country-only count, feed health, KEV + EPSS summary.
- `POST /api/threats/refresh` — fetch all feeds now; per-feed
  ok/count/error in the response.
