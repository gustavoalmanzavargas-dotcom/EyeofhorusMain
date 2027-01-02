// Persistent threat feed + IOC matching (phase 3, workstream C).
//
// Before this module the threat feed was an in-memory cache of <=35 IPs
// (services/realThreatFeedService.ts): lost on restart, IP-only (URLhaus
// domain/URL IOCs were dropped), and never matched against customer
// telemetry. Now:
//   * IOCs persist in the database (KvStore 'threat_feed_v1') with
//     first/last-seen, source, expiry, and hit counts; they survive restarts.
//   * Feeds: abuse.ch Feodo Tracker (C2 IPs), abuse.ch URLhaus (malicious
//     URLs -> url + host domain/IP IOCs), SANS ISC/DShield (top attackers).
//     abuse.ch ThreatFox + MalwareBazaar are credential-gated: they need an
//     abuse.ch Auth-Key (env ABUSE_CH_AUTH_KEY or POST /api/threat-feed/config);
//     without one they report not-configured and fetch nothing.
//   * Operators can import their own IOCs (JSON/CSV text) or add/remove
//     single IOCs; manual IOCs never expire unless a TTL is given.
//   * matchEvent() runs inside the SIEM ingestion pipeline: an event whose
//     source/destination IP, domain, URL, or file hash matches a live IOC is
//     raised to level >=12, tagged event.threatIntel, recorded in the match
//     log, and alerted by server.ts as "Threat Intel IOC Match".
//
// Honesty rules: no bundled/synthetic IOCs; a failed refresh keeps the last
// persisted set and reports the error; expired IOCs stop matching and are
// pruned; GeoIP is best-effort enrichment for the map only.
import { KvStore, uid, nowIso, cleanStr } from './suitesStore';
import { safeFetch, readBodyCapped, readJsonCapped } from './security';
import { geoLookupBatch, withCoarseCentroid, classifyNonPublicIp } from './siem/scaleDepth';
import { parseIp, parseIpCidr, normalizeIp, normalizeCidr } from './ipUtil';
import { getEpssScores, EPSS_SOURCE } from './epss';

export type IocType = 'ip' | 'domain' | 'url' | 'sha256' | 'md5' | 'cidr' | 'cve';
export interface Ioc {
  id: string; type: IocType; value: string; source: string;
  threatType: string; malwareFamily: string; severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  firstSeenAt: string; lastSeenAt: string; expiresAt: string | null;
  referenceUrl: string; hits: number; lastHitAt: string | null;
  sources?: string[]; // every feed that corroborated this IOC
  geo?: { country: string; countryCode: string; city: string; lat: number | null; lng: number | null; asn: string; org: string; source?: string; accuracy?: string };
  port?: number | null; reporter?: string; attackReportsCount?: number;
  kev?: KevEntry; // CISA KEV catalog fields (cve IOCs from the KEV feed)
}
/** One CISA Known Exploited Vulnerabilities catalog entry, as published. */
export interface KevEntry {
  dateAdded: string | null;
  dueDate: string | null;
  knownRansomwareCampaignUse: boolean | null;
  vendorProject: string | null;
  product: string | null;
  vulnerabilityName: string | null;
  requiredAction: string | null;
  cwes: string[];
}
interface FeedState {
  iocs: Ioc[];
  matches: any[];
  config: { abuseChAuthKey: string; ttlDays: number; decayHalfLifeDays?: number; minConfidence?: number };
  feeds: Record<string, { lastRefreshAt: string | null; lastOkAt: string | null; lastError: string | null; count: number }>;
}

const store = new KvStore<FeedState>('threat_feed_v1', () => ({
  iocs: [], matches: [],
  config: { abuseChAuthKey: '', ttlDays: 30 },
  feeds: {},
}));

const MAX_IOCS = 50000;
const keyOf = (type: string, value: string) => `${type}:${value.toLowerCase()}`;
// In-memory match index rebuilt from persisted state; ingest is synchronous.
let index = new Map<string, Ioc>();
let indexReady = false;
let cidrIndex: Array<{ ioc: Ioc; start: number; end: number }> = [];
let cidrPrefixMaxEnd: number[] = [];
// IPv6 CIDR intervals (BigInt ranges; phase 9C). Same sorted-interval +
// prefix-max-end structure as IPv4, kept separate so families never mix.
let cidr6Index: Array<{ ioc: Ioc; start: bigint; end: bigint }> = [];
let cidr6PrefixMaxEnd: bigint[] = [];
let cachedConfig: FeedState['config'] = { abuseChAuthKey: '', ttlDays: 30 };
let indexVersion = 0;
let builtVersion = -1;
function rebuildIndex(s: FeedState) {
  index = new Map(s.iocs.map((i) => [keyOf(i.type, i.value), i]));
  // CIDR intervals sorted by network start for binary-search matching:
  // a linear scan over 1,700+ Spamhaus netblocks per event made
  // retro-hunt (10k events) take ~a minute.
  const cidrIocs = s.iocs.filter((i) => i.type === 'cidr');
  cidrIndex = cidrIocs.flatMap((ioc) => {
    const parsed = parseIpCidr(ioc.value);
    if (!parsed || parsed.family !== 4) return [];
    return [{ ioc, start: Number(parsed.start), end: Number(parsed.end) }];
  }).sort((a, b) => a.start - b.start);
  cidrPrefixMaxEnd = [];
  for (const c of cidrIndex)
    cidrPrefixMaxEnd.push(Math.max(c.end, cidrPrefixMaxEnd[cidrPrefixMaxEnd.length - 1] || 0));
  cidr6Index = cidrIocs.flatMap((ioc) => {
    const parsed = parseIpCidr(ioc.value);
    if (!parsed || parsed.family !== 6) return [];
    return [{ ioc, start: parsed.start, end: parsed.end }];
  }).sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : 0));
  cidr6PrefixMaxEnd = [];
  for (const c of cidr6Index) {
    const prev = cidr6PrefixMaxEnd[cidr6PrefixMaxEnd.length - 1];
    cidr6PrefixMaxEnd.push(prev === undefined || c.end > prev ? c.end : prev);
  }
  cachedConfig = s.config;
  indexReady = true;
  builtVersion = indexVersion;
}

async function loadIndex(): Promise<FeedState> {
  const s = await store.load();
  // Rebuilding a 10k+ entry Map on every status/list call was pure waste;
  // only rebuild when the IOC set actually changed (upsert/delete bump).
  if (builtVersion !== indexVersion || !indexReady) rebuildIndex(s);
  else cachedConfig = s.config;
  return s;
}
// Warm the index at boot so the first ingested events can already match
// IOCs persisted by a previous run. Failure leaves matching empty (honest:
// no IOCs loaded yet), never synthetic.
loadIndex().catch((e) => console.warn('[ThreatFeed] initial load failed:', e?.message || e));

export function normalizeIocValue(type: IocType, raw: string): string | null {
  const v = String(raw || '').trim();
  if (!v) return null;
  if (type === 'ip') return normalizeIp(v); // v4 + v6, canonical (mapped v6 unwraps to v4)
  if (type === 'domain') {
    // An all-numeric dotted quad is an (invalid) IP, never a domain:
    // "010.1.2.3" must not slip in as a domain IOC.
    if (/^\d+(\.\d+){3}$/.test(v)) return null;
    const d = v.toLowerCase().replace(/\.$/, '');
    return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(d) ? d : null;
  }
  if (type === 'url') { try { const u = new URL(v); return /^https?:$/.test(u.protocol) ? v : null; } catch { return null; } }
  if (type === 'sha256') return /^[a-f0-9]{64}$/i.test(v) ? v.toLowerCase() : null;
  if (type === 'md5') return /^[a-f0-9]{32}$/i.test(v) ? v.toLowerCase() : null;
  if (type === 'cidr') return normalizeCidr(v); // v4 /0-32 + v6 /0-128, network-canonical
  if (type === 'cve') return /^CVE-\d{4}-\d{4,}$/i.test(v) ? v.toUpperCase() : null;
  return null;
}
export function detectIocType(raw: string): IocType | null {
  const v = String(raw || '').trim();
  if (/^https?:\/\//i.test(v)) return 'url';
  if (/^[a-f0-9]{64}$/i.test(v)) return 'sha256';
  if (/^[a-f0-9]{32}$/i.test(v)) return 'md5';
  if (v.includes('/') && parseIpCidr(v)) return 'cidr';
  if (parseIp(v)) return 'ip';
  if (/^CVE-\d{4}-\d{4,}$/i.test(v)) return 'cve';
  if (normalizeIocValue('domain', v)) return 'domain';
  return null;
}

function upsertIocs(s: FeedState, incoming: Array<Partial<Ioc> & { type: IocType; value: string }>, ttlDays: number) {
  const now = nowIso();
  const byKey = new Map(s.iocs.map((i) => [keyOf(i.type, i.value), i]));
  let added = 0, updated = 0;
  for (const inc of incoming) {
    const value = normalizeIocValue(inc.type, inc.value);
    if (!value) continue;
    const k = keyOf(inc.type, value);
    const expiresAt = inc.expiresAt !== undefined ? inc.expiresAt
      : ttlDays > 0 ? new Date(Date.now() + ttlDays * 864e5).toISOString() : null;
    const existing = byKey.get(k);
    if (existing) {
      existing.lastSeenAt = now;
      const srcs = new Set(existing.sources || [existing.source]);
      if (inc.source) srcs.add(inc.source);
      existing.sources = [...srcs];
      if (expiresAt) existing.expiresAt = expiresAt;
      if (inc.geo) existing.geo = inc.geo;
      if (inc.kev) existing.kev = inc.kev;
      if (inc.malwareFamily) existing.malwareFamily = inc.malwareFamily;
      // Latest assertion wins for descriptive fields; firstSeenAt, hits
      // and the original primary source are provenance and never move.
      if (inc.severity) existing.severity = inc.severity;
      if (inc.threatType) existing.threatType = inc.threatType;
      if (inc.referenceUrl) existing.referenceUrl = inc.referenceUrl;
      if (inc.port !== undefined && inc.port !== null) existing.port = inc.port;
      if (inc.reporter) existing.reporter = inc.reporter;
      updated++;
    } else {
      const ioc: Ioc = {
        id: uid('ioc'), type: inc.type, value, source: inc.source || 'manual',
        threatType: inc.threatType || '', malwareFamily: inc.malwareFamily || '',
        severity: inc.severity || 'HIGH', firstSeenAt: now, lastSeenAt: now,
        expiresAt, referenceUrl: inc.referenceUrl || '', hits: 0, lastHitAt: null,
        sources: [inc.source || 'manual'],
        geo: inc.geo, port: inc.port ?? null, reporter: inc.reporter,
        attackReportsCount: inc.attackReportsCount, kev: inc.kev,
      };
      s.iocs.push(ioc); byKey.set(k, ioc); added++;
    }
  }
  // Prune expired + cap size (oldest last-seen first; manual no-expiry kept).
  const nowMs = Date.now();
  s.iocs = s.iocs.filter((i) => !i.expiresAt || Date.parse(i.expiresAt) > nowMs);
  if (s.iocs.length > MAX_IOCS)
    s.iocs = s.iocs.sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt)).slice(0, MAX_IOCS);
  indexVersion++;
  rebuildIndex(s);
  return { added, updated, total: s.iocs.length };
}

// --- IOC aging / decay + confidence -----------------------------------------
// Confidence is computed, never stored/fabricated: a per-source reliability
// base, +corroboration from independent feeds, +observed hits, decayed by
// age since last seen with a configurable half-life (default 14 days).
// Manual IOCs start highest (operator asserted); Tor exits are context,
// not malice, so they start low. Expired IOCs score 0 and never match.
const SOURCE_BASE: Array<[RegExp, number]> = [
  [/manual/i, 90], [/Feodo/i, 90], [/Spamhaus/i, 85], [/URLhaus|ThreatFox|MalwareBazaar/i, 85],
  [/CISA/i, 85], [/OpenPhish/i, 80], [/Emerging Threats/i, 75], [/DShield|SANS/i, 70],
  [/blocklist\.de/i, 65], [/ipsum/i, 65], [/Tor/i, 40],
];
export function iocConfidence(ioc: Ioc, nowMs = Date.now()): {
  confidence: number; ageDays: number; decayFactor: number; base: number; corroborations: number;
} {
  const halfLife = Math.max(1, Number(cachedConfig.decayHalfLifeDays) || 14);
  const ageDays = Math.max(0, (nowMs - Date.parse(ioc.lastSeenAt || ioc.firstSeenAt)) / 864e5);
  const decayFactor = Math.pow(0.5, ageDays / halfLife);
  const base = SOURCE_BASE.find(([re]) => re.test(ioc.source))?.[1] ?? 60;
  const corroborations = Math.max(1, (ioc.sources || [ioc.source]).length);
  const corroborationBonus = Math.min(15, (corroborations - 1) * 7);
  const hitBonus = Math.min(10, (ioc.hits || 0) * 2);
  const expired = ioc.expiresAt ? Date.parse(ioc.expiresAt) <= nowMs : false;
  const confidence = expired ? 0
    : Math.max(1, Math.min(100, Math.round((base + corroborationBonus + hitBonus) * decayFactor)));
  return { confidence, ageDays: Math.round(ageDays * 10) / 10,
    decayFactor: Math.round(decayFactor * 1000) / 1000, base, corroborations };
}

async function fetchJson(url: string, init: RequestInit = {}, maxBytes = 8_000_000): Promise<any> {
  const res = await safeFetch(url, {
    ...init, headers: { 'User-Agent': 'Eyeofhorus-ThreatFeed', ...(init.headers || {}) },
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).hostname}`);
  const text = await readBodyCapped(res, maxBytes);
  try { return JSON.parse(text); }
  catch { throw new Error(`Non-JSON response from ${new URL(url).hostname} (feed may be rate-limiting): ${text.slice(0, 80)}`); }
}

async function geoEnrich(ips: string[]): Promise<Map<string, Ioc['geo']>> {
  const out = new Map<string, Ioc['geo']>();
  // ip-api.com free batch endpoint is HTTP-only; enrichment is optional and
  // carries only the IOC IPs themselves (already-public feed data).
  for (let i = 0; i < ips.length; i += 100) {
    try {
      const res = await safeFetch('http://ip-api.com/batch', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(ips.slice(i, i + 100)), signal: AbortSignal.timeout(7000),
      }, 2_000_000, { allowHttp: true });
      const data = res.ok ? await readJsonCapped(res, 2_000_000).catch(() => null) : null;
      if (Array.isArray(data)) for (const g of data)
        if (g?.status === 'success' && g.query) {
          // Real coordinates only: withCoarseCentroid no longer fills
          // a centroid point; country-only results keep lat/lng null.
          const filled = withCoarseCentroid({
            country: g.country || '', countryCode: g.countryCode || '',
            lat: typeof g.lat === 'number' ? g.lat : null,
            lng: typeof g.lon === 'number' ? g.lon : null,
          });
          out.set(g.query, {
            country: filled.country || '', countryCode: filled.countryCode || '',
            city: filled.accuracy === 'city' ? (g.city || g.regionName || '') : '',
            lat: filled.lat ?? null, lng: filled.lng ?? null,
            asn: g.as || '', org: g.org || g.isp || '',
            source: 'ip-api.com (keyless)', accuracy: filled.accuracy,
          });
        }
    } catch { /* geo stays empty; IOC still published */ }
  }
  return out;
}

export interface RefreshResult {
  ok: boolean; added: number; updated: number; total: number;
  feeds: Record<string, { ok: boolean; count: number; error: string | null; configured?: boolean }>;
}

let refreshInFlight: Promise<RefreshResult> | null = null;
export function refreshThreatFeeds(): Promise<RefreshResult> {
  // Concurrent manual + scheduled refreshes share one outbound pass.
  if (!refreshInFlight) {
    refreshInFlight = refreshThreatFeedsInner().finally(() => { refreshInFlight = null; });
  }
  return refreshInFlight;
}

/**
 * Scheduled feed refresh so the map does not silently go stale:
 * checks after a boot delay and then hourly, refreshing only when the
 * last successful feed fetch is older than THREAT_FEED_REFRESH_HOURS
 * (default 6h) or never happened. THREAT_FEED_AUTO_REFRESH=false
 * disables. A failed refresh keeps the persisted IOCs and records the
 * per-feed error -- the map then shows stale/down honestly.
 */
export function threatFeedAutoRefreshConfig() {
  const hours = Number(process.env.THREAT_FEED_REFRESH_HOURS || 6);
  return {
    enabled: !/^(0|false|no)$/i.test(process.env.THREAT_FEED_AUTO_REFRESH || ''),
    intervalHours: Number.isFinite(hours) && hours >= 1 ? Math.min(hours, 168) : 6,
    bootDelayMs: Math.max(0, Number(process.env.THREAT_FEED_REFRESH_DELAY_MS || 60000) || 0),
  };
}
export function startThreatFeedAutoRefresh() {
  const cfg = threatFeedAutoRefreshConfig();
  if (!cfg.enabled) return null;
  const tick = async () => {
    try {
      const s = await loadIndex();
      const lastOk = Object.values(s.feeds).map((f) => f.lastOkAt).filter(Boolean).sort().pop();
      const due = !lastOk || Date.now() - Date.parse(lastOk as string) > cfg.intervalHours * 36e5;
      if (due) {
        const r = await refreshThreatFeeds();
        console.log(`[ThreatFeed] scheduled refresh: ok=${r.ok} total=${r.total} ` +
          Object.entries(r.feeds).map(([n, f]) => `${n}=${f.ok ? f.count : 'ERR'}`).join(' '));
      }
    } catch (e: any) {
      console.warn('[ThreatFeed] scheduled refresh failed:', e?.message || e);
    }
  };
  const first = setTimeout(tick, cfg.bootDelayMs); first.unref?.();
  const timer = setInterval(tick, 36e5); timer.unref?.();
  return timer;
}

async function refreshThreatFeedsInner(): Promise<RefreshResult> {
  const s0 = await loadIndex();
  const ttlDays = Number(s0.config.ttlDays) || 30;
  const authKey = process.env.ABUSE_CH_AUTH_KEY || s0.config.abuseChAuthKey || '';
  const incoming: Array<Partial<Ioc> & { type: IocType; value: string }> = [];
  const feeds: RefreshResult['feeds'] = {};

  const run = async (name: string, fn: () => Promise<number>) => {
    try { feeds[name] = { ok: true, count: await fn(), error: null }; }
    catch (e: any) { feeds[name] = { ok: false, count: 0, error: String(e?.message || e) }; }
  };

  await run('feodo', async () => {
    const data = await fetchJson('https://feodotracker.abuse.ch/downloads/ipblocklist.json');
    let n = 0;
    for (const e of Array.isArray(data) ? data : []) {
      if (!e?.ip_address) continue;
      incoming.push({ type: 'ip', value: e.ip_address, source: 'abuse.ch Feodo Tracker',
        threatType: 'Botnet C2', malwareFamily: e.malware ? `${e.malware} C2 Server` : 'Botnet C2',
        severity: 'CRITICAL', port: e.port ? Number(e.port) : null,
        referenceUrl: `https://feodotracker.abuse.ch/browse/host/${e.ip_address}/` });
      n++;
    }
    return n;
  });

  // abuse.ch URLhaus downloads/API are Auth-Key gated (HTTP 410/401
  // without one, verified 2026-12-18): credential-gated like ThreatFox.
  if (!authKey) {
    feeds.urlhaus = { ok: false, count: 0, configured: false, error: 'not-configured: set ABUSE_CH_AUTH_KEY (abuse.ch Auth-Key) to enable URLhaus IOCs' };
  } else {
    await run('urlhaus', async () => {
      const data = await fetchJson('https://urlhaus-api.abuse.ch/v1/urls/recent/', {
        method: 'POST', headers: { 'Auth-Key': authKey },
      }, 16_000_000);
      let n = 0;
      for (const item of data?.urls || []) {
        if (!item?.url) continue;
        const tags = Array.isArray(item.tags) && item.tags.length ? item.tags.join(' / ') : 'Malware Payload Dropper';
        incoming.push({ type: 'url', value: item.url, source: 'abuse.ch URLhaus',
          threatType: 'Trojan', malwareFamily: tags, severity: 'HIGH',
          reporter: item.reporter || '', referenceUrl: item.urlhaus_reference || '' });
        n++;
        try {
          const host = new URL(item.url).hostname;
          const hostType = detectIocType(host);
          if (hostType === 'ip' || hostType === 'domain') {
            incoming.push({ type: hostType, value: host, source: 'abuse.ch URLhaus',
              threatType: 'Trojan', malwareFamily: tags, severity: 'HIGH',
              reporter: item.reporter || '', referenceUrl: item.urlhaus_reference || '' });
            n++;
          }
        } catch { /* unparseable URL host: url IOC already recorded */ }
        if (n >= 4000) break;
      }
      return n;
    });
  }

  // Public text IP blocklists (no key): Emerging Threats compromised IPs
  // and blocklist.de reported attackers. Capped per feed.
  const textFeed = async (url: string, source: string, threatType: string, family: string) => {
    const res = await safeFetch(url, {
      headers: { 'User-Agent': 'Eyeofhorus-ThreatFeed' }, signal: AbortSignal.timeout(20000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).hostname}`);
    const text = await readBodyCapped(res, 4_000_000);
    let n = 0;
    for (const line of text.split(/\r?\n/)) {
      const ip = line.trim();
      if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) continue;
      incoming.push({ type: 'ip', value: ip, source, threatType,
        malwareFamily: family, severity: 'HIGH' });
      if (++n >= 5000) break;
    }
    return n;
  };
  await run('emerging-threats', () => textFeed(
    'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
    'Emerging Threats', 'Compromised Host', 'ET compromised-ips list'));
  await run('blocklist-de', () => textFeed(
    'https://lists.blocklist.de/lists/all.txt',
    'blocklist.de', 'Brute Force', 'blocklist.de reported attacker'));

  await run('dshield', async () => {
    const data = await fetchJson('https://isc.sans.edu/api/topips/records/100?json');
    let n = 0;
    for (const e of Array.isArray(data) ? data : []) {
      if (!e?.source) continue;
      const reports = e.reports ? Number(e.reports) : null;
      incoming.push({ type: 'ip', value: e.source, source: 'SANS Internet Storm Center (DShield)',
        threatType: 'Brute Force',
        malwareFamily: reports !== null ? `Mass Scanner (${reports.toLocaleString()} reports)` : 'Mass Scanner',
        severity: reports !== null && reports > 50000 ? 'CRITICAL' : 'HIGH',
        attackReportsCount: reports ?? undefined,
        referenceUrl: `https://isc.sans.edu/ipinfo.html?ip=${e.source}` });
      n++;
    }
    return n;
  });

  // Additional free, keyless feeds (each verified live 2026-12-18):
  // OpenPhish phishing URLs, Spamhaus DROP hijacked netblocks (CIDR),
  // ipsum aggregated IP blacklist (level 3 = on >=3 source lists),
  // Tor bulk exit list (anonymity context, labelled as such, MEDIUM),
  // CISA KEV known-exploited CVEs (matched when telemetry names a CVE).
  await run('openphish', async () => {
    const res = await safeFetch('https://openphish.com/feed.txt', {
      headers: { 'User-Agent': 'Eyeofhorus-ThreatFeed' }, signal: AbortSignal.timeout(20000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} from openphish.com`);
    const text = await readBodyCapped(res, 4_000_000);
    let n = 0;
    for (const line of text.split(/\r?\n/)) {
      const url = line.trim();
      if (!/^https?:\/\//i.test(url)) continue;
      incoming.push({ type: 'url', value: url, source: 'OpenPhish',
        threatType: 'Phishing', malwareFamily: 'OpenPhish verified phishing URL', severity: 'HIGH',
        referenceUrl: 'https://openphish.com/' });
      n++;
      try {
        const host = new URL(url).hostname;
        const hostType = detectIocType(host);
        if (hostType === 'ip' || hostType === 'domain') {
          incoming.push({ type: hostType, value: host, source: 'OpenPhish',
            threatType: 'Phishing', malwareFamily: 'OpenPhish phishing host', severity: 'HIGH',
            referenceUrl: 'https://openphish.com/' });
          n++;
        }
      } catch { /* url IOC already recorded */ }
      if (n >= 1000) break;
    }
    return n;
  });
  await run('spamhaus-drop', async () => {
    const res = await safeFetch('https://www.spamhaus.org/drop/drop.txt', {
      headers: { 'User-Agent': 'Eyeofhorus-ThreatFeed' }, signal: AbortSignal.timeout(20000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} from spamhaus.org`);
    const text = await readBodyCapped(res, 4_000_000);
    let n = 0;
    for (const line of text.split(/\r?\n/)) {
      const m = /^(\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2})\s*;\s*(\S+)?/.exec(line.trim());
      if (!m) continue;
      incoming.push({ type: 'cidr', value: m[1], source: 'Spamhaus DROP',
        threatType: 'Hijacked Netblock', severity: 'HIGH',
        malwareFamily: `Spamhaus DROP ${m[2] || ''}`.trim(),
        referenceUrl: 'https://www.spamhaus.org/drop/' });
      if (++n >= 3000) break;
    }
    return n;
  });
  await run('ipsum', () => textFeed(
    'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt',
    'ipsum (level 3)', 'Blacklisted IP', 'ipsum aggregated blacklist (>=3 source lists)'));
  await run('tor-exit', async () => {
    const res = await safeFetch('https://check.torproject.org/torbulkexitlist', {
      headers: { 'User-Agent': 'Eyeofhorus-ThreatFeed' }, signal: AbortSignal.timeout(20000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} from check.torproject.org`);
    const text = await readBodyCapped(res, 4_000_000);
    let n = 0;
    for (const line of text.split(/\r?\n/)) {
      const ip = line.trim();
      if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) continue;
      incoming.push({ type: 'ip', value: ip, source: 'Tor Project exit list',
        threatType: 'Tor Exit Node', severity: 'MEDIUM',
        malwareFamily: 'Tor exit node (anonymity context, not proof of malice)',
        referenceUrl: 'https://check.torproject.org/torbulkexitlist' });
      if (++n >= 3000) break;
    }
    return n;
  });
  await run('cisa-kev', async () => {
    const data = await fetchJson(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      {}, 8_000_000);
    let n = 0;
    for (const v of data?.vulnerabilities || []) {
      if (!v?.cveID) continue;
      incoming.push({ type: 'cve', value: v.cveID, source: 'CISA KEV',
        threatType: 'Known Exploited Vulnerability', severity: 'HIGH',
        malwareFamily: `${v.vendorProject || ''} ${v.product || ''} — ${v.vulnerabilityName || ''}`.trim(),
        referenceUrl: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
        kev: {
          dateAdded: v.dateAdded || null, dueDate: v.dueDate || null,
          knownRansomwareCampaignUse:
            v.knownRansomwareCampaignUse === 'Known' ? true
            : v.knownRansomwareCampaignUse === 'Unknown' ? false : null,
          vendorProject: v.vendorProject || null, product: v.product || null,
          vulnerabilityName: v.vulnerabilityName || null,
          requiredAction: v.requiredAction || null,
          cwes: Array.isArray(v.cwes) ? v.cwes.slice(0, 20).map(String) : [],
        } });
      if (++n >= 3000) break;
    }
    return n;
  });

  // Credential-gated abuse.ch feeds (Auth-Key). Without a key: honest
  // not-configured, no request made, no data invented.
  if (!authKey) {
    feeds.threatfox = { ok: false, count: 0, configured: false, error: 'not-configured: set ABUSE_CH_AUTH_KEY (abuse.ch Auth-Key) to enable ThreatFox IOCs' };
    feeds.malwarebazaar = { ok: false, count: 0, configured: false, error: 'not-configured: set ABUSE_CH_AUTH_KEY (abuse.ch Auth-Key) to enable MalwareBazaar hash IOCs' };
  } else {
    await run('threatfox', async () => {
      const data = await fetchJson('https://threatfox-api.abuse.ch/api/v1/', {
        method: 'POST', headers: { 'Auth-Key': authKey, 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: 'get_iocs', days: 3 }),
      });
      let n = 0;
      for (const e of data?.data || []) {
        const typeMap: Record<string, IocType> = { 'ip:port': 'ip', domain: 'domain', url: 'url', sha256_hash: 'sha256', md5_hash: 'md5' };
        const type = typeMap[e.ioc_type];
        if (!type) continue;
        incoming.push({ type, value: String(e.ioc || '').replace(/:\d+$/, ''), source: 'abuse.ch ThreatFox',
          threatType: e.threat_type || '', malwareFamily: e.malware_printable || e.malware || '',
          severity: 'HIGH', referenceUrl: e.reference || '' });
        n++;
      }
      return n;
    });
    await run('malwarebazaar', async () => {
      const data = await fetchJson('https://mb-api.abuse.ch/api/v1/', {
        method: 'POST', headers: { 'Auth-Key': authKey, 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'query=get_recent&selector=time',
      });
      let n = 0;
      for (const e of data?.data || []) {
        if (e.sha256_hash) { incoming.push({ type: 'sha256', value: e.sha256_hash, source: 'abuse.ch MalwareBazaar',
          threatType: 'Malware', malwareFamily: e.signature || '', severity: 'CRITICAL',
          referenceUrl: `https://bazaar.abuse.ch/sample/${e.sha256_hash}/` }); n++; }
        if (e.md5_hash) { incoming.push({ type: 'md5', value: e.md5_hash, source: 'abuse.ch MalwareBazaar',
          threatType: 'Malware', malwareFamily: e.signature || '', severity: 'CRITICAL' }); n++; }
      }
      return n;
    });
  }

  // Geo-enrich IP IOCs that lack geo (bounded; map display only).
  const needGeo = [...new Set(incoming.filter((i) => i.type === 'ip').map((i) => i.value))]
    .filter((ip) => !index.get(keyOf('ip', ip))?.geo).slice(0, 300);
  if (needGeo.length) {
    const geo = await geoEnrich(needGeo);
    for (const inc of incoming) if (inc.type === 'ip' && geo.has(inc.value)) inc.geo = geo.get(inc.value);
  }

  let result = { added: 0, updated: 0, total: s0.iocs.length };
  await store.mutate((s) => {
    result = upsertIocs(s, incoming, ttlDays);
    for (const [name, f] of Object.entries(feeds)) {
      const prev = s.feeds[name] || { lastRefreshAt: null, lastOkAt: null, lastError: null, count: 0 };
      s.feeds[name] = {
        lastRefreshAt: nowIso(),
        lastOkAt: f.ok ? nowIso() : prev.lastOkAt,
        lastError: f.error, count: f.count,
      };
    }
  });
  const anyOk = Object.values(feeds).some((f) => f.ok);
  return { ok: anyOk, ...result, feeds };
}

function ipv4ToInt(ip: string): number | null {
  const parts = String(ip || '').split('.');
  if (parts.length !== 4 || parts.some((o) => !/^\d{1,3}$/.test(o) || Number(o) > 255)) return null;
  return parts.reduce((acc, o) => ((acc << 8) | Number(o)) >>> 0, 0);
}

/** Synchronous IOC match for the ingestion pipeline. Returns matched IOCs. */
export function matchEventIocs(event: any): Ioc[] {
  if (!indexReady || index.size === 0) return [];
  const nowMs = Date.now();
  const candidates: Array<[IocType, string]> = [];
  const push = (type: IocType, v: any) => { if (v) candidates.push([type, String(v)]); };
  push('ip', event.source_ip); push('ip', event.destination?.ip);
  push('domain', event.destination?.domain); push('domain', event.dns?.question);
  push('domain', event.fields?.domain);
  push('url', event.fields?.url); push('url', event.url);
  const hash = event.file?.hash || event.threat?.indicator;
  if (hash) push(String(hash).length === 64 ? 'sha256' : 'md5', hash);
  // Domains/URLs/hashes embedded in the message text.
  const msg = String(event.message || '');
  for (const m of msg.match(/https?:\/\/[^\s"'<>]+/gi) || []) push('url', m);
  for (const m of msg.match(/\b[a-f0-9]{64}\b/gi) || []) push('sha256', m);
  for (const m of msg.match(/\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|xyz|top|io|ru|su|click|zip|mov)\b/gi) || [])
    push('domain', m);
  for (const m of msg.match(/\bCVE-\d{4}-\d{4,}\b/gi) || []) push('cve', m);
  // IPs embedded in message text (both families). A candidate only
  // becomes a hit if it exactly matches a stored IOC / CIDR below, so
  // extraction breadth does not create false alerts on its own.
  for (const m of msg.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || []) push('ip', m);
  for (const m of msg.match(/\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b/gi) || [])
    if (parseIp(m)?.family === 6) push('ip', m);
  if (event.cve) push('cve', event.cve);
  const hits: Ioc[] = [];
  const seen = new Set<string>();
  for (const [type, raw] of candidates) {
    const value = normalizeIocValue(type, raw);
    if (!value) continue;
    // Domain IOCs also match subdomains of the listed domain.
    let ioc = index.get(keyOf(type, value));
    if (!ioc && type === 'domain') {
      const parts = value.split('.');
      for (let i = 1; i < parts.length - 1 && !ioc; i++)
        ioc = index.get(keyOf('domain', parts.slice(i).join('.')));
    }
    if (!ioc || seen.has(ioc.id)) continue;
    if (ioc.expiresAt && Date.parse(ioc.expiresAt) <= nowMs) continue;
    seen.add(ioc.id); hits.push(ioc);
  }
  // CIDR IOCs (e.g. Spamhaus DROP netblocks) match any IP inside them.
  if (cidrIndex.length) {
    const ips = candidates.filter(([t]) => t === 'ip').map(([, v]) => v);
    for (const rawIp of ips) {
      const ipNum = ipv4ToInt(rawIp);
      if (ipNum === null) continue;
      // Binary search: last interval with start <= ip, then walk back
      // over the few overlapping intervals whose end still covers ip.
      let lo = 0, hi = cidrIndex.length - 1, at = -1;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (cidrIndex[mid].start <= ipNum) { at = mid; lo = mid + 1; } else hi = mid - 1;
      }
      for (let i = at; i >= 0 && cidrPrefixMaxEnd[i] >= ipNum; i--) {
        const { ioc, start, end } = cidrIndex[i];
        if (ipNum < start || ipNum > end) continue;
        if (seen.has(ioc.id)) continue;
        if (ioc.expiresAt && Date.parse(ioc.expiresAt) <= nowMs) continue;
        seen.add(ioc.id); hits.push(ioc);
      }
    }
  }
  // IPv6 CIDR IOCs match any IPv6 address inside them (same interval
  // search as IPv4, BigInt ranges).
  if (cidr6Index.length) {
    const ips = candidates.filter(([t]) => t === 'ip').map(([, v]) => v);
    for (const rawIp of ips) {
      const parsed = parseIp(rawIp);
      if (!parsed || parsed.family !== 6) continue;
      const ipNum = parsed.value;
      let lo = 0, hi = cidr6Index.length - 1, at = -1;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (cidr6Index[mid].start <= ipNum) { at = mid; lo = mid + 1; } else hi = mid - 1;
      }
      for (let i = at; i >= 0 && cidr6PrefixMaxEnd[i] >= ipNum; i--) {
        const { ioc, start, end } = cidr6Index[i];
        if (ipNum < start || ipNum > end) continue;
        if (seen.has(ioc.id)) continue;
        if (ioc.expiresAt && Date.parse(ioc.expiresAt) <= nowMs) continue;
        seen.add(ioc.id); hits.push(ioc);
      }
    }
  }
  const minConfidence = Number(cachedConfig.minConfidence) || 0;
  return minConfidence > 0
    ? hits.filter((h) => iocConfidence(h, nowMs).confidence >= minConfidence)
    : hits;
}

/** Warm the in-memory IOC index (idempotent; cheap after first load). */
export async function ensureThreatIndex(): Promise<void> {
  await loadIndex();
}

/** Look up one file hash in the persistent IOC store. Returns the IOC
 *  plus whether it has expired (expired IOCs no longer match telemetry
 *  and must not be reported as a live hit), or null when the hash is
 *  not in the store. Synchronous against the in-memory index; call
 *  ensureThreatIndex() first if the index may not be loaded yet. */
export function lookupHashIoc(hash: string): { ioc: Ioc; expired: boolean } | null {
  const value = String(hash || '').trim().toLowerCase();
  const type: IocType | null = /^[a-f0-9]{64}$/.test(value) ? 'sha256'
    : /^[a-f0-9]{32}$/.test(value) ? 'md5' : null;
  if (!type || !indexReady) return null;
  const ioc = index.get(keyOf(type, value));
  if (!ioc) return null;
  return { ioc, expired: !!(ioc.expiresAt && Date.parse(ioc.expiresAt) <= Date.now()) };
}

/** All live (unexpired) hash IOCs in the store, for hash-reputation
 *  consumers (console hash lookup list, neural known-bad set). */
export function listHashIocs(): Ioc[] {
  if (!indexReady) return [];
  const nowMs = Date.now();
  const out: Ioc[] = [];
  for (const ioc of index.values()) {
    if (ioc.type !== 'sha256' && ioc.type !== 'md5') continue;
    if (ioc.expiresAt && Date.parse(ioc.expiresAt) <= nowMs) continue;
    out.push(ioc);
  }
  return out;
}

/** Record a match (hit count + match log) without blocking ingestion. */
// Match records are coalesced for up to 2s: store.mutate() rewrites the
// whole persisted IOC set, so one write per matched event would make
// intel matching the ingest bottleneck at 10k+ IOCs.
let pendingMatches: Array<{ event: any; hits: Ioc[] }> = [];
let matchFlushTimer: any = null;
// Phase 45: the coalescing buffer was unbounded inside its 2s window,
// so a matched-event flood grew memory (event + hits retained per
// entry) until the timer fired. Cap entries (and hits per entry, the
// match log itself retains 1000) and flush early at the cap instead
// of dropping: the bounded store queue behind mutate() is the next
// backpressure point and its rejection is logged, never silent growth.
export const PENDING_MATCH_CAP = 1000;
export const PENDING_MATCH_HITS_CAP = 100;
export function pendingMatchStats() {
  return { pending: pendingMatches.length, cap: PENDING_MATCH_CAP };
}
function flushPendingMatches() {
  if (matchFlushTimer) { clearTimeout(matchFlushTimer); matchFlushTimer = null; }
  if (!pendingMatches.length) return;
  const batch = pendingMatches;
  pendingMatches = [];
  store.mutate((s) => {
    for (const { event: ev, hits: hs } of batch) recordMatchesInto(s, ev, hs);
  }).catch((e) => console.warn('[ThreatFeed] match record failed:', e?.message || e));
}
export function recordIocMatches(event: any, hits: Ioc[]) {
  if (!hits.length) return;
  pendingMatches.push({ event, hits: hits.slice(0, PENDING_MATCH_HITS_CAP) });
  if (pendingMatches.length >= PENDING_MATCH_CAP) { flushPendingMatches(); return; }
  if (matchFlushTimer) return;
  matchFlushTimer = setTimeout(flushPendingMatches, 2000);
  matchFlushTimer.unref?.();
}
function recordMatchesInto(s: FeedState, event: any, hits: Ioc[]) {
  {
    for (const hit of hits) {
      const stored = s.iocs.find((i) => i.id === hit.id);
      if (stored) { stored.hits = (stored.hits || 0) + 1; stored.lastHitAt = nowIso(); }
      s.matches.unshift({
        id: uid('iocmatch'), at: nowIso(), instanceId: event.instanceId || 'default',
        eventId: event.id, host: event.host?.name || event.agentName || '',
        user: event.user?.name || '', sourceIp: event.source_ip || '',
        iocId: hit.id, iocType: hit.type, iocValue: hit.value,
        source: hit.source, malwareFamily: hit.malwareFamily, severity: hit.severity,
      });
    }
    s.matches = s.matches.slice(0, 1000);
  }
}

// Phase 13: the IOC store is deployment-global by design (shared feed
// intelligence), but telemetry-derived data -- match log, hit counts,
// observed-in-telemetry -- is tenant data and is always scoped to the
// caller's instance(s). A tenant must never learn that another tenant's
// telemetry touched an IOC.
export interface IocScope { instanceId?: string; allowedInstances?: string[] }
export function scopeOfReq(req: any): IocScope {
  return { instanceId: req?.instanceId || 'default',
    allowedInstances: Array.isArray(req?.allowedInstances) ? req.allowedInstances : undefined };
}
function scopedMatches(s: FeedState, scope: IocScope = {}): any[] {
  if (scope.instanceId && scope.instanceId !== 'all')
    return s.matches.filter((m) => (m.instanceId || 'default') === scope.instanceId);
  if (scope.allowedInstances)
    return s.matches.filter((m) => scope.allowedInstances!.includes(m.instanceId || 'default'));
  return s.matches;
}
function scopedHitStats(s: FeedState, scope: IocScope = {}) {
  const byIoc = new Map<string, { hits: number; lastHitAt: string | null }>();
  for (const m of scopedMatches(s, scope)) {
    const cur = byIoc.get(m.iocId) || { hits: 0, lastHitAt: null };
    cur.hits++;
    if (!cur.lastHitAt || String(m.at) > cur.lastHitAt) cur.lastHitAt = m.at;
    byIoc.set(m.iocId, cur);
  }
  return byIoc;
}
export const MATCH_LOG_CAP = 1000;
export const iocExpired = (i: Ioc, nowMs = Date.now()) =>
  !!(i.expiresAt && Date.parse(i.expiresAt) <= nowMs);
export function iocFreshness(i: Ioc, nowMs = Date.now()): string {
  if (iocExpired(i, nowMs)) return 'expired';
  const ageDays = Math.max(0, (nowMs - Date.parse(i.lastSeenAt || i.firstSeenAt)) / 864e5);
  return ageDays <= 1 ? 'fresh' : ageDays <= 7 ? 'aging' : 'stale';
}

export async function threatFeedStatus(scope: IocScope = {}) {
  const s = await loadIndex();
  const byType: Record<string, number> = {};
  const bySource: Record<string, number> = {};
  for (const i of s.iocs) { byType[i.type] = (byType[i.type] || 0) + 1; bySource[i.source] = (bySource[i.source] || 0) + 1; }
  const nowMs = Date.now();
  const aging = { fresh0to1d: 0, age1to7d: 0, age7to30d: 0, older30d: 0, expired: 0 };
  const confidenceBuckets = { high80plus: 0, medium50to79: 0, low1to49: 0, zero: 0 };
  for (const i of s.iocs) {
    const c = iocConfidence(i, nowMs);
    if (c.confidence === 0) aging.expired++;
    else if (c.ageDays <= 1) aging.fresh0to1d++;
    else if (c.ageDays <= 7) aging.age1to7d++;
    else if (c.ageDays <= 30) aging.age7to30d++;
    else aging.older30d++;
    if (c.confidence >= 80) confidenceBuckets.high80plus++;
    else if (c.confidence >= 50) confidenceBuckets.medium50to79++;
    else if (c.confidence >= 1) confidenceBuckets.low1to49++;
    else confidenceBuckets.zero++;
  }
  return {
    totalIocs: s.iocs.length, byType, bySource, feeds: s.feeds,
    iocScope: 'deployment-global (shared feed intelligence)',
    expiredIocs: s.iocs.filter((i) => iocExpired(i, nowMs)).length,
    // Scoped: only this caller's tenant match count, never a global total.
    matches: scopedMatches(s, scope).length,
    matchesScope: scope.instanceId || 'default',
    matchLogCap: MATCH_LOG_CAP,
    abuseChConfigured: !!(process.env.ABUSE_CH_AUTH_KEY || s.config.abuseChAuthKey),
    ttlDays: s.config.ttlDays,
    decayHalfLifeDays: Number(s.config.decayHalfLifeDays) || 14,
    minConfidence: Number(s.config.minConfidence) || 0,
    aging, confidenceBuckets,
    limits: 'Keyless feeds (Feodo, SANS DShield, Emerging Threats, blocklist.de, OpenPhish, Spamhaus DROP, ipsum, Tor exit list, CISA KEV) need outbound HTTPS. URLhaus/ThreatFox/MalwareBazaar need an abuse.ch Auth-Key (not-configured without one). IOCs expire after ttlDays unless manual/no-expiry; confidence decays with age (half-life configurable).',
  };
}

export interface AttackFilters {
  severity?: string; source?: string; country?: string; q?: string;
  minConfidence?: number; observedOnly?: boolean; geoOnly?: boolean;
  offset?: number; includeExpired?: boolean; maxAgeHours?: number;
  sort?: 'lastSeen' | 'confidence' | 'hits' | 'severity';
  scope?: IocScope;
}
export const ATTACK_LIMIT_MAX = 500;
const SEVERITY_RANK: Record<string, number> = { CRITICAL: 3, HIGH: 2, MEDIUM: 1 };

/** Per-feed freshness/health exactly as persisted: last attempt, last
 *  success, last error, count, age, stale (>24h without success).
 *  Feeds never attempted are absent -- the UI must say so, not invent. */
export function feedHealthOf(s: FeedState, nowMs = Date.now()) {
  const feeds: Record<string, any> = {};
  let lastOkAt: string | null = null;
  for (const [name, f] of Object.entries(s.feeds)) {
    const ageHours = f.lastOkAt
      ? Math.round((nowMs - Date.parse(f.lastOkAt)) / 36e3) / 100 : null;
    feeds[name] = { lastRefreshAt: f.lastRefreshAt, lastOkAt: f.lastOkAt,
      lastError: f.lastError, count: f.count, ageHours,
      stale: ageHours === null ? !!f.lastRefreshAt : ageHours > 24,
      down: !!f.lastError && !/not-configured/.test(f.lastError),
      notConfigured: !!f.lastError && /not-configured/.test(f.lastError) };
    if (f.lastOkAt && (!lastOkAt || f.lastOkAt > lastOkAt)) lastOkAt = f.lastOkAt;
  }
  return { feeds, lastOkAt,
    staleFeeds: Object.entries(feeds).filter(([, f]) => f.stale).map(([n]) => n),
    downFeeds: Object.entries(feeds).filter(([, f]) => f.down).map(([n]) => n),
    notConfiguredFeeds: Object.entries(feeds).filter(([, f]) => f.notConfigured).map(([n]) => n),
    autoRefresh: threatFeedAutoRefreshConfig() };
}

/** Coordinates are plotted only when the GeoIP lookup itself returned
 *  valid ones. Legacy country-centroid points (pre-2026-12-21) are
 *  stripped here so no invented point ever reaches the map. */
export function plottableGeo(i: Ioc) {
  const g = i.geo;
  if (!g) return { lat: null, lng: null, accuracy: 'none',
    note: 'No GeoIP result for this IP; not plotted.' };
  const valid = typeof g.lat === 'number' && typeof g.lng === 'number' &&
    Math.abs(g.lat) <= 90 && Math.abs(g.lng) <= 180 && !(g.lat === 0 && g.lng === 0);
  if (valid && g.accuracy !== 'country-centroid')
    return { lat: g.lat, lng: g.lng, accuracy: g.accuracy || 'city',
      note: 'Coordinates as returned by ip-api.com (approximate GeoIP, not a device location).' };
  if (g.country || g.countryCode)
    return { lat: null, lng: null, accuracy: 'country-only',
      note: 'Country known from ip-api.com but no coordinates were published; no point invented, so this IOC is listed but not plotted.' };
  return { lat: null, lng: null, accuracy: 'none',
    note: 'No GeoIP location for this IP; not plotted.' };
}

/** Map-shaped page of persisted IP IOCs (existing console contract) with
 *  server-side filters, real decayed confidence, provenance/freshness,
 *  tenant-scoped observed/hits, and stated totals/caps. Expired IOCs are
 *  excluded unless includeExpired; non-IP IOCs are counted, not hidden.
 *  These are observed feed indicators only -- this console applies no
 *  perimeter enforcement for them, and no field claims otherwise. */
export async function persistedAttacksPage(limit = 40, filters: AttackFilters = {}) {
  const s = await loadIndex();
  const nowMs = Date.now();
  const scope = filters.scope || {};
  const hitStats = scopedHitStats(s, scope);
  const q = (filters.q || '').toLowerCase();
  const excludedNonIp: Record<string, number> = {};
  let excludedExpired = 0;
  const rows = s.iocs.filter((i) => {
    if (i.type !== 'ip') { excludedNonIp[i.type] = (excludedNonIp[i.type] || 0) + 1; return false; }
    if (!filters.includeExpired && iocExpired(i, nowMs)) { excludedExpired++; return false; }
    return true;
  })
    .filter((i) => !filters.severity || i.severity === filters.severity)
    .filter((i) => !filters.source ||
      (i.sources || [i.source]).some((x) => x.toLowerCase().includes(filters.source!.toLowerCase())))
    .filter((i) => !filters.country ||
      (i.geo?.countryCode || '').toUpperCase() === filters.country!.toUpperCase() ||
      (i.geo?.country || '').toLowerCase() === filters.country!.toLowerCase())
    .filter((i) => !filters.maxAgeHours ||
      nowMs - Date.parse(i.lastSeenAt || i.firstSeenAt) <= filters.maxAgeHours * 36e5)
    .filter((i) => !q || i.value.toLowerCase().includes(q) ||
      (i.malwareFamily || '').toLowerCase().includes(q) ||
      (i.threatType || '').toLowerCase().includes(q) ||
      (i.source || '').toLowerCase().includes(q) ||
      (i.sources || []).some((x) => x.toLowerCase().includes(q)) ||
      (i.severity || '').toLowerCase().includes(q) ||
      (i.geo?.country || '').toLowerCase().includes(q) ||
      (i.geo?.countryCode || '').toLowerCase().includes(q) ||
      (i.geo?.asn || '').toLowerCase().includes(q) ||
      (i.geo?.org || '').toLowerCase().includes(q))
    .filter((i) => !filters.observedOnly || (hitStats.get(i.id)?.hits || 0) > 0)
    .filter((i) => !filters.geoOnly || (i.geo?.lat != null && i.geo?.lng != null))
    .map((i) => ({ ioc: i, conf: iocConfidence(i, nowMs),
      scoped: hitStats.get(i.id) || { hits: 0, lastHitAt: null as string | null } }))
    .filter((x) => !filters.minConfidence || x.conf.confidence >= filters.minConfidence);
  const byLastSeen = (a: any, b: any) =>
    Date.parse(b.ioc.lastSeenAt) - Date.parse(a.ioc.lastSeenAt);
  rows.sort(filters.sort === 'confidence'
    ? (a, b) => b.conf.confidence - a.conf.confidence || byLastSeen(a, b)
    : filters.sort === 'hits'
    ? (a, b) => b.scoped.hits - a.scoped.hits || byLastSeen(a, b)
    : filters.sort === 'severity'
    ? (a, b) => (SEVERITY_RANK[b.ioc.severity] || 0) - (SEVERITY_RANK[a.ioc.severity] || 0) || byLastSeen(a, b)
    : byLastSeen);
  const total = rows.length;
  const offset = Math.max(0, Math.floor(filters.offset || 0));
  const cappedLimit = Math.min(ATTACK_LIMIT_MAX, Math.max(1, Math.floor(limit) || 40));
  const attacks = rows.slice(offset, offset + cappedLimit)
    .map(({ ioc: i, conf, scoped }) => {
      const expired = iocExpired(i, nowMs);
      const observed = scoped.hits > 0;
      const geo = plottableGeo(i);
      return {
        id: `IOC-${i.value.replace(/[^A-Za-z0-9]+/g, '-')}`, iocId: i.id,
        timestamp: i.lastSeenAt, lastSeenAt: i.lastSeenAt,
        sourceIp: i.value, sourceCountry: i.geo?.country || '', sourceCountryCode: i.geo?.countryCode || '',
        sourceCity: geo.lat != null ? (i.geo?.city || '') : '',
        sourceLat: geo.lat, sourceLng: geo.lng,
        sourceAsn: i.geo?.asn || '', sourceOrg: i.geo?.org || '',
        geoAssessed: !!(i.geo && (geo.lat != null || i.geo.country || i.geo.countryCode)),
        geoSource: i.geo?.source || (i.geo ? 'ip-api.com (keyless)' : ''),
        geoAccuracy: geo.accuracy, geoNote: geo.note, plotted: geo.lat != null,
        targetNode: '', targetCountry: '', targetCountryCode: '', targetCity: '',
        targetLat: null, targetLng: null,
        // Honest: exactly what the feed asserted; '' = not provided.
        // No default threat type and no invented MITRE mapping.
        threatType: i.threatType || '', malwareFamily: i.malwareFamily,
        severity: i.severity, protocol: i.port === 443 ? 'HTTPS' : i.port === 80 ? 'HTTP' : i.port === 22 ? 'SSH' : i.port ? 'TCP' : '',
        port: i.port ?? null,
        mitreTactic: '', mitreTechnique: '',
        confidence: conf.confidence,
        confidenceBreakdown: { base: conf.base, corroborations: conf.corroborations,
          decayFactor: conf.decayFactor, ageDays: conf.ageDays },
        ageDays: conf.ageDays, freshness: iocFreshness(i, nowMs), expired,
        status: expired ? 'EXPIRED' : observed ? 'OBSERVED' : 'FEED-ONLY',
        enforcement: 'none',
        reporter: i.reporter,
        observedInTelemetry: observed, sources: i.sources || [i.source],
        provenance: { primarySource: i.source, sources: i.sources || [i.source],
          corroborations: conf.corroborations, referenceUrl: i.referenceUrl || null,
          firstSeenAt: i.firstSeenAt, lastSeenAt: i.lastSeenAt,
          expiresAt: i.expiresAt, reporter: i.reporter || null },
        referenceUrl: i.referenceUrl, attackReportsCount: i.attackReportsCount,
        feedSource: i.source,
        // Tenant-scoped from the retained match log (cap stated in the
        // envelope); never another tenant's telemetry.
        hits: scoped.hits, lastHitAt: scoped.lastHitAt,
        hitsScope: scope.instanceId || 'default',
        firstSeenAt: i.firstSeenAt, expiresAt: i.expiresAt,
      };
    });
  return {
    attacks, total, limit: cappedLimit, offset, returned: attacks.length,
    truncated: offset + attacks.length < total,
    includeExpired: !!filters.includeExpired, excludedExpired, excludedNonIp,
    sort: filters.sort || 'lastSeen',
    scope: { instanceId: scope.instanceId || 'default',
      iocScope: 'deployment-global', hitsScope: 'tenant (retained match log)' },
    caps: { limitMax: ATTACK_LIMIT_MAX, matchLogRetained: MATCH_LOG_CAP,
      iocStoreMax: MAX_IOCS },
    enforcementNote: 'Observed feed indicators only; this console applies no perimeter enforcement for them.',
    plotted: attacks.filter((a) => a.plotted).length,
    unplotted: attacks.filter((a) => !a.plotted).length,
    // Provenance envelope for the map header/overlay: real sources and
    // timestamps only. Animation in the UI cycles these stored IOCs;
    // it is not a live attack stream and no target is known/invented.
    dataProvenance: {
      realDataOnly: true,
      sourcesPresent: [...new Set(rows.flatMap(({ ioc }) => ioc.sources || [ioc.source]))].sort(),
      geoSource: 'ip-api.com (keyless) coordinates only; country-only IOCs are listed, never plotted at an invented point',
      feedHealth: feedHealthOf(s, nowMs),
      note: 'Feed IOCs as last fetched from the named sources. Markers pulse at the IOC source location only; no target, trajectory, or live attack is claimed.',
    },
    generatedAt: new Date(nowMs).toISOString(),
  };
}
export async function persistedAttacks(limit = 40, filters: AttackFilters = {}) {
  return (await persistedAttacksPage(limit, filters)).attacks;
}

export async function persistedStats(scope: IocScope = {}) {
  const s = await loadIndex();
  const nowMs = Date.now();
  const live = s.iocs.filter((i) => !iocExpired(i, nowMs));
  const liveIp = live.filter((i) => i.type === 'ip');
  const countryCounts: Record<string, { name: string; code: string; count: number }> = {};
  const threatCounts: Record<string, number> = {};
  for (const i of liveIp) {
    if (i.geo?.countryCode) {
      countryCounts[i.geo.countryCode] ||= { name: i.geo.country || '', code: i.geo.countryCode, count: 0 };
      countryCounts[i.geo.countryCode].count++;
    }
    const t = i.threatType || '(unspecified)';
    threatCounts[t] = (threatCounts[t] || 0) + 1;
  }
  const health = feedHealthOf(s, nowMs);
  const feedFreshness = health.feeds;
  const lastOk = health.lastOkAt;
  const errors = Object.entries(s.feeds)
    .filter(([, f]) => f.lastError).map(([n, f]) => `${n}: ${f.lastError}`);
  // CISA KEV + FIRST EPSS context for the map: CVEs have no geography
  // and are never plotted; counts/scores are exactly as published.
  const kevIocs = live.filter((i) => i.type === 'cve');
  const kevNewest = [...kevIocs].sort((a, b) =>
    String(b.kev?.dateAdded || '').localeCompare(String(a.kev?.dateAdded || '')));
  let epss: any = { source: EPSS_SOURCE, requested: 0, available: 0,
    highest: null, note: 'No KEV CVEs in the store yet, so no EPSS scores to show.' };
  if (kevNewest.length) {
    const sample = kevNewest.slice(0, 25).map((i) => i.value);
    const lookup = await getEpssScores(sample).catch(() => null);
    if (lookup) {
      const scored = [...lookup.byCve.entries()]
        .filter(([, v]) => v.score !== null)
        .sort((a, b) => (b[1].score || 0) - (a[1].score || 0));
      epss = { source: EPSS_SOURCE, requested: lookup.meta.requested,
        available: lookup.meta.available, stale: lookup.meta.stale,
        disabled: lookup.meta.disabled, lastOkAt: lookup.meta.lastOkAt,
        lastError: lookup.meta.lastError,
        highest: scored.length ? { cve: scored[0][0], score: scored[0][1].score,
          percentile: scored[0][1].percentile, date: scored[0][1].date,
          stale: scored[0][1].stale } : null,
        note: 'EPSS for the 25 most recently added KEV CVEs; scores exactly as FIRST published them. CVEs are not plotted (no geography).' };
    }
  }
  const kev = {
    source: 'CISA KEV (Known Exploited Vulnerabilities catalog)',
    catalogEntries: kevIocs.length,
    knownRansomwareCampaignUse: kevIocs.filter((i) => i.kev?.knownRansomwareCampaignUse === true).length,
    latestDateAdded: kevNewest[0]?.kev?.dateAdded || null,
    feed: feedFreshness['cisa-kev'] || null,
    note: 'KEV CVEs enrich vulnerability prioritization; they have no location and are never plotted on the map.',
  };
  const dayAgo = nowMs - 864e5;
  const mine = scopedMatches(s, scope);
  const matches24h = mine.filter((m: any) =>
    Date.parse(m.at || m.timestamp || '') >= dayAgo).length;
  const bySeverity: Record<string, number> = {};
  for (const i of live) bySeverity[i.severity] = (bySeverity[i.severity] || 0) + 1;
  const freshness = { fresh0to1d: 0, aging1to7d: 0, staleOver7d: 0, expired: 0 };
  for (const i of s.iocs) {
    const f = iocFreshness(i, nowMs);
    if (f === 'expired') freshness.expired++;
    else if (f === 'fresh') freshness.fresh0to1d++;
    else if (f === 'aging') freshness.aging1to7d++;
    else freshness.staleOver7d++;
  }
  const sourcesPresent = [...new Set(live.flatMap((i) => i.sources || [i.source]))].sort();
  return {
    totalRealThreatsIndexed: s.iocs.length,
    liveIocs: live.length, expiredIocs: s.iocs.length - live.length,
    liveIpIocs: liveIp.length,
    iocScope: 'deployment-global (shared feed intelligence)',
    // Tenant-scoped telemetry figures; "blocked"/"sensors" stay 0
    // because feed IOCs are observed, not perimeter-enforced.
    currentThreatVelocityEps: (matches24h / 86400).toFixed(4),
    iocMatches24h: matches24h,
    observedIocs: new Set(mine.map((m: any) => m.iocId)).size,
    matchesScope: scope.instanceId || 'default',
    matchLogCap: MATCH_LOG_CAP,
    // null = not assessed (no live IP IOCs), never a fake 0%.
    // Only real lookup coordinates count; legacy centroid points do not.
    geoCoverage: liveIp.length
      ? Math.round(1000 * liveIp.filter((i) => plottableGeo(i).lat != null).length / liveIp.length) / 10
      : null,
    geoAssessedIocs: liveIp.filter((i) => plottableGeo(i).lat != null).length,
    geoCountryOnlyIocs: liveIp.filter((i) => plottableGeo(i).accuracy === 'country-only').length,
    geoSource: 'ip-api.com (keyless) coordinates only; country-only IOCs listed, not plotted',
    kev, epss, feedHealth: health,
    bySeverity, freshness, feedFreshness,
    staleFeeds: health.staleFeeds, downFeeds: health.downFeeds,
    notConfiguredFeeds: health.notConfiguredFeeds,
    attacksBlocked24h: 0, activeSensorsOnline: 0,
    enforcement: 'none — observed indicators only; no perimeter rule applied by this console',
    topOriginCountries: Object.values(countryCounts).sort((a, b) => b.count - a.count).slice(0, 5),
    topTargetNodes: [] as any[], threatBreakdown: threatCounts,
    source: s.iocs.length ? 'persisted IOC store' : 'none',
    sourcesPresent,
    // Only sources actually present in the live store -- not a catalog
    // of feeds that may never have been configured or fetched.
    verifiedSources: sourcesPresent,
    configured: true, lastFetchedAt: lastOk,
    error: errors.length ? errors.join('; ') : null,
    iocMatches: mine.length,
  };
}

// --- STIX 2.1 export ----------------------------------------------------------
// Bundle generated only from real stored IOCs. Indicators carry the STIX
// pattern for their type, computed confidence, first/last seen validity,
// and source external references. CVEs export as vulnerability objects.
import crypto from 'crypto';
function stixId(kind: string, seed: string): string {
  const h = crypto.createHash('sha256').update(`${kind}:${seed}`).digest('hex');
  return `${kind}--${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
}
const stixEscape = (v: string) => v.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
export function buildStixBundle(iocs: Ioc[], opts: { minConfidence?: number } = {}) {
  const now = nowIso();
  const objects: any[] = [{
    type: 'identity', spec_version: '2.1', id: stixId('identity', 'eyeofhorus'),
    created: now, modified: now, name: 'Cyverax Horus Shield Threat Feed',
    identity_class: 'system',
    description: 'IOCs aggregated by this Cyverax Horus Shield instance from public feeds and operator imports; see each indicator external_references for its source.',
  }];
  let skipped = 0;
  for (const ioc of iocs) {
    const { confidence } = iocConfidence(ioc);
    if (confidence <= 0 || confidence < (opts.minConfidence || 0)) { skipped++; continue; }
    if (ioc.type === 'cve') {
      objects.push({
        type: 'vulnerability', spec_version: '2.1', id: stixId('vulnerability', ioc.value),
        created: ioc.firstSeenAt, modified: ioc.lastSeenAt,
        name: ioc.value, description: ioc.malwareFamily || ioc.threatType || '',
        external_references: [{ source_name: ioc.source, external_id: ioc.value,
          ...(ioc.referenceUrl ? { url: ioc.referenceUrl } : {}) }],
      });
      continue;
    }
    const pattern =
      ioc.type === 'ip' ? `[${ioc.value.includes(':') ? 'ipv6' : 'ipv4'}-addr:value = '${stixEscape(ioc.value)}']` :
      ioc.type === 'cidr' ? `[${ioc.value.includes(':') ? 'ipv6' : 'ipv4'}-addr:value ISSUBSET '${stixEscape(ioc.value)}']` :
      ioc.type === 'domain' ? `[domain-name:value = '${stixEscape(ioc.value)}']` :
      ioc.type === 'url' ? `[url:value = '${stixEscape(ioc.value)}']` :
      ioc.type === 'sha256' ? `[file:hashes.'SHA-256' = '${stixEscape(ioc.value)}']` :
      `[file:hashes.MD5 = '${stixEscape(ioc.value)}']`;
    objects.push({
      type: 'indicator', spec_version: '2.1', id: stixId('indicator', `${ioc.type}:${ioc.value}`),
      created: ioc.firstSeenAt, modified: ioc.lastSeenAt,
      name: `${ioc.type} ${ioc.value}`,
      description: [ioc.threatType, ioc.malwareFamily].filter(Boolean).join(' — '),
      indicator_types: ['malicious-activity'],
      pattern, pattern_type: 'stix', pattern_version: '2.1',
      valid_from: ioc.firstSeenAt,
      ...(ioc.expiresAt ? { valid_until: ioc.expiresAt } : {}),
      confidence,
      labels: [ioc.severity.toLowerCase(), ...(ioc.sources || [ioc.source])],
      external_references: [{ source_name: ioc.source,
        ...(ioc.referenceUrl ? { url: ioc.referenceUrl } : {}) }],
    });
  }
  return {
    bundle: { type: 'bundle', id: stixId('bundle', `${now}:${objects.length}`), objects },
    exported: objects.length - 1, skipped,
  };
}

/** All stored IOCs (for firewall blocklist export in server.ts). */
export async function listIocs(): Promise<Ioc[]> {
  const s = await loadIndex();
  return s.iocs;
}

/**
 * Operator-triggered GeoIP enrichment for IP IOCs that lack coordinates.
 * Keyless ip-api.com batch lookup; only IOC IPs are sent, non-public
 * ranges are classified locally and never sent. Results persist on the
 * IOC with source + accuracy labels ('city' coordinates as returned,
 * or 'country-only' with NO coordinates -- never an invented centroid
 * point). IPs with no lookup result stay unlocated.
 */
export async function enrichIocGeo(limit = 300): Promise<{
  attempted: number; enriched: number; coarse: number; countryOnly: number;
  unlocated: number; nonPublic: number; remainingWithoutGeo: number; source: string;
}> {
  const s0 = await loadIndex();
  const missing = s0.iocs.filter((i) => i.type === 'ip' && i.geo?.lat == null &&
    i.geo?.accuracy !== 'country-only');
  const batch = missing.slice(0, Math.max(1, Math.min(1000, limit)));
  const results = await geoLookupBatch(batch.map((i) => i.value));
  let enriched = 0, countryOnly = 0, unlocated = 0, nonPublic = 0;
  await store.mutate((s) => {
    for (const ioc of s.iocs) {
      const r = results.get(ioc.value);
      if (!r || ioc.type !== 'ip') continue;
      if (r.scope !== 'public') { nonPublic++; continue; }
      if (r.accuracy === 'none') { unlocated++; continue; }
      ioc.geo = {
        country: r.country, countryCode: r.countryCode, city: r.city,
        lat: r.lat, lng: r.lng, asn: r.asn, org: r.org,
        source: r.source, accuracy: r.accuracy,
      };
      if (r.accuracy === 'country-only') countryOnly++; else enriched++;
    }
    indexVersion++;
    rebuildIndex(s);
  });
  const after = await loadIndex();
  return {
    attempted: batch.length, enriched, countryOnly,
    coarse: countryOnly, // legacy field name; now means country-only, no point invented
    unlocated, nonPublic,
    remainingWithoutGeo: after.iocs.filter((i) => i.type === 'ip' && i.geo?.lat == null &&
      i.geo?.accuracy !== 'country-only' && !classifyNonPublicIp(i.value)).length,
    source: 'ip-api.com (keyless); coordinates only as returned, country-only results carry no point',
  };
}

// --- Routes -----------------------------------------------------------------
/** Sanitize operator-supplied KEV catalog fields on manual IOC import. */
export function sanitizeKev(raw: any): KevEntry | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const date = (v: any) => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : null;
  return {
    dateAdded: date(raw.dateAdded), dueDate: date(raw.dueDate),
    knownRansomwareCampaignUse: typeof raw.knownRansomwareCampaignUse === 'boolean'
      ? raw.knownRansomwareCampaignUse : null,
    vendorProject: cleanStr(raw.vendorProject, 200) || null,
    product: cleanStr(raw.product, 200) || null,
    vulnerabilityName: cleanStr(raw.vulnerabilityName, 300) || null,
    requiredAction: cleanStr(raw.requiredAction, 1000) || null,
    cwes: Array.isArray(raw.cwes)
      ? raw.cwes.slice(0, 20).map((c: any) => cleanStr(c, 30)).filter(Boolean) : [],
  };
}

/**
 * The loaded CISA KEV catalog (CVE -> catalog entry), for exposure
 * prioritization. Entries ingested before KEV fields were preserved still
 * count as catalog presence, with null catalog fields (honest unknowns)
 * until the next feed refresh fills them in.
 */
export async function getKevCatalog(): Promise<{
  entries: Map<string, KevEntry>; total: number;
  lastOkAt: string | null; lastRefreshAt: string | null; lastError: string | null;
}> {
  const s = await loadIndex();
  const entries = new Map<string, KevEntry>();
  for (const ioc of s.iocs) {
    if (ioc.type !== 'cve') continue;
    const sources = ioc.sources || [ioc.source];
    if (!sources.some((src) => /CISA KEV/i.test(src))) continue;
    if (ioc.expiresAt && Date.parse(ioc.expiresAt) <= Date.now()) continue;
    entries.set(ioc.value.toUpperCase(), ioc.kev || {
      dateAdded: null, dueDate: null, knownRansomwareCampaignUse: null,
      vendorProject: null, product: null, vulnerabilityName: null,
      requiredAction: null, cwes: [],
    });
  }
  const feed = s.feeds['cisa-kev'];
  return {
    entries, total: entries.size,
    lastOkAt: feed?.lastOkAt || null,
    lastRefreshAt: feed?.lastRefreshAt || null,
    lastError: feed?.lastError || null,
  };
}

export function registerThreatFeedRoutes(app: any, ctx: {
  audit: (req: any, a: string, d?: string) => void;
  retroHunt?: (req: any, opts: { days: number; limit: number }) => Promise<any>;
}) {
  const requireOperator = (req: any, res: any) =>
    req.auth?.role === 'viewer' ? (res.status(403).json({ error: 'Forbidden: viewer role is read-only' }), false) : true;

  const intParam = (raw: any, name: string, min: number, max: number, dflt: number) => {
    if (raw === undefined || raw === '') return { value: dflt };
    const n = Number(raw);
    if (!Number.isInteger(n) || n < min || n > max)
      return { error: `${name} must be an integer between ${min} and ${max}.` };
    return { value: n };
  };
  app.get('/api/threat-feed/status', async (req: any, res: any) =>
    res.json(await threatFeedStatus(scopeOfReq(req))));
  app.get('/api/threat-feed/iocs', async (req: any, res: any) => {
    const s = await loadIndex();
    const type = cleanStr(req.query?.type, 20);
    if (type && !['ip', 'domain', 'url', 'sha256', 'md5', 'cidr', 'cve'].includes(type))
      return res.status(400).json({ error: 'type must be one of: ip, domain, url, sha256, md5, cidr, cve.' });
    const severity = cleanStr(req.query?.severity, 20);
    if (severity && !['CRITICAL', 'HIGH', 'MEDIUM'].includes(severity))
      return res.status(400).json({ error: 'severity must be CRITICAL, HIGH or MEDIUM.' });
    const lim = intParam(req.query?.limit, 'limit', 1, 1000, 200);
    if (lim.error) return res.status(400).json({ error: lim.error });
    const off = intParam(req.query?.offset, 'offset', 0, 1000000, 0);
    if (off.error) return res.status(400).json({ error: off.error });
    const includeExpiredRaw = String(req.query?.includeExpired ?? 'true');
    if (!/^(true|false|1|0)$/i.test(includeExpiredRaw))
      return res.status(400).json({ error: 'includeExpired must be true or false.' });
    const includeExpired = /^(true|1)$/i.test(includeExpiredRaw);
    const q = cleanStr(req.query?.q, 200).toLowerCase();
    const nowMs = Date.now();
    const hitStats = scopedHitStats(s, scopeOfReq(req));
    const list = s.iocs
      .filter((i) => (!type || i.type === type) && (!severity || i.severity === severity) &&
        (includeExpired || !iocExpired(i, nowMs)) &&
        (!q || i.value.toLowerCase().includes(q) ||
          (i.malwareFamily || '').toLowerCase().includes(q) ||
          (i.threatType || '').toLowerCase().includes(q) ||
          (i.sources || [i.source]).some((x) => x.toLowerCase().includes(q))))
      .sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt));
    const page = list.slice(off.value, off.value + lim.value);
    res.json({ total: list.length, limit: lim.value, offset: off.value,
      returned: page.length, truncated: off.value + page.length < list.length,
      includeExpired, iocScope: 'deployment-global',
      caps: { limitMax: 1000, matchLogRetained: MATCH_LOG_CAP },
      iocs: page.map((i) => {
        const scoped = hitStats.get(i.id) || { hits: 0, lastHitAt: null };
        return { ...i, ...iocConfidence(i, nowMs),
          expired: iocExpired(i, nowMs), freshness: iocFreshness(i, nowMs),
          // Tenant-scoped hits replace the global counter in this view.
          hits: scoped.hits, lastHitAt: scoped.lastHitAt,
          observedInTelemetry: scoped.hits > 0 };
      }) });
  });
  app.get('/api/threat-feed/matches', async (req: any, res: any) => {
    const lim = intParam(req.query?.limit, 'limit', 1, MATCH_LOG_CAP, 200);
    if (lim.error) return res.status(400).json({ error: lim.error });
    const off = intParam(req.query?.offset, 'offset', 0, MATCH_LOG_CAP, 0);
    if (off.error) return res.status(400).json({ error: off.error });
    const s = await loadIndex();
    // Tenant-scoped, including 'all' bounded by allowedInstances.
    const list = scopedMatches(s, scopeOfReq(req));
    const page = list.slice(off.value, off.value + lim.value);
    res.json({ total: list.length, limit: lim.value, offset: off.value,
      returned: page.length, truncated: off.value + page.length < list.length,
      matchLogCap: MATCH_LOG_CAP, matches: page });
  });
  app.post('/api/threat-feed/refresh', async (req: any, res: any) => {
    if (req.auth?.masterAdmin !== true) return res.status(403).json({ error: 'Forbidden: master-admin only. Threat-feed refresh is deployment-global.' });
    const result = await refreshThreatFeeds();
    ctx.audit(req, 'threat-feed.refresh', `${result.total} IOCs (${result.added} added)`);
    res.status(result.ok ? 200 : 502).json({ success: result.ok, ...result,
      error: result.ok ? null : 'All public threat feeds failed; persisted IOCs were kept.' });
  });
  app.post('/api/threat-feed/config', async (req: any, res: any) => {
    if (req.auth?.masterAdmin !== true) return res.status(403).json({ error: 'Forbidden: master-admin only. Threat-feed configuration is deployment-global.' });
    for (const [field, min, max] of [['ttlDays', 1, 365],
        ['decayHalfLifeDays', 1, 365], ['minConfidence', 0, 100]] as const) {
      if (req.body?.[field] === undefined) continue;
      const n = Number(req.body[field]);
      if (!Number.isFinite(n) || n < min || n > max)
        return res.status(400).json({ error: `${field} must be a number between ${min} and ${max}.` });
    }
    await store.mutate((s) => {
      if (typeof req.body?.abuseChAuthKey === 'string') s.config.abuseChAuthKey = req.body.abuseChAuthKey.trim();
      if (req.body?.ttlDays !== undefined) s.config.ttlDays = Number(req.body.ttlDays);
      if (req.body?.decayHalfLifeDays !== undefined)
        s.config.decayHalfLifeDays = Number(req.body.decayHalfLifeDays);
      if (req.body?.minConfidence !== undefined)
        s.config.minConfidence = Number(req.body.minConfidence);
    });
    ctx.audit(req, 'threat-feed.config', 'updated (secret value not logged)');
    res.json(await threatFeedStatus(scopeOfReq(req)));
  });
  // Manual add / bulk import (JSON array or newline/CSV text). Manual IOCs
  // have no expiry unless ttlDays is supplied.
  app.post('/api/threat-feed/iocs', async (req: any, res: any) => {
    if (req.auth?.masterAdmin !== true) return res.status(403).json({ error: 'Forbidden: master-admin only. The IOC store is deployment-global.' });
    if (req.body?.severity !== undefined &&
        !['CRITICAL', 'HIGH', 'MEDIUM'].includes(req.body.severity))
      return res.status(400).json({ error: 'severity must be CRITICAL, HIGH or MEDIUM.' });
    if (req.body?.ttlDays !== undefined &&
        (!Number.isFinite(Number(req.body.ttlDays)) ||
         Number(req.body.ttlDays) <= 0 || Number(req.body.ttlDays) > 365))
      return res.status(400).json({ error: 'ttlDays must be a number between 1 and 365.' });
    const items: Array<Partial<Ioc> & { type: IocType; value: string }> = [];
    const rejected: string[] = [];
    const addOne = (rawValue: any, rawType?: any, extra: any = {}) => {
      const type = (['ip', 'domain', 'url', 'sha256', 'md5', 'cidr', 'cve'].includes(rawType) ? rawType : detectIocType(String(rawValue || ''))) as IocType | null;
      const value = type ? normalizeIocValue(type, String(rawValue || '')) : null;
      if (!type || !value) { rejected.push(String(rawValue).slice(0, 120)); return; }
      if (extra.severity !== undefined &&
          !['CRITICAL', 'HIGH', 'MEDIUM'].includes(extra.severity)) {
        rejected.push(`${String(rawValue).slice(0, 100)} (invalid severity)`); return;
      }
      // Provenance: an operator import can never claim to BE a feed
      // (that would inflate the confidence base). A supplied label is
      // kept, namespaced under manual.
      const label = cleanStr(extra.source, 60);
      items.push({ type, value,
        source: label && !/^manual$/i.test(label) ? `manual (${label})` : 'manual',
        threatType: cleanStr(extra.threatType, 60), malwareFamily: cleanStr(extra.malwareFamily, 120),
        severity: ['CRITICAL', 'HIGH', 'MEDIUM'].includes(extra.severity)
          ? extra.severity : (req.body?.severity || 'HIGH'),
        referenceUrl: cleanStr(extra.referenceUrl, 500),
        expiresAt: Number(req.body?.ttlDays) > 0
          ? new Date(Date.now() + Number(req.body.ttlDays) * 864e5).toISOString() : null,
        kev: sanitizeKev(extra.kev) });
    };
    if (Array.isArray(req.body?.iocs)) {
      for (const it of req.body.iocs.slice(0, 5000))
        addOne(typeof it === 'string' ? it : it?.value, typeof it === 'object' ? it?.type : undefined, it || {});
    } else if (typeof req.body?.text === 'string') {
      for (const line of req.body.text.split(/[\r\n,;]+/).slice(0, 5000))
        if (line.trim()) addOne(line.trim());
    } else {
      addOne(req.body?.value, req.body?.type, req.body || {});
    }
    if (!items.length) return res.status(400).json({ error: 'No valid IOCs supplied (ip/domain/url/sha256/md5/cidr/cve).', rejected });
    let result: any;
    await store.mutate((s) => { result = upsertIocs(s, items, 0); });
    ctx.audit(req, 'threat-feed.iocs.import', `${items.length} IOCs`);
    res.status(201).json({ success: true, ...result, rejected });
  });
  app.delete('/api/threat-feed/iocs/:id', async (req: any, res: any) => {
    if (req.auth?.masterAdmin !== true) return res.status(403).json({ error: 'Forbidden: master-admin only. The IOC store is deployment-global.' });
    let removed = 0;
    await store.mutate((s) => {
      const before = s.iocs.length;
      s.iocs = s.iocs.filter((i) => i.id !== req.params.id);
      removed = before - s.iocs.length;
      indexVersion++;
      rebuildIndex(s);
    });
    if (!removed) return res.status(404).json({ error: 'IOC not found' });
    ctx.audit(req, 'threat-feed.iocs.delete', req.params.id);
    res.json({ success: true });
  });
  // STIX 2.1 sharing export (real IOCs only; ?minConfidence=&type=&limit=).
  app.get('/api/threat-feed/export/stix', async (req: any, res: any) => {
    const s = await loadIndex();
    const type = cleanStr(req.query?.type, 20);
    const limit = Math.min(50000, Math.max(1, Number(req.query?.limit) || 5000));
    const minConfidence = Math.max(0, Math.min(100, Number(req.query?.minConfidence) || 0));
    const list = s.iocs.filter((i) => !type || i.type === type).slice(0, limit);
    const { bundle, exported, skipped } = buildStixBundle(list, { minConfidence });
    ctx.audit(req, 'threat-feed.export.stix', `${exported} objects (${skipped} skipped)`);
    res.setHeader('Content-Disposition', 'attachment; filename="eyeofhorus-threat-feed.stix.json"');
    res.setHeader('X-STIX-Exported', String(exported));
    res.setHeader('X-STIX-Skipped', String(skipped));
    res.json(bundle);
  });
  // Retro-hunt: match current IOCs against historical stored events and
  // alert on hits that were ingested before the IOC was known.
  app.post('/api/threat-feed/retro-hunt', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    if (!ctx.retroHunt)
      return res.status(501).json({ error: 'Retro-hunt is not wired in this deployment.' });
    await loadIndex();
    const days = Math.min(365, Math.max(1, Number(req.body?.days) || 30));
    const limit = Math.min(50000, Math.max(1, Number(req.body?.limit) || 10000));
    const result = await ctx.retroHunt(req, { days, limit });
    ctx.audit(req, 'threat-feed.retro-hunt',
      `${result.eventsScanned} events, ${result.matches} matches, ${result.alertsCreated} alerts`);
    res.json({ success: true, days, ...result });
  });
  // Dry-run match check (no hit recorded).
  app.post('/api/threat-feed/match-test', async (req: any, res: any) => {
    await loadIndex();
    const event = {
      source_ip: req.body?.sourceIp || '', destination: { ip: req.body?.destinationIp || '', domain: req.body?.domain || '' },
      dns: { question: req.body?.domain || '' }, file: { hash: req.body?.hash || '' },
      message: cleanStr(req.body?.message, 4000), fields: { url: req.body?.url || '' },
    };
    const hits = matchEventIocs(event);
    res.json({ matched: hits.length > 0, hits });
  });
}
