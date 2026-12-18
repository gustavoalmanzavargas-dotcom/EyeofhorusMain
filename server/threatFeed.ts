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
import { safeFetch, readBodyCapped } from './security';

export type IocType = 'ip' | 'domain' | 'url' | 'sha256' | 'md5';
export interface Ioc {
  id: string; type: IocType; value: string; source: string;
  threatType: string; malwareFamily: string; severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  firstSeenAt: string; lastSeenAt: string; expiresAt: string | null;
  referenceUrl: string; hits: number; lastHitAt: string | null;
  geo?: { country: string; countryCode: string; city: string; lat: number | null; lng: number | null; asn: string; org: string };
  port?: number | null; reporter?: string; attackReportsCount?: number;
}
interface FeedState {
  iocs: Ioc[];
  matches: any[];
  config: { abuseChAuthKey: string; ttlDays: number };
  feeds: Record<string, { lastRefreshAt: string | null; lastOkAt: string | null; lastError: string | null; count: number }>;
}

const store = new KvStore<FeedState>('threat_feed_v1', () => ({
  iocs: [], matches: [],
  config: { abuseChAuthKey: '', ttlDays: 30 },
  feeds: {},
}));

const MAX_IOCS = 20000;
const keyOf = (type: string, value: string) => `${type}:${value.toLowerCase()}`;
// In-memory match index rebuilt from persisted state; ingest is synchronous.
let index = new Map<string, Ioc>();
let indexReady = false;

async function loadIndex(): Promise<FeedState> {
  const s = await store.load();
  index = new Map(s.iocs.map((i) => [keyOf(i.type, i.value), i]));
  indexReady = true;
  return s;
}
// Warm the index at boot so the first ingested events can already match
// IOCs persisted by a previous run. Failure leaves matching empty (honest:
// no IOCs loaded yet), never synthetic.
loadIndex().catch((e) => console.warn('[ThreatFeed] initial load failed:', e?.message || e));

export function normalizeIocValue(type: IocType, raw: string): string | null {
  const v = String(raw || '').trim();
  if (!v) return null;
  if (type === 'ip') return /^\d{1,3}(\.\d{1,3}){3}$/.test(v) && v.split('.').every((o) => Number(o) <= 255) ? v : null;
  if (type === 'domain') {
    const d = v.toLowerCase().replace(/\.$/, '');
    return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(d) ? d : null;
  }
  if (type === 'url') { try { const u = new URL(v); return /^https?:$/.test(u.protocol) ? v : null; } catch { return null; } }
  if (type === 'sha256') return /^[a-f0-9]{64}$/i.test(v) ? v.toLowerCase() : null;
  if (type === 'md5') return /^[a-f0-9]{32}$/i.test(v) ? v.toLowerCase() : null;
  return null;
}
export function detectIocType(raw: string): IocType | null {
  const v = String(raw || '').trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return 'ip';
  if (/^https?:\/\//i.test(v)) return 'url';
  if (/^[a-f0-9]{64}$/i.test(v)) return 'sha256';
  if (/^[a-f0-9]{32}$/i.test(v)) return 'md5';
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
      if (expiresAt) existing.expiresAt = expiresAt;
      if (inc.geo) existing.geo = inc.geo;
      if (inc.malwareFamily) existing.malwareFamily = inc.malwareFamily;
      updated++;
    } else {
      const ioc: Ioc = {
        id: uid('ioc'), type: inc.type, value, source: inc.source || 'manual',
        threatType: inc.threatType || '', malwareFamily: inc.malwareFamily || '',
        severity: inc.severity || 'HIGH', firstSeenAt: now, lastSeenAt: now,
        expiresAt, referenceUrl: inc.referenceUrl || '', hits: 0, lastHitAt: null,
        geo: inc.geo, port: inc.port ?? null, reporter: inc.reporter,
        attackReportsCount: inc.attackReportsCount,
      };
      s.iocs.push(ioc); byKey.set(k, ioc); added++;
    }
  }
  // Prune expired + cap size (oldest last-seen first; manual no-expiry kept).
  const nowMs = Date.now();
  s.iocs = s.iocs.filter((i) => !i.expiresAt || Date.parse(i.expiresAt) > nowMs);
  if (s.iocs.length > MAX_IOCS)
    s.iocs = s.iocs.sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt)).slice(0, MAX_IOCS);
  index = new Map(s.iocs.map((i) => [keyOf(i.type, i.value), i]));
  indexReady = true;
  return { added, updated, total: s.iocs.length };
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
      const res = await fetch('http://ip-api.com/batch', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(ips.slice(i, i + 100)), signal: AbortSignal.timeout(7000),
      });
      const data = res.ok ? await res.json().catch(() => null) : null;
      if (Array.isArray(data)) for (const g of data)
        if (g?.status === 'success' && g.query) out.set(g.query, {
          country: g.country || '', countryCode: g.countryCode || '',
          city: g.city || g.regionName || '',
          lat: typeof g.lat === 'number' ? g.lat : null,
          lng: typeof g.lon === 'number' ? g.lon : null,
          asn: g.as || '', org: g.org || g.isp || '',
        });
    } catch { /* geo stays empty; IOC still published */ }
  }
  return out;
}

export interface RefreshResult {
  ok: boolean; added: number; updated: number; total: number;
  feeds: Record<string, { ok: boolean; count: number; error: string | null; configured?: boolean }>;
}

export async function refreshThreatFeeds(): Promise<RefreshResult> {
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
  return hits;
}

/** Record a match (hit count + match log) without blocking ingestion. */
export function recordIocMatches(event: any, hits: Ioc[]) {
  if (!hits.length) return;
  store.mutate((s) => {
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
  }).catch((e) => console.warn('[ThreatFeed] match record failed:', e?.message || e));
}

export async function threatFeedStatus() {
  const s = await loadIndex();
  const byType: Record<string, number> = {};
  const bySource: Record<string, number> = {};
  for (const i of s.iocs) { byType[i.type] = (byType[i.type] || 0) + 1; bySource[i.source] = (bySource[i.source] || 0) + 1; }
  return {
    totalIocs: s.iocs.length, byType, bySource, feeds: s.feeds,
    matches: s.matches.length,
    abuseChConfigured: !!(process.env.ABUSE_CH_AUTH_KEY || s.config.abuseChAuthKey),
    ttlDays: s.config.ttlDays,
    limits: 'Public feeds (Feodo, SANS DShield, Emerging Threats, blocklist.de) need outbound HTTPS. URLhaus/ThreatFox/MalwareBazaar need an abuse.ch Auth-Key (not-configured without one). IOCs expire after ttlDays unless manual/no-expiry.',
  };
}

/** Map-shaped view of persisted IP IOCs (existing console contract). */
export async function persistedAttacks(limit = 40) {
  const s = await loadIndex();
  return s.iocs.filter((i) => i.type === 'ip')
    .sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt))
    .slice(0, limit)
    .map((i) => ({
      id: `IOC-${i.value.replace(/\./g, '-')}`, timestamp: i.lastSeenAt,
      sourceIp: i.value, sourceCountry: i.geo?.country || '', sourceCountryCode: i.geo?.countryCode || '',
      sourceCity: i.geo?.city || '', sourceLat: i.geo?.lat ?? null, sourceLng: i.geo?.lng ?? null,
      sourceAsn: i.geo?.asn || '', sourceOrg: i.geo?.org || '',
      targetNode: '', targetCountry: '', targetCountryCode: '', targetCity: '',
      targetLat: null, targetLng: null,
      threatType: i.threatType || 'Botnet C2', malwareFamily: i.malwareFamily,
      severity: i.severity, protocol: i.port === 443 ? 'HTTPS' : i.port === 80 ? 'HTTP' : i.port === 22 ? 'SSH' : i.port ? 'TCP' : '',
      port: i.port ?? null,
      mitreTactic: 'Command and Control', mitreTechnique: 'T1071.001',
      confidence: null, status: 'OBSERVED', reporter: i.reporter,
      referenceUrl: i.referenceUrl, attackReportsCount: i.attackReportsCount,
      feedSource: i.source, hits: i.hits, firstSeenAt: i.firstSeenAt, expiresAt: i.expiresAt,
    }));
}

export async function persistedStats() {
  const s = await loadIndex();
  const attacks = await persistedAttacks(100000);
  const countryCounts: Record<string, { name: string; code: string; count: number }> = {};
  const threatCounts: Record<string, number> = {};
  for (const a of attacks as any[]) {
    if (a.sourceCountryCode) {
      countryCounts[a.sourceCountryCode] ||= { name: a.sourceCountry, code: a.sourceCountryCode, count: 0 };
      countryCounts[a.sourceCountryCode].count++;
    }
    threatCounts[a.threatType] = (threatCounts[a.threatType] || 0) + 1;
  }
  const lastOk = Object.values(s.feeds).map((f) => f.lastOkAt).filter(Boolean).sort().pop() || null;
  const errors = Object.entries(s.feeds).filter(([, f]) => f.lastError)
    .map(([n, f]) => `${n}: ${f.lastError}`);
  return {
    totalRealThreatsIndexed: s.iocs.length,
    currentThreatVelocityEps: '0.0', attacksBlocked24h: 0, activeSensorsOnline: 0,
    topOriginCountries: Object.values(countryCounts).sort((a, b) => b.count - a.count).slice(0, 5),
    topTargetNodes: [] as any[], threatBreakdown: threatCounts,
    source: s.iocs.length ? 'persisted IOC store (abuse.ch/SANS ISC/manual)' : 'none',
    configured: true, lastFetchedAt: lastOk,
    error: errors.length ? errors.join('; ') : null,
    verifiedSources: ['abuse.ch Feodo Tracker', 'abuse.ch URLhaus', 'SANS Internet Storm Center (DShield)',
      'abuse.ch URLhaus (Auth-Key)', 'abuse.ch ThreatFox (Auth-Key)', 'abuse.ch MalwareBazaar (Auth-Key)',
      'Emerging Threats compromised-ips', 'blocklist.de'],
    iocMatches: s.matches.length,
  };
}

// --- Routes -----------------------------------------------------------------
export function registerThreatFeedRoutes(app: any, ctx: { audit: (req: any, a: string, d?: string) => void }) {
  const requireOperator = (req: any, res: any) =>
    req.auth?.role === 'viewer' ? (res.status(403).json({ error: 'Forbidden: viewer role is read-only' }), false) : true;

  app.get('/api/threat-feed/status', async (_req: any, res: any) => res.json(await threatFeedStatus()));
  app.get('/api/threat-feed/iocs', async (req: any, res: any) => {
    const s = await loadIndex();
    const type = cleanStr(req.query?.type, 20); const q = cleanStr(req.query?.q, 200).toLowerCase();
    const limit = Math.min(1000, Math.max(1, Number(req.query?.limit) || 200));
    const list = s.iocs
      .filter((i) => (!type || i.type === type) && (!q || i.value.toLowerCase().includes(q) || i.malwareFamily.toLowerCase().includes(q)))
      .sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt));
    res.json({ total: list.length, iocs: list.slice(0, limit) });
  });
  app.get('/api/threat-feed/matches', async (req: any, res: any) => {
    const s = await loadIndex();
    const list = req.instanceId === 'all' ? s.matches
      : s.matches.filter((m) => (m.instanceId || 'default') === (req.instanceId || 'default'));
    res.json(list.slice(0, 200));
  });
  app.post('/api/threat-feed/refresh', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const result = await refreshThreatFeeds();
    ctx.audit(req, 'threat-feed.refresh', `${result.total} IOCs (${result.added} added)`);
    res.status(result.ok ? 200 : 502).json({ success: result.ok, ...result,
      error: result.ok ? null : 'All public threat feeds failed; persisted IOCs were kept.' });
  });
  app.post('/api/threat-feed/config', async (req: any, res: any) => {
    if (req.auth?.role !== 'admin') return res.status(403).json({ error: 'Forbidden: administrator role required' });
    await store.mutate((s) => {
      if (typeof req.body?.abuseChAuthKey === 'string') s.config.abuseChAuthKey = req.body.abuseChAuthKey.trim();
      if (Number(req.body?.ttlDays) > 0) s.config.ttlDays = Math.min(365, Number(req.body.ttlDays));
    });
    ctx.audit(req, 'threat-feed.config', 'updated (secret value not logged)');
    res.json(await threatFeedStatus());
  });
  // Manual add / bulk import (JSON array or newline/CSV text). Manual IOCs
  // have no expiry unless ttlDays is supplied.
  app.post('/api/threat-feed/iocs', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const items: Array<Partial<Ioc> & { type: IocType; value: string }> = [];
    const rejected: string[] = [];
    const addOne = (rawValue: any, rawType?: any, extra: any = {}) => {
      const type = (['ip', 'domain', 'url', 'sha256', 'md5'].includes(rawType) ? rawType : detectIocType(String(rawValue || ''))) as IocType | null;
      const value = type ? normalizeIocValue(type, String(rawValue || '')) : null;
      if (!type || !value) { rejected.push(String(rawValue).slice(0, 120)); return; }
      items.push({ type, value, source: extra.source || 'manual',
        threatType: cleanStr(extra.threatType, 60), malwareFamily: cleanStr(extra.malwareFamily, 120),
        severity: ['CRITICAL', 'HIGH', 'MEDIUM'].includes(extra.severity) ? extra.severity : 'HIGH',
        referenceUrl: cleanStr(extra.referenceUrl, 500),
        expiresAt: Number(req.body?.ttlDays) > 0
          ? new Date(Date.now() + Number(req.body.ttlDays) * 864e5).toISOString() : null });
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
    if (!items.length) return res.status(400).json({ error: 'No valid IOCs supplied (ip/domain/url/sha256/md5).', rejected });
    let result: any;
    await store.mutate((s) => { result = upsertIocs(s, items, 0); });
    ctx.audit(req, 'threat-feed.iocs.import', `${items.length} IOCs`);
    res.status(201).json({ success: true, ...result, rejected });
  });
  app.delete('/api/threat-feed/iocs/:id', async (req: any, res: any) => {
    let removed = 0;
    await store.mutate((s) => {
      const before = s.iocs.length;
      s.iocs = s.iocs.filter((i) => i.id !== req.params.id);
      removed = before - s.iocs.length;
      index = new Map(s.iocs.map((i) => [keyOf(i.type, i.value), i]));
    });
    if (!removed) return res.status(404).json({ error: 'IOC not found' });
    res.json({ success: true });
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
