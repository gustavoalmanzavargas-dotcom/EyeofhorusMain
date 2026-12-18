// SIEM scale depth (phase 6, workstream C): perimeter blocklist export,
// GeoIP coarse enrichment helpers, log-source dead-source evaluation,
// cold-storage archival to S3-compatible storage, and saved-search
// sharing rules.
//
// Honesty rules (same as the rest of Eyeofhorus):
//  * Firewall export is EXPORT-ONLY. Eyeofhorus has no live pfSense /
//    OPNsense / iptables / nftables control channel; it renders a file an
//    operator (or the firewall's own URL-table / alias scheduler) loads.
//    Nothing here claims a block was enforced on a perimeter device.
//  * GeoIP: private/reserved ranges are classified locally (exact, RFC
//    ranges). Public-IP location comes from the keyless ip-api.com batch
//    service (operator-triggered, IOC IPs only) and is labelled with its
//    source and accuracy. When only a country is known, the bundled
//    country-centroid table supplies a COARSE map point, labelled
//    accuracy:'country-centroid' -- never presented as a precise fix.
//    No location is invented for an IP we could not look up.
//  * Cold archival uploads a real gzip NDJSON object to an operator-
//    configured S3-compatible bucket (SigV4, no SDK), then verifies it
//    by reading it back and comparing SHA-256. Without endpoint/bucket/
//    credentials it reports not-configured and uploads nothing.
import crypto from 'crypto';
import zlib from 'zlib';
import { safeFetch } from '../security';

// ---------------------------------------------------------------------------
// IP helpers
// ---------------------------------------------------------------------------
export function ipv4ToInt(ip: string): number | null {
  const parts = String(ip || '').split('.');
  if (parts.length !== 4 || parts.some((o) => !/^\d{1,3}$/.test(o) || Number(o) > 255)) return null;
  return parts.reduce((acc, o) => ((acc << 8) | Number(o)) >>> 0, 0);
}
export function isValidIpv4(ip: string): boolean { return ipv4ToInt(ip) !== null; }
export function parseCidr(v: string): { network: string; bits: number } | null {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(String(v || '').trim());
  if (!m || Number(m[2]) > 32 || ipv4ToInt(m[1]) === null) return null;
  return { network: m[1], bits: Number(m[2]) };
}
/** Exact local classification for non-public ranges; null for public IPs. */
export function classifyNonPublicIp(ip: string): { scope: string; label: string } | null {
  const n = ipv4ToInt(ip);
  if (n === null) return null;
  const [a, b] = ip.split('.').map(Number);
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168))
    return { scope: 'private', label: 'RFC1918 private address (no GeoIP location exists)' };
  if (a === 127) return { scope: 'loopback', label: 'Loopback address' };
  if (a === 169 && b === 254) return { scope: 'link-local', label: 'Link-local address' };
  if (a === 100 && b >= 64 && b <= 127)
    return { scope: 'cgnat', label: 'RFC6598 shared/CGNAT address space' };
  const c = Number(ip.split('.')[2]);
  if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113))
    return { scope: 'documentation', label: 'RFC5737 documentation/test range (not a real host)' };
  if (a === 198 && (b === 18 || b === 19)) return { scope: 'benchmark', label: 'RFC2544 benchmarking range' };
  if (a >= 224 && a <= 239) return { scope: 'multicast', label: 'Multicast address' };
  if (a >= 240 || ip === '255.255.255.255') return { scope: 'reserved', label: 'Reserved address' };
  if (a === 0) return { scope: 'reserved', label: 'RFC1122 "this network" address' };
  return null;
}
export const isPublicIp = (ip: string) => isValidIpv4(ip) && classifyNonPublicIp(ip) === null;

// ---------------------------------------------------------------------------
// Perimeter blocklist export (export-only)
// ---------------------------------------------------------------------------
export type FirewallFormat = 'pfsense' | 'opnsense' | 'iptables' | 'nftables' | 'plain' | 'json';
export const FIREWALL_FORMATS: FirewallFormat[] = ['pfsense', 'opnsense', 'iptables', 'nftables', 'plain', 'json'];

export interface BlocklistEntry {
  value: string; type: string; source?: string; severity?: string;
  confidence?: number; hits?: number;
}
export interface BlocklistExport {
  format: FirewallFormat; filename: string; contentType: string; content: string;
  included: number; skipped: Array<{ value: string; type: string; reason: string }>;
  generatedAt: string; note: string;
}

const EXPORT_NOTE =
  'Export-only: Eyeofhorus does not push rules to a perimeter firewall. ' +
  'Load this file with the firewall\'s own alias/URL-table scheduler or apply the script on the host; ' +
  'enforcement happens there, not in Eyeofhorus.';

// Address ranges behind classifyNonPublicIp(), for overlap tests: a
// CIDR whose network address is public can still cover private space
// (e.g. 45.0.0.0/1 covers 10.0.0.0/8), and a CIDR can cover a
// whitelisted host without equalling it. Both must be excluded whole --
// an IP firewall set cannot carve holes out of a prefix.
const NON_PUBLIC_RANGES: Array<[string, number, string]> = [
  ['10.0.0.0', 8, 'private'], ['172.16.0.0', 12, 'private'],
  ['192.168.0.0', 16, 'private'], ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local'], ['100.64.0.0', 10, 'cgnat'],
  ['192.0.2.0', 24, 'documentation'], ['198.51.100.0', 24, 'documentation'],
  ['203.0.113.0', 24, 'documentation'], ['198.18.0.0', 15, 'benchmark'],
  ['224.0.0.0', 4, 'multicast'], ['240.0.0.0', 4, 'reserved'],
  ['0.0.0.0', 8, 'reserved'],
];
function ipRange(value: string): { start: number; end: number } | null {
  const cidr = parseCidr(value);
  if (cidr) {
    const size = 2 ** (32 - cidr.bits);
    const start = Math.floor((ipv4ToInt(cidr.network) || 0) / size) * size;
    return { start, end: start + size - 1 };
  }
  const n = ipv4ToInt(value);
  return n === null ? null : { start: n, end: n };
}
const rangesOverlap = (a: { start: number; end: number }, b: { start: number; end: number }) =>
  a.start <= b.end && b.start <= a.end;

/**
 * Render IP/CIDR indicators as a firewall blocklist. Non-IP indicators
 * (domain/url/hash/cve) cannot be enforced by an IP firewall and are
 * reported in `skipped`, never silently dropped. Whitelisted and (by
 * default) non-public addresses are excluded so an export cannot lock
 * out the LAN or the operator's own jump host. Exclusion is by range
 * overlap, not string equality: a CIDR covering a whitelisted host or
 * any non-public range is skipped whole.
 */
export function buildFirewallBlocklist(
  entries: BlocklistEntry[], format: FirewallFormat,
  opts: { whitelist?: string[]; excludeNonPublic?: boolean; generatedAt?: string; instanceId?: string } = {},
): BlocklistExport {
  const generatedAt = opts.generatedAt || new Date().toISOString();
  const whitelistRanges = (opts.whitelist || [])
    .map((v) => String(v).trim()).filter(Boolean)
    .map((v) => ({ value: v, range: ipRange(v) }))
    .filter((w): w is { value: string; range: { start: number; end: number } } => !!w.range);
  const nonPublicRanges = NON_PUBLIC_RANGES.map(([net, bits, scope]) => ({
    scope, range: ipRange(`${net}/${bits}`)!,
  }));
  const excludeNonPublic = opts.excludeNonPublic !== false;
  const skipped: BlocklistExport['skipped'] = [];
  const seen = new Set<string>();
  const nets: string[] = []; // ip or cidr strings, deduped, sorted
  for (const e of entries) {
    const value = String(e.value || '').trim();
    if (e.type !== 'ip' && e.type !== 'cidr') {
      skipped.push({ value, type: e.type, reason: 'not an IP/CIDR indicator (IP firewalls cannot enforce it)' });
      continue;
    }
    const cidr = e.type === 'cidr' ? parseCidr(value) : null;
    if (e.type === 'ip' && !isValidIpv4(value)) { skipped.push({ value, type: e.type, reason: 'invalid IPv4 address' }); continue; }
    if (e.type === 'cidr' && !cidr) { skipped.push({ value, type: e.type, reason: 'invalid CIDR' }); continue; }
    const range = ipRange(value)!;
    const whitelisted = whitelistRanges.find((w) => rangesOverlap(range, w.range));
    if (whitelisted) {
      skipped.push({ value, type: e.type,
        reason: whitelisted.value === value ? 'on the instance whitelist'
          : `covers whitelisted ${whitelisted.value} (prefix cannot carve it out)` });
      continue;
    }
    if (excludeNonPublic) {
      const nonPublic = nonPublicRanges.find((r) => rangesOverlap(range, r.range));
      if (nonPublic) {
        skipped.push({ value, type: e.type,
          reason: `overlaps non-public range (${nonPublic.scope}) excluded by default` });
        continue;
      }
    }
    if (seen.has(value)) continue;
    seen.add(value);
    nets.push(value);
  }
  nets.sort((x, y) => (ipv4ToInt(x.split('/')[0]) || 0) - (ipv4ToInt(y.split('/')[0]) || 0));
  const header = [
    `Eyeofhorus perimeter blocklist (${format})`,
    `Generated: ${generatedAt}${opts.instanceId ? `  Instance: ${opts.instanceId}` : ''}`,
    `Entries: ${nets.length} IP/CIDR indicators from the IOC store + instance blacklist`,
    EXPORT_NOTE,
  ];
  let content = ''; let filename = ''; let contentType = 'text/plain; charset=utf-8';
  if (format === 'pfsense' || format === 'opnsense' || format === 'plain') {
    // pfSense URL Table / OPNsense URL Table (IPs) alias: one IP/CIDR per
    // line; '#' comment lines are ignored by both.
    filename = `eyeofhorus-blocklist-${format}.txt`;
    content = header.map((h) => `# ${h}`).join('\n') + '\n' + nets.join('\n') + (nets.length ? '\n' : '');
  } else if (format === 'iptables') {
    filename = 'eyeofhorus-blocklist-iptables.sh';
    const adds = nets.map((n) => `ipset add -exist eyeofhorus_block ${n}`).join('\n');
    content = [
      '#!/bin/sh', ...header.map((h) => `# ${h}`),
      '# Requires ipset + iptables on the target host. Review before running.',
      'set -eu',
      'ipset create -exist eyeofhorus_block hash:net family inet hashsize 4096 maxelem 100000',
      'ipset flush eyeofhorus_block',
      adds,
      'iptables -C INPUT -m set --match-set eyeofhorus_block src -j DROP 2>/dev/null || \\',
      '  iptables -I INPUT -m set --match-set eyeofhorus_block src -j DROP',
      'iptables -C FORWARD -m set --match-set eyeofhorus_block src -j DROP 2>/dev/null || \\',
      '  iptables -I FORWARD -m set --match-set eyeofhorus_block src -j DROP',
      `echo "eyeofhorus_block loaded: ${nets.length} entries"`,
      '',
    ].join('\n');
  } else if (format === 'nftables') {
    filename = 'eyeofhorus-blocklist.nft';
    const elems = nets.length ? `\n    elements = { ${nets.join(', ')} }` : '';
    content = [
      ...header.map((h) => `# ${h}`),
      '# Load with: nft -f eyeofhorus-blocklist.nft  (review first; replaces table inet eyeofhorus)',
      'table inet eyeofhorus {',
      '  set blocklist {',
      '    type ipv4_addr',
      '    flags interval' + elems,
      '  }',
      '  chain input {',
      '    type filter hook input priority -10; policy accept;',
      '    ip saddr @blocklist drop',
      '  }',
      '  chain forward {',
      '    type filter hook forward priority -10; policy accept;',
      '    ip saddr @blocklist drop',
      '  }',
      '}',
      '',
    ].join('\n');
  } else {
    filename = 'eyeofhorus-blocklist.json';
    contentType = 'application/json; charset=utf-8';
    content = JSON.stringify({
      format: 'eyeofhorus-blocklist', version: 1, generatedAt,
      instanceId: opts.instanceId || 'default', note: EXPORT_NOTE,
      count: nets.length, entries: nets,
      skipped: skipped.length,
    }, null, 2) + '\n';
  }
  return { format, filename, contentType, content, included: nets.length, skipped, generatedAt, note: EXPORT_NOTE };
}

// ---------------------------------------------------------------------------
// GeoIP: bundled coarse country centroids + keyless lookup
// ---------------------------------------------------------------------------
// Country centroids (public-domain style reference points, rounded).
// Used ONLY when a lookup returns a country but no coordinates, and
// always labelled accuracy:'country-centroid' so the map never implies
// a precise location.
export const COUNTRY_CENTROIDS: Record<string, { name: string; lat: number; lng: number }> = {
  US: { name: 'United States', lat: 39.8, lng: -98.6 }, CA: { name: 'Canada', lat: 56.1, lng: -106.3 },
  MX: { name: 'Mexico', lat: 23.6, lng: -102.6 }, BR: { name: 'Brazil', lat: -14.2, lng: -51.9 },
  AR: { name: 'Argentina', lat: -38.4, lng: -63.6 }, CL: { name: 'Chile', lat: -35.7, lng: -71.5 },
  CO: { name: 'Colombia', lat: 4.6, lng: -74.1 }, GB: { name: 'United Kingdom', lat: 54.0, lng: -2.5 },
  IE: { name: 'Ireland', lat: 53.4, lng: -8.2 }, FR: { name: 'France', lat: 46.6, lng: 2.5 },
  DE: { name: 'Germany', lat: 51.2, lng: 10.4 }, NL: { name: 'Netherlands', lat: 52.2, lng: 5.3 },
  BE: { name: 'Belgium', lat: 50.5, lng: 4.5 }, ES: { name: 'Spain', lat: 40.2, lng: -3.6 },
  PT: { name: 'Portugal', lat: 39.6, lng: -8.0 }, IT: { name: 'Italy', lat: 42.8, lng: 12.8 },
  CH: { name: 'Switzerland', lat: 46.8, lng: 8.2 }, AT: { name: 'Austria', lat: 47.6, lng: 14.1 },
  PL: { name: 'Poland', lat: 51.9, lng: 19.4 }, CZ: { name: 'Czechia', lat: 49.8, lng: 15.5 },
  SE: { name: 'Sweden', lat: 62.2, lng: 15.0 }, NO: { name: 'Norway', lat: 64.6, lng: 11.5 },
  FI: { name: 'Finland', lat: 64.0, lng: 26.0 }, DK: { name: 'Denmark', lat: 56.3, lng: 9.5 },
  EE: { name: 'Estonia', lat: 58.7, lng: 25.0 }, LV: { name: 'Latvia', lat: 56.9, lng: 24.6 },
  LT: { name: 'Lithuania', lat: 56.0, lng: 24.0 }, RO: { name: 'Romania', lat: 45.9, lng: 25.0 },
  BG: { name: 'Bulgaria', lat: 42.7, lng: 25.5 }, UA: { name: 'Ukraine', lat: 48.4, lng: 31.2 },
  RU: { name: 'Russia', lat: 61.5, lng: 105.3 }, TR: { name: 'Türkiye', lat: 39.0, lng: 35.2 },
  IL: { name: 'Israel', lat: 31.0, lng: 34.9 }, AE: { name: 'United Arab Emirates', lat: 24.2, lng: 54.3 },
  SA: { name: 'Saudi Arabia', lat: 24.6, lng: 45.1 }, IR: { name: 'Iran', lat: 32.4, lng: 53.7 },
  IN: { name: 'India', lat: 21.1, lng: 78.4 }, PK: { name: 'Pakistan', lat: 30.4, lng: 69.3 },
  BD: { name: 'Bangladesh', lat: 23.7, lng: 90.4 }, CN: { name: 'China', lat: 35.0, lng: 104.9 },
  HK: { name: 'Hong Kong', lat: 22.3, lng: 114.2 }, TW: { name: 'Taiwan', lat: 23.7, lng: 121.0 },
  JP: { name: 'Japan', lat: 37.5, lng: 138.3 }, KR: { name: 'South Korea', lat: 36.4, lng: 127.9 },
  SG: { name: 'Singapore', lat: 1.35, lng: 103.8 }, ID: { name: 'Indonesia', lat: -2.2, lng: 118.0 },
  MY: { name: 'Malaysia', lat: 4.2, lng: 102.2 }, TH: { name: 'Thailand', lat: 15.9, lng: 101.0 },
  VN: { name: 'Vietnam', lat: 14.1, lng: 108.3 }, PH: { name: 'Philippines', lat: 12.9, lng: 121.8 },
  AU: { name: 'Australia', lat: -25.3, lng: 133.8 }, NZ: { name: 'New Zealand', lat: -41.8, lng: 172.8 },
  ZA: { name: 'South Africa', lat: -29.0, lng: 25.0 }, NG: { name: 'Nigeria', lat: 9.6, lng: 7.5 },
  EG: { name: 'Egypt', lat: 26.8, lng: 30.8 }, KE: { name: 'Kenya', lat: 0.5, lng: 37.9 },
  MA: { name: 'Morocco', lat: 31.8, lng: -6.0 }, DZ: { name: 'Algeria', lat: 28.0, lng: 2.6 },
};

export interface GeoResult {
  ip: string; scope: string; country: string; countryCode: string; city: string;
  lat: number | null; lng: number | null; asn: string; org: string;
  source: string; accuracy: 'city' | 'country-centroid' | 'none';
  note: string;
}

/** Fill a coarse centroid point when only the country is known. */
export function withCoarseCentroid<T extends { countryCode?: string; country?: string; lat?: number | null; lng?: number | null }>(
  geo: T,
): T & { accuracy: 'city' | 'country-centroid' | 'none' } {
  if (typeof geo.lat === 'number' && typeof geo.lng === 'number')
    return { ...geo, accuracy: 'city' };
  const c = COUNTRY_CENTROIDS[String(geo.countryCode || '').toUpperCase()];
  if (c) return { ...geo, country: geo.country || c.name, lat: c.lat, lng: c.lng, accuracy: 'country-centroid' };
  return { ...geo, lat: null, lng: null, accuracy: 'none' };
}

/**
 * Keyless GeoIP lookup for a batch of public IPs via ip-api.com (free
 * batch endpoint, HTTP-only on the free tier -- the same service the
 * threat-feed refresh already uses; only the queried IPs are sent).
 * Non-public IPs are classified locally and never sent out. Failures
 * return accuracy:'none' entries -- no location is invented.
 */
export async function geoLookupBatch(ips: string[]): Promise<Map<string, GeoResult>> {
  const out = new Map<string, GeoResult>();
  const publicIps: string[] = [];
  for (const ip of [...new Set(ips)]) {
    if (!isValidIpv4(ip)) {
      out.set(ip, { ip, scope: 'invalid', country: '', countryCode: '', city: '', lat: null, lng: null,
        asn: '', org: '', source: 'local-classification', accuracy: 'none', note: 'Not a valid IPv4 address.' });
      continue;
    }
    const local = classifyNonPublicIp(ip);
    if (local) {
      out.set(ip, { ip, scope: local.scope, country: '', countryCode: '', city: '', lat: null, lng: null,
        asn: '', org: '', source: 'local-classification', accuracy: 'none', note: local.label });
    } else publicIps.push(ip);
  }
  for (let i = 0; i < publicIps.length; i += 100) {
    const batch = publicIps.slice(i, i + 100);
    let data: any = null;
    try {
      const res = await fetch('http://ip-api.com/batch', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(batch.map((query) => ({ query, fields: 'status,country,countryCode,regionName,city,lat,lon,as,org,query' }))),
        signal: AbortSignal.timeout(8000),
      });
      data = res.ok ? await res.json().catch(() => null) : null;
    } catch { data = null; }
    const byQuery = new Map<string, any>(
      (Array.isArray(data) ? data : []).filter((g: any) => g?.query).map((g: any) => [g.query, g]));
    for (const ip of batch) {
      const g = byQuery.get(ip);
      if (!g || g.status !== 'success') {
        out.set(ip, { ip, scope: 'public', country: '', countryCode: '', city: '', lat: null, lng: null,
          asn: '', org: '', source: 'ip-api.com (keyless)', accuracy: 'none',
          note: 'Keyless GeoIP lookup returned no location for this IP; none was invented.' });
        continue;
      }
      const filled = withCoarseCentroid({
        country: g.country || '', countryCode: g.countryCode || '',
        lat: typeof g.lat === 'number' ? g.lat : null,
        lng: typeof g.lon === 'number' ? g.lon : null,
      });
      out.set(ip, {
        ip, scope: 'public', country: filled.country || '', countryCode: filled.countryCode || '',
        city: filled.accuracy === 'city' ? (g.city || g.regionName || '') : '',
        lat: filled.lat ?? null, lng: filled.lng ?? null,
        asn: g.as || '', org: g.org || '',
        source: 'ip-api.com (keyless)',
        accuracy: filled.accuracy,
        note: filled.accuracy === 'country-centroid'
          ? 'Coarse country-centroid point (lookup returned a country but no coordinates).'
          : 'City-level GeoIP estimate from ip-api.com; GeoIP is approximate, not a device location.',
      });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Log-source health / dead-source alerting
// ---------------------------------------------------------------------------
export interface ExpectedLogSource {
  id: string; name: string; source: string; // ingestion source key, e.g. 'syslog-udp'
  expectedIntervalMinutes: number; enabled?: boolean; instanceId?: string;
  createdAt?: string; lastAlertAt?: string | null; lastStatus?: string;
}
export type LogSourceStatus = 'HEALTHY' | 'DELAYED' | 'DEAD' | 'NEVER_SEEN' | 'DISABLED';

/**
 * Evaluate expected log sources against real ingestion counters.
 * HEALTHY: event within 1x expected interval. DELAYED: within 3x.
 * DEAD: silent beyond 3x (or never seen and registered >3x ago).
 * NEVER_SEEN: registered recently, no event yet.
 */
export function evaluateLogSources(
  expected: ExpectedLogSource[],
  bySource: Record<string, { count: number; lastEventAt: string | null }>,
  nowMs = Date.now(),
) {
  return expected.map((exp) => {
    const intervalMin = Math.max(0.01, Number(exp.expectedIntervalMinutes) || 60);
    const seen = bySource[exp.source];
    const lastEventAt = seen?.lastEventAt || null;
    const silenceExactMin = lastEventAt
      ? Math.max(0, (nowMs - Date.parse(lastEventAt)) / 60000) : null;
    const silenceMinutes = silenceExactMin === null ? null
      : Math.round(silenceExactMin * 100) / 100;
    let status: LogSourceStatus;
    if (exp.enabled === false) status = 'DISABLED';
    else if (!lastEventAt) {
      const ageMin = exp.createdAt ? (nowMs - Date.parse(exp.createdAt)) / 60000 : Infinity;
      status = ageMin > intervalMin * 3 ? 'DEAD' : 'NEVER_SEEN';
    } else if (silenceExactMin! <= intervalMin) status = 'HEALTHY';
    else if (silenceExactMin! <= intervalMin * 3) status = 'DELAYED';
    else status = 'DEAD';
    return {
      ...exp, expectedIntervalMinutes: intervalMin, status,
      lastEventAt, silenceMinutes, totalEvents: seen?.count || 0,
      deadAfterMinutes: intervalMin * 3,
    };
  });
}

// ---------------------------------------------------------------------------
// Cold-storage archival to S3-compatible storage (SigV4, no SDK)
// ---------------------------------------------------------------------------
export interface ColdArchiveConfig {
  enabled: boolean; endpoint: string; bucket: string; region: string; prefix: string;
}
export function coldArchiveCredentials(): { accessKey: string; secretKey: string; from: string } | null {
  const ak = process.env.COLD_ARCHIVE_S3_ACCESS_KEY || '';
  const sk = process.env.COLD_ARCHIVE_S3_SECRET_KEY || '';
  if (ak && sk) return { accessKey: ak, secretKey: sk, from: 'COLD_ARCHIVE_S3_*' };
  const bak = process.env.BACKUP_S3_ACCESS_KEY || '';
  const bsk = process.env.BACKUP_S3_SECRET_KEY || '';
  if (bak && bsk) return { accessKey: bak, secretKey: bsk, from: 'BACKUP_S3_* (shared with Tier 3 backup)' };
  return null;
}
export function coldArchiveConfigFromEnv(base: Partial<ColdArchiveConfig> = {}): ColdArchiveConfig {
  return {
    enabled: base.enabled === true || /^(1|true|yes)$/i.test(process.env.COLD_ARCHIVE_ENABLED || ''),
    endpoint: base.endpoint || process.env.COLD_ARCHIVE_S3_ENDPOINT || '',
    bucket: base.bucket || process.env.COLD_ARCHIVE_S3_BUCKET || '',
    region: base.region || process.env.COLD_ARCHIVE_S3_REGION || 'us-east-1',
    prefix: base.prefix || process.env.COLD_ARCHIVE_S3_PREFIX || 'eyeofhorus/cold-archive/',
  };
}
export function coldArchiveStatus(cfg: ColdArchiveConfig) {
  const creds = coldArchiveCredentials();
  const problems: string[] = [];
  if (!cfg.enabled) problems.push('cold archive is disabled (enable it in config or COLD_ARCHIVE_ENABLED=true)');
  if (!cfg.endpoint) problems.push('no S3 endpoint configured');
  if (!cfg.bucket) problems.push('no S3 bucket configured');
  if (!creds) problems.push('no S3 credentials in environment (COLD_ARCHIVE_S3_ACCESS_KEY/SECRET_KEY or BACKUP_S3_*)');
  return {
    configured: problems.length === 0, problems,
    enabled: cfg.enabled, endpoint: cfg.endpoint, bucket: cfg.bucket,
    region: cfg.region, prefix: cfg.prefix,
    credentialsConfigured: !!creds, credentialsFrom: creds?.from || null,
    note: 'Credentials are read from the environment only and are never stored or returned.',
  };
}

const sha256Hex = (v: string | Buffer) => crypto.createHash('sha256').update(v).digest('hex');

async function s3ColdRequest(
  cfg: ColdArchiveConfig, method: string, key: string, body?: Buffer,
  extraHeaders: Record<string, string> = {},
): Promise<{ status: number; body: Buffer; headers: Headers }> {
  const creds = coldArchiveCredentials();
  if (!creds) throw new Error('S3 credentials are not set in the environment.');
  const endpoint = cfg.endpoint.replace(/\/$/, '');
  const url = new URL(`${endpoint}/${cfg.bucket}/${key.split('/').map(encodeURIComponent).join('/')}`);
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(body || Buffer.alloc(0));
  const headers: Record<string, string> = {
    host: url.host, 'x-amz-content-sha256': payloadHash, 'x-amz-date': amzDate, ...extraHeaders,
  };
  const signedHeaders = Object.keys(headers).sort().join(';');
  const canonical = [method, url.pathname, '',
    Object.keys(headers).sort().map((h) => `${h}:${headers[h]}`).join('\n') + '\n',
    signedHeaders, payloadHash].join('\n');
  const scope = `${dateStamp}/${cfg.region}/s3/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256Hex(canonical)].join('\n');
  const hmac = (k: Buffer | string, data: string) => crypto.createHmac('sha256', k).update(data).digest();
  const signingKey = hmac(hmac(hmac(hmac(`AWS4${creds.secretKey}`, dateStamp), cfg.region), 's3'), 'aws4_request');
  const signature = crypto.createHmac('sha256', signingKey).update(toSign).digest('hex');
  const res = await safeFetch(url.toString(), {
    method,
    headers: { ...headers,
      authorization: `AWS4-HMAC-SHA256 Credential=${creds.accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}` },
    body: body ? new Uint8Array(body) : undefined,
  }, 512_000_000);
  return { status: res.status, body: Buffer.from(await res.arrayBuffer()), headers: res.headers };
}

export interface ColdArchiveResult {
  key: string; eventsArchived: number; plainBytes: number; storedBytes: number;
  sha256: string; verified: boolean; verifiedSha256: string | null;
  endpoint: string; bucket: string; archivedAt: string;
}

/**
 * Upload events as one gzip NDJSON object and verify by reading it back
 * and comparing the SHA-256 of the decompressed payload. Throws (and
 * the caller must not prune) on any failure.
 */
export async function uploadColdArchive(
  cfg: ColdArchiveConfig, events: any[], opts: { label?: string } = {},
): Promise<ColdArchiveResult> {
  const status = coldArchiveStatus(cfg);
  if (!status.configured) throw new Error(`Cold archive not configured: ${status.problems.join('; ')}`);
  const ndjson = events.map((e) => JSON.stringify(e)).join('\n') + (events.length ? '\n' : '');
  const plain = Buffer.from(ndjson, 'utf8');
  const sha256 = sha256Hex(plain);
  const gz = zlib.gzipSync(plain);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const label = (opts.label || 'events').replace(/[^a-z0-9_-]/gi, '-');
  const key = `${cfg.prefix.replace(/\/?$/, '/')}${label}-${stamp}-${events.length}.ndjson.gz`;
  const put = await s3ColdRequest(cfg, 'PUT', key, gz, {
    'content-type': 'application/gzip',
    'x-amz-meta-eyeofhorus-sha256': sha256,
    'x-amz-meta-eyeofhorus-events': String(events.length),
  });
  if (put.status < 200 || put.status >= 300)
    throw new Error(`Cold-archive S3 PUT failed with HTTP ${put.status}: ${put.body.toString('utf8').slice(0, 300)}`);
  // Read-back verification: the object we can retrieve must decompress
  // to exactly the bytes we hashed, or the archive is not evidence.
  const get = await s3ColdRequest(cfg, 'GET', key);
  if (get.status < 200 || get.status >= 300)
    throw new Error(`Cold-archive read-back failed with HTTP ${get.status}; object may exist at ${key} but is unverified.`);
  let verifiedSha256: string | null = null;
  try { verifiedSha256 = sha256Hex(zlib.gunzipSync(get.body)); } catch { verifiedSha256 = null; }
  return {
    key, eventsArchived: events.length, plainBytes: plain.length, storedBytes: gz.length,
    sha256, verified: verifiedSha256 === sha256, verifiedSha256,
    endpoint: cfg.endpoint, bucket: cfg.bucket, archivedAt: new Date().toISOString(),
  };
}

// ---------------------------------------------------------------------------
// Saved-search sharing
// ---------------------------------------------------------------------------
export type SavedQueryVisibility = 'private' | 'instance' | 'shared';
export interface SavedQueryRecord {
  id: string; name: string; query: string; author?: string; ownerEmail?: string;
  visibility?: SavedQueryVisibility; sharedWith?: string[]; instanceId?: string;
  [k: string]: any;
}
export function normalizeVisibility(v: any): SavedQueryVisibility {
  return v === 'instance' || v === 'shared' ? v : 'private';
}
/**
 * Who may see a saved search. Legacy records (no visibility) were
 * instance-visible before sharing existed, so they stay instance-visible
 * until the owner changes them -- no silent access removal on upgrade.
 * Admins see everything in their instance scope (already enforced by
 * the caller); owners always see their own.
 */
export function canAccessSavedQuery(
  q: SavedQueryRecord, viewer: { email?: string; role?: string },
): boolean {
  const email = String(viewer.email || '').toLowerCase();
  const owner = String(q.ownerEmail || q.author || '').toLowerCase();
  if (viewer.role === 'admin') return true;
  if (email && owner && email === owner) return true;
  const vis = q.visibility ? normalizeVisibility(q.visibility) : 'instance';
  if (vis === 'instance') return true;
  if (vis === 'shared')
    return !!email && (q.sharedWith || []).some((s) => String(s).toLowerCase() === email);
  return false; // private
}
export function canEditSavedQuery(q: SavedQueryRecord, viewer: { email?: string; role?: string }): boolean {
  const email = String(viewer.email || '').toLowerCase();
  const owner = String(q.ownerEmail || q.author || '').toLowerCase();
  return viewer.role === 'admin' || (!!email && !!owner && email === owner);
}
