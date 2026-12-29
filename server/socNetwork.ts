// Phase 54: SOC / network depth II (Gustavo directive 2026-12-28:
// Horus must cover the 24 SOC L1-L3 tools + relevant network tools;
// keep building, faster so Cyverax can offer the Horus service).
// Phases 52-53 added key-gated enrichment/CTI, Sigma, observables,
// flow, checks, IPAM, static analysis, BloodHound-lite, multi-
// provider verdicts and Zeek conn analytics. This module adds the
// next honest layer, design unchanged, no fake data:
//   * Suricata EVE JSON ingest (alert/dns/http/tls/flow/fileinfo/
//     anomaly) + Zeek dns/http/ssl/notice log ingest (JSON or TSV)
//     into one bounded, tenant-scoped network-event store with
//     search + analytics (top signatures/domains/hosts/SNI, HTTP
//     status, TLS versions, severity routing AI 1-6 / Gustavo 7+).
//     Events are only what was ingested; empty = empty.
//   * PCAP summary parser (classic pcap, Ethernet/IPv4/IPv6/TCP/
//     UDP/ICMP, DNS query names): packet/protocol/conversation/DNS
//     counts from the uploaded capture only, optionally ingested
//     as flows. Not full session reconstruction / payload decode.
//   * Sigma correlation: timeframe + count / count-distinct
//     aggregation over a submitted event batch, grouped, sliding
//     window; uses the rule's own timeframe/aggregation when the
//     imported rule carries them.
//   * MITRE ATT&CK coverage from imported Sigma rule tags
//     (attack.tXXXX[.XXX] / attack.<tactic>) -- coverage is only
//     what imported rules declare; no rule = no coverage claimed.
//   * BloodHound-lite owned principals: mark owned nodes, list
//     shortest paths from any owned node to high-value targets.
//   * Fleet artifact hunt (Velociraptor-lite): queue the existing
//     bounded artifact_collect job to many in-scope agents at once.
// Paid per-endpoint / exactly-2-month trial / no free tier / no
// 15-device lock (that lock is NexusRMM only) / Terms unchanged.
import crypto from 'crypto';
import { clampLimit, decodeBase64Capped } from './security';
import { evaluateSigma, getSocIocs, getSocSigmaRules, ingestFlows } from './socParity';
import { getSocGraphs, shortestPath } from './socDepth';

export interface SocNetworkContext {
  getAgents: () => any[];
  queueCommand: (agent: any, type: string, params: any, createdBy: string) => any;
  audit: (req: any, action: string, detail?: string) => void;
  inScope: (req: any, record: any) => boolean;
  createInstanceId: (req: any, requested?: unknown) => string;
}

// --- bounded state (kv-persisted via snapshotState) -------------------------
interface SocNetworkState {
  events: any[];
  owned: Record<string, string[]>; // instanceId -> node ids/names
}
const emptyState = (): SocNetworkState => ({ events: [], owned: {} });
let state: SocNetworkState = emptyState();
export const getSocNetworkState = () => state;
export function setSocNetworkState(next: any) {
  state = { ...emptyState(), ...(next && typeof next === 'object' ? next : {}) };
  if (!Array.isArray(state.events)) state.events = [];
  state.events = state.events.slice(0, 50000);
  if (!state.owned || typeof state.owned !== 'object') state.owned = {};
}
export function clearSocNetworkState() { state = emptyState(); }

const CAPS = {
  eventsPerInstance: 10000, ingestLines: 5000, ingestBytes: 2_000_000,
  pcapBytes: 5 * 1024 * 1024, pcapPackets: 10000,
  correlateEvents: 2000, huntAgents: 100, ownedPerInstance: 500,
};
const id = (p: string) => `${p}-${crypto.randomUUID()}`;
const now = () => new Date().toISOString();
const str = (v: unknown, max = 500) => String(v ?? '').slice(0, max).trim();
const num = (v: unknown) => {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
};
const routed = (severity: number) => (severity >= 7 ? 'gustavo' : 'ai');

// --- Suricata EVE -------------------------------------------------------------
// EVE alert.severity is 1 (highest) .. 3; map onto Gustavo's 1-10.
export function eveSeverity(e: any): number {
  if (e?.event_type === 'alert') {
    const s = num(e.alert?.severity);
    return s === 1 ? 9 : s === 2 ? 7 : s === 3 ? 5 : 6;
  }
  if (e?.event_type === 'anomaly') return 6;
  return 2;
}
export function normalizeEve(e: any, instanceId: string) {
  if (!e || typeof e !== 'object' || !e.event_type) return null;
  const type = str(e.event_type, 40).toLowerCase();
  const ts = Date.parse(e.timestamp || '');
  const dns = e.dns || {};
  const http = e.http || {};
  const tls = e.tls || {};
  const flow = e.flow || {};
  const severity = eveSeverity(e);
  return {
    id: id('net'), instanceId, source: 'suricata-eve', eventType: type,
    ts: Number.isFinite(ts) ? new Date(ts).toISOString() : now(),
    srcIp: str(e.src_ip, 64) || null, dstIp: str(e.dest_ip, 64) || null,
    srcPort: num(e.src_port), dstPort: num(e.dest_port),
    proto: str(e.proto, 20).toUpperCase() || null,
    appProto: str(e.app_proto, 40) || null,
    signature: str(e.alert?.signature, 300) || null,
    category: str(e.alert?.category, 200) || null,
    signatureId: num(e.alert?.signature_id),
    action: str(e.alert?.action, 40) || null,
    domain: str(dns.rrname || http.hostname || tls.sni, 300) || null,
    dnsQuery: str(dns.rrname, 300) || null,
    dnsType: str(dns.rrtype, 20) || null,
    dnsAnswers: Array.isArray(dns.answers)
      ? dns.answers.slice(0, 20).map((a: any) => str(a?.rdata || a, 200))
      : Array.isArray(dns.grouped?.A) ? dns.grouped.A.slice(0, 20) : [],
    httpHost: str(http.hostname, 300) || null,
    httpUrl: str(http.url, 1000) || null,
    httpMethod: str(http.http_method, 20) || null,
    httpStatus: num(http.status),
    userAgent: str(http.http_user_agent, 300) || null,
    tlsSni: str(tls.sni, 300) || null,
    tlsVersion: str(tls.version, 40) || null,
    bytes: (num(flow.bytes_toserver) || 0) + (num(flow.bytes_toclient) || 0),
    filename: str(e.fileinfo?.filename, 300) || null,
    severity, routedTo: routed(severity),
  };
}
export function parseEveText(text: string, instanceId: string) {
  const out: any[] = [];
  let rejected = 0;
  for (const line of String(text || '').split(/\r?\n/).slice(0, CAPS.ingestLines)) {
    if (!line.trim()) continue;
    try {
      const rec = normalizeEve(JSON.parse(line), instanceId);
      if (rec) out.push(rec); else rejected++;
    } catch { rejected++; }
  }
  return { records: out, rejected };
}

// --- Zeek dns/http/ssl/notice -------------------------------------------------
const ZEEK_TYPES = ['dns', 'http', 'ssl', 'notice', 'x509', 'files', 'weird'];
export function normalizeZeek(logType: string, j: any, instanceId: string) {
  if (!j || typeof j !== 'object') return null;
  const srcIp = str(j['id.orig_h'] || j.orig_h, 64) || null;
  const dstIp = str(j['id.resp_h'] || j.resp_h, 64) || null;
  const tsNum = num(j.ts);
  const ts = tsNum && tsNum > 0 ? new Date(tsNum * 1000).toISOString()
    : Number.isFinite(Date.parse(j.ts || '')) ? new Date(j.ts).toISOString() : now();
  const base: any = {
    id: id('net'), instanceId, source: `zeek-${logType}`,
    eventType: logType, ts, srcIp, dstIp,
    srcPort: num(j['id.orig_p'] ?? j.orig_p),
    dstPort: num(j['id.resp_p'] ?? j.resp_p),
    proto: str(j.proto, 20).toUpperCase() || null,
    signature: null, category: null, domain: null, dnsQuery: null,
    httpHost: null, httpUrl: null, httpMethod: null, httpStatus: null,
    userAgent: null, tlsSni: null, tlsVersion: null, bytes: 0,
    filename: null, severity: 2, routedTo: 'ai',
  };
  if (logType === 'dns') {
    base.dnsQuery = str(j.query, 300) || null;
    base.domain = base.dnsQuery;
    base.dnsType = str(j.qtype_name || j.qtype, 20) || null;
    base.dnsAnswers = Array.isArray(j.answers)
      ? j.answers.slice(0, 20).map((a: any) => str(a, 200))
      : str(j.answers, 1000) ? str(j.answers, 1000).split(',').slice(0, 20) : [];
    base.dnsRcode = str(j.rcode_name || j.rcode, 30) || null;
    if (!base.dnsQuery && !srcIp) return null;
  } else if (logType === 'http') {
    base.httpHost = str(j.host, 300) || null;
    base.domain = base.httpHost;
    base.httpUrl = str(j.uri, 1000) || null;
    base.httpMethod = str(j.method, 20) || null;
    base.httpStatus = num(j.status_code);
    base.userAgent = str(j.user_agent, 300) || null;
    base.bytes = (num(j.request_body_len) || 0) + (num(j.response_body_len) || 0);
    if (base.httpStatus && base.httpStatus >= 500) base.severity = 4;
    if (!base.httpHost && !srcIp) return null;
  } else if (logType === 'ssl') {
    base.tlsSni = str(j.server_name, 300) || null;
    base.domain = base.tlsSni;
    base.tlsVersion = str(j.version, 40) || null;
    base.tlsCipher = str(j.cipher, 120) || null;
    base.tlsValidation = str(j.validation_status, 200) || null;
    if (/expired|self.signed|unable|invalid/i.test(base.tlsValidation || ''))
      base.severity = 6;
    if (!base.tlsSni && !srcIp) return null;
  } else if (logType === 'notice') {
    base.signature = str(j.note, 300) || null;
    base.category = str(j.msg, 500) || null;
    base.domain = str(j['remote_location.country_code'], 10) ? null : base.domain;
    base.severity = 7;
    if (!base.signature && !srcIp) return null;
  } else if (logType === 'x509') {
    base.domain = str(j['certificate.subject'], 300) || null;
    base.tlsSni = base.domain;
    base.filename = str(j['certificate.serial'], 100) || null;
  } else if (logType === 'files') {
    base.filename = str(j.filename, 300) || null;
    base.bytes = num(j.total_bytes) || 0;
    base.category = str(j.mime_type, 120) || null;
  } else if (logType === 'weird') {
    base.signature = str(j.name, 300) || null;
    base.severity = 5;
  }
  base.routedTo = routed(base.severity);
  return base;
}
export function parseZeekLog(logType: string, text: string, instanceId: string) {
  const out: any[] = [];
  let rejected = 0;
  let fields: string[] | null = null;
  let separator = '\t';
  for (const line of String(text || '').split(/\r?\n/).slice(0, CAPS.ingestLines)) {
    if (!line.trim()) continue;
    if (line.startsWith('#separator')) {
      separator = line.includes('\\x09') ? '\t' : line.split(/\s+/)[1] || '\t';
      continue;
    }
    if (line.startsWith('#fields')) {
      fields = line.slice('#fields'.length).trim().split(separator)
        .map((f) => f.trim());
      continue;
    }
    if (line.startsWith('#')) continue;
    let obj: any = null;
    if (line.trimStart().startsWith('{')) {
      try { obj = JSON.parse(line); } catch { rejected++; continue; }
    } else if (fields) {
      const parts = line.split(separator);
      obj = {};
      fields.forEach((f, i) => { obj[f] = parts[i] === '-' ? null : parts[i]; });
      // Zeek TSV sets are comma-joined.
      if (typeof obj.answers === 'string' && obj.answers)
        obj.answers = obj.answers.split(',');
    } else { rejected++; continue; }
    const rec = normalizeZeek(logType, obj, instanceId);
    if (rec) out.push(rec); else rejected++;
  }
  return { records: out, rejected };
}

function addEvents(records: any[], instanceId: string) {
  for (const r of records) state.events.unshift(r);
  const mine = state.events.filter((e) => e.instanceId === instanceId);
  if (mine.length > CAPS.eventsPerInstance)
    state.events = state.events.filter((e) => e.instanceId !== instanceId ||
      mine.indexOf(e) < CAPS.eventsPerInstance);
  return records.length;
}

export function networkAnalytics(events: any[]) {
  const count = (key: (e: any) => string | null, n = 20) => {
    const m = new Map<string, number>();
    for (const e of events) {
      const k = key(e);
      if (k) m.set(k, (m.get(k) || 0) + 1);
    }
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n)
      .map(([value, eventsCount]) => ({ value, events: eventsCount }));
  };
  const alerts = events.filter((e) => e.eventType === 'alert' ||
    e.source === 'zeek-notice');
  return {
    events: events.length,
    bySource: count((e) => e.source),
    byType: count((e) => e.eventType),
    alerts: alerts.length,
    gustavoRouted: events.filter((e) => e.severity >= 7).length,
    aiRouted: events.filter((e) => e.severity < 7).length,
    topSignatures: count((e) => e.signature),
    topDomains: count((e) => e.domain),
    topDnsQueries: count((e) => e.dnsQuery),
    topHttpHosts: count((e) => e.httpHost),
    httpStatus: count((e) => e.httpStatus ? String(e.httpStatus) : null),
    topTlsSni: count((e) => e.tlsSni),
    tlsVersions: count((e) => e.tlsVersion),
    topSrcIps: count((e) => e.srcIp),
    topDstIps: count((e) => e.dstIp),
    note: 'Computed only from ingested Suricata EVE / Zeek events; ' +
      'an empty store means nothing has been ingested yet, not that ' +
      'the network is clean.',
  };
}

// --- PCAP summary ---------------------------------------------------------------
function parseDnsName(buf: Buffer, offset: number): string | null {
  const labels: string[] = [];
  let pos = offset;
  let hops = 0;
  while (pos < buf.length && hops++ < 20) {
    const len = buf[pos];
    if (len === 0) break;
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= buf.length) break;
      pos = ((len & 0x3f) << 8) | buf[pos + 1];
      continue;
    }
    if (len > 63 || pos + 1 + len > buf.length) return null;
    labels.push(buf.subarray(pos + 1, pos + 1 + len).toString('ascii'));
    pos += 1 + len;
  }
  const name = labels.join('.');
  return /^[a-zA-Z0-9._-]{1,253}$/.test(name) ? name : null;
}
export function parsePcap(buf: Buffer) {
  if (buf.length < 24) throw new Error('pcap too short');
  const magic = buf.readUInt32BE(0);
  // d4c3b2a1 = swapped/usec, a1b2c3d4 = same/usec, 4d3cb2a1/a1b23c4d = nsec.
  const swapped = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1;
  const nsec = magic === 0xa1b23c4d || magic === 0x4d3cb2a1;
  if (![0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1].includes(magic))
    throw new Error('not a classic pcap file (pcapng is not claimed)');
  const u16 = (o: number) => swapped ? buf.readUInt16LE(o) : buf.readUInt16BE(o);
  const u32 = (o: number) => swapped ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
  const linkType = u32(20);
  if (linkType !== 1)
    throw new Error(`unsupported pcap link type ${linkType} (Ethernet=1 only)`);
  void u16;
  let offset = 24;
  let packets = 0;
  let truncated = 0;
  const protocols = new Map<string, number>();
  const conversations = new Map<string, any>();
  const dnsQueries = new Map<string, number>();
  const flows: any[] = [];
  let firstTs: number | null = null;
  let lastTs: number | null = null;
  const ip4 = (o: number) => [0, 1, 2, 3].map((i) => buf[o + i]).join('.');
  const ip6 = (o: number) => {
    const parts: string[] = [];
    for (let i = 0; i < 16; i += 2)
      parts.push(buf.readUInt16BE(o + i).toString(16));
    return parts.join(':');
  };
  while (offset + 16 <= buf.length && packets < CAPS.pcapPackets) {
    const sec = u32(offset);
    const frac = u32(offset + 4);
    const incl = u32(offset + 8);
    offset += 16;
    if (incl > buf.length - offset) { truncated++; break; }
    const pktStart = offset;
    const pktEnd = offset + incl;
    offset = pktEnd;
    packets++;
    const ts = sec * 1000 + (nsec ? frac / 1e6 : frac / 1000);
    if (firstTs === null || ts < firstTs) firstTs = ts;
    if (lastTs === null || ts > lastTs) lastTs = ts;
    if (incl < 14) continue;
    let etherType = buf.readUInt16BE(pktStart + 12);
    let l3 = pktStart + 14;
    if (etherType === 0x8100 && incl >= 18) { // VLAN tag
      etherType = buf.readUInt16BE(pktStart + 16);
      l3 = pktStart + 18;
    }
    let srcIp = '', dstIp = '', protoNum = -1, l4 = -1;
    if (etherType === 0x0800 && l3 + 20 <= pktEnd) {
      const ihl = (buf[l3] & 0x0f) * 4;
      if (ihl < 20) continue;
      protoNum = buf[l3 + 9];
      srcIp = ip4(l3 + 12); dstIp = ip4(l3 + 16);
      l4 = l3 + ihl;
    } else if (etherType === 0x86dd && l3 + 40 <= pktEnd) {
      protoNum = buf[l3 + 6];
      srcIp = ip6(l3 + 8); dstIp = ip6(l3 + 24);
      l4 = l3 + 40;
    } else {
      protocols.set(`ethertype-0x${etherType.toString(16)}`,
        (protocols.get(`ethertype-0x${etherType.toString(16)}`) || 0) + 1);
      continue;
    }
    const protoName = protoNum === 6 ? 'tcp' : protoNum === 17 ? 'udp'
      : protoNum === 1 || protoNum === 58 ? 'icmp' : `ip-${protoNum}`;
    protocols.set(protoName, (protocols.get(protoName) || 0) + 1);
    let srcPort = 0, dstPort = 0, payload = -1;
    if ((protoNum === 6 || protoNum === 17) && l4 + 4 <= pktEnd) {
      srcPort = buf.readUInt16BE(l4);
      dstPort = buf.readUInt16BE(l4 + 2);
      payload = protoNum === 17 ? l4 + 8
        : l4 + (((buf[l4 + 12] >> 4) & 0x0f) * 4 || 20);
    }
    const key = `${srcIp}:${srcPort}->${dstIp}:${dstPort}/${protoName}`;
    const conv = conversations.get(key) || { srcIp, dstIp, srcPort, dstPort,
      protocol: protoName, packets: 0, bytes: 0 };
    conv.packets++; conv.bytes += incl;
    conversations.set(key, conv);
    flows.push({ srcIp, dstIp, srcPort, dstPort,
      protocol: protoNum, bytes: incl, packets: 1,
      firstSeen: new Date(ts).toISOString(),
      lastSeen: new Date(ts).toISOString() });
    if ((srcPort === 53 || dstPort === 53) && payload > 0 && payload + 12 < pktEnd) {
      const name = parseDnsName(buf.subarray(0, pktEnd), payload + 12);
      if (name) dnsQueries.set(name, (dnsQueries.get(name) || 0) + 1);
    }
  }
  const top = (m: Map<string, number>, n = 20) => [...m.entries()]
    .sort((a, b) => b[1] - a[1]).slice(0, n)
    .map(([value, count]) => ({ value, count }));
  return {
    packets, truncated,
    firstSeen: firstTs ? new Date(firstTs).toISOString() : null,
    lastSeen: lastTs ? new Date(lastTs).toISOString() : null,
    protocols: top(protocols),
    conversations: [...conversations.values()]
      .sort((a, b) => b.bytes - a.bytes).slice(0, 50),
    conversationCount: conversations.size,
    dnsQueries: top(dnsQueries, 50),
    flows,
    note: 'Summary of the uploaded capture only (Ethernet/IPv4/IPv6/' +
      'TCP/UDP/ICMP + DNS names); not full session reconstruction.',
  };
}

// --- Sigma correlation ----------------------------------------------------------
export function parseTimeframe(v: unknown): number | null {
  if (typeof v === 'number' && v > 0) return Math.min(v, 86400);
  const m = /^(\d+)\s*([smhd])$/i.exec(str(v, 20));
  if (!m) return null;
  const mult = { s: 1, m: 60, h: 3600, d: 86400 }[m[2].toLowerCase()] || 1;
  return Math.min(Number(m[1]) * mult, 86400);
}
export function parseAggregation(condition: string) {
  // Sigma: "selection | count() by Field > 5"
  //        "selection | count(Field) by Other >= 3"  (distinct count)
  const m = /\|\s*count\(\s*([\w.]*)\s*\)\s*(?:by\s+([\w.]+))?\s*(>=|>|==|=)\s*(\d+)/i
    .exec(condition || '');
  if (!m) return null;
  return { distinctField: m[1] || null, groupBy: m[2] || null,
    operator: m[3], threshold: Number(m[4]) };
}
const eventTime = (e: any, index: number) => {
  for (const k of ['ts', 'timestamp', 'time', '@timestamp', 'TimeCreated']) {
    const t = Date.parse(e?.[k] || '');
    if (Number.isFinite(t)) return t;
    if (typeof e?.[k] === 'number' && e[k] > 0) return e[k] * 1000;
  }
  return index * 1000; // no timestamp: treat batch order as 1s apart, said so
};
export function correlateSigma(rule: any, events: any[], opts: any = {}) {
  const agg = rule.aggregation || parseAggregation(rule.condition || '');
  const timeframeSeconds = parseTimeframe(opts.timeframeSeconds ??
    opts.timeframe ?? rule.timeframeSeconds ?? rule.timeframe) ?? 300;
  const groupBy = str(opts.groupBy, 100) || agg?.groupBy || null;
  const distinctField = str(opts.distinctField, 100) || agg?.distinctField || null;
  const threshold = Math.max(1, Math.min(10000,
    Number(opts.threshold) || agg?.threshold || 5));
  const operator = agg?.operator || '>=';
  const matched: Array<{ index: number; t: number; group: string;
    distinct: string | null }> = [];
  let usedSyntheticTime = false;
  // Per-event matching uses the condition before any aggregation pipe.
  const evalRule = { ...rule,
    condition: String(rule.condition || '').split('|')[0].trim() };
  events.forEach((event, index) => {
    if (!evaluateSigma(evalRule, event).matched) return;
    const hasTs = ['ts', 'timestamp', 'time', '@timestamp', 'TimeCreated']
      .some((k) => event?.[k] !== undefined);
    if (!hasTs) usedSyntheticTime = true;
    const gv = groupBy ? event?.[groupBy] ??
      groupBy.split('.').reduce((o: any, k: string) => o?.[k], event) : 'all';
    const dv = distinctField ? event?.[distinctField] ??
      distinctField.split('.').reduce((o: any, k: string) => o?.[k], event)
      : null;
    matched.push({ index, t: eventTime(event, index),
      group: str(gv ?? 'null', 200), distinct: dv === null || dv === undefined
        ? null : str(dv, 200) });
  });
  const groups = new Map<string, typeof matched>();
  for (const m of matched)
    (groups.get(m.group) || groups.set(m.group, []).get(m.group)!).push(m);
  const hits: any[] = [];
  for (const [group, list] of groups) {
    list.sort((a, b) => a.t - b.t);
    let best = 0;
    let bestWindow: any = null;
    for (let i = 0; i < list.length; i++) {
      const window = list.filter((x) => x.t >= list[i].t &&
        x.t - list[i].t <= timeframeSeconds * 1000);
      const value = distinctField
        ? new Set(window.map((x) => x.distinct).filter(Boolean)).size
        : window.length;
      if (value > best) {
        best = value;
        bestWindow = { start: new Date(list[i].t).toISOString(),
          end: new Date(window[window.length - 1].t).toISOString(),
          eventIndexes: window.map((x) => x.index).slice(0, 100) };
      }
    }
    const fired = operator === '>' ? best > threshold
      : operator === '=' || operator === '==' ? best === threshold
      : best >= threshold;
    if (fired)
      hits.push({ group, count: best, threshold, operator,
        distinctField, window: bestWindow });
  }
  return { ruleId: rule.id, title: rule.title, level: rule.level,
    matchedEvents: matched.length, timeframeSeconds, groupBy,
    distinctField, threshold, operator, hits,
    ...(usedSyntheticTime
      ? { note: 'Some events had no timestamp; batch order was treated as 1 second apart.' }
      : {}) };
}

// --- MITRE coverage ---------------------------------------------------------------
const TACTICS = new Set(['reconnaissance', 'resource-development',
  'initial-access', 'execution', 'persistence', 'privilege-escalation',
  'defense-evasion', 'credential-access', 'discovery', 'lateral-movement',
  'collection', 'command-and-control', 'exfiltration', 'impact']);
export function mitreCoverage(rules: any[]) {
  const techniques = new Map<string, any>();
  const tactics = new Map<string, number>();
  let rulesWithTags = 0;
  for (const rule of rules) {
    const tags: string[] = Array.isArray(rule.tags) ? rule.tags : [];
    let tagged = false;
    for (const raw of tags) {
      const tag = str(raw, 100).toLowerCase().replace(/^attack\./, '');
      const tech = /^t(\d{4})(\.(\d{3}))?$/.exec(tag);
      if (tech) {
        tagged = true;
        const key = `T${tech[1]}${tech[2] || ''}`;
        const rec = techniques.get(key) ||
          { technique: key, rules: 0, titles: [] as string[] };
        rec.rules++;
        if (rec.titles.length < 10) rec.titles.push(rule.title);
        techniques.set(key, rec);
      } else if (TACTICS.has(tag)) {
        tagged = true;
        tactics.set(tag, (tactics.get(tag) || 0) + 1);
      }
    }
    if (tagged) rulesWithTags++;
  }
  return {
    rules: rules.length, rulesWithAttackTags: rulesWithTags,
    techniques: [...techniques.values()]
      .sort((a, b) => a.technique.localeCompare(b.technique)),
    techniqueCount: techniques.size,
    tactics: [...tactics.entries()].sort((a, b) => b[1] - a[1])
      .map(([tactic, rulesCount]) => ({ tactic, rules: rulesCount })),
    note: 'Coverage is only what imported Sigma rules declare in ' +
      'attack.* tags; rules without tags contribute nothing and no ' +
      'technique is claimed without an imported rule.',
  };
}

// --- routes ---------------------------------------------------------------------
export function registerSocNetworkRoutes(app: any, ctx: SocNetworkContext) {
  const isAdmin = (req: any) => req.auth?.role === 'admin';
  const scopedEvents = (req: any) =>
    state.events.filter((e) => ctx.inScope(req, e));

  app.get('/api/soc/network/status', (req: any, res: any) => {
    const events = scopedEvents(req);
    res.json({
      events: events.length,
      suricataEve: 'POST /api/soc/network/eve {text} (EVE JSON lines) or {events[]}',
      zeekLogs: `POST /api/soc/network/zeek {logType: ${ZEEK_TYPES.join('|')}, text}`,
      pcap: 'POST /api/soc/network/pcap {pcapBase64} classic pcap summary',
      sigmaCorrelation: 'POST /api/soc/sigma/correlate {events[], timeframeSeconds?, groupBy?, threshold?}',
      mitreCoverage: 'GET /api/soc/mitre/coverage (from imported Sigma attack.* tags)',
      ownedPaths: 'POST /api/soc/graph/owned + GET /api/soc/graph/owned-paths',
      fleetHunt: 'POST /api/soc/agents/hunt {paths[]} (admin)',
      caps: CAPS,
    });
  });

  app.post('/api/soc/network/eve', (req: any, res: any) => {
    const instanceId = ctx.createInstanceId(req, req.body?.instanceId);
    let records: any[] = [];
    let rejected = 0;
    if (Array.isArray(req.body?.events)) {
      for (const e of req.body.events.slice(0, CAPS.ingestLines)) {
        const rec = normalizeEve(e, instanceId);
        if (rec) records.push(rec); else rejected++;
      }
    } else {
      const text = String(req.body?.text || req.body?.eve || '');
      if (!text.trim())
        return res.status(400).json({ error: 'text (EVE JSON lines) or events[] is required' });
      if (text.length > CAPS.ingestBytes)
        return res.status(400).json({ error: 'EVE payload too large (2MB cap)' });
      ({ records, rejected } = parseEveText(text, instanceId));
    }
    const added = addEvents(records, instanceId);
    const gustavo = records.filter((r) => r.severity >= 7).length;
    ctx.audit(req, 'soc-network-eve', `added=${added} gustavo=${gustavo}`);
    res.status(201).json({ added, rejected, gustavoRouted: gustavo,
      aiRouted: added - gustavo });
  });

  app.post('/api/soc/network/zeek', (req: any, res: any) => {
    const logType = str(req.body?.logType || req.body?.type, 20).toLowerCase();
    if (!ZEEK_TYPES.includes(logType))
      return res.status(400).json({ error: `logType must be one of ${ZEEK_TYPES.join(', ')} (conn.log: use /api/soc/flow/zeek)` });
    const text = String(req.body?.text || req.body?.log || '');
    if (!text.trim())
      return res.status(400).json({ error: 'text (Zeek log JSON lines or TSV) is required' });
    if (text.length > CAPS.ingestBytes)
      return res.status(400).json({ error: 'Zeek payload too large (2MB cap)' });
    const instanceId = ctx.createInstanceId(req, req.body?.instanceId);
    const { records, rejected } = parseZeekLog(logType, text, instanceId);
    const added = addEvents(records, instanceId);
    ctx.audit(req, 'soc-network-zeek', `${logType} added=${added}`);
    res.status(201).json({ added, rejected, logType });
  });

  app.get('/api/soc/network/events', (req: any, res: any) => {
    let list = scopedEvents(req);
    const { q, type, source, minSeverity } = req.query || {};
    if (type) list = list.filter((e) => e.eventType === String(type));
    if (source) list = list.filter((e) => e.source === String(source));
    if (minSeverity) list = list.filter((e) =>
      e.severity >= Number(minSeverity));
    if (q) list = list.filter((e) =>
      JSON.stringify(e).toLowerCase().includes(String(q).toLowerCase()));
    // IOC cross-check against the phase-52 store, exact value match.
    const iocValues = new Set(getSocIocs().filter((i) => ctx.inScope(req, i))
      .map((i) => i.value.toLowerCase()));
    const page = list.slice(0, clampLimit(req.query?.limit, 200, 1000))
      .map((e) => ({ ...e,
        iocMatch: [e.srcIp, e.dstIp, e.domain, e.dnsQuery, e.httpHost,
          e.tlsSni].some((v) => v && iocValues.has(String(v).toLowerCase())) }));
    res.json({ events: page, total: list.length });
  });

  app.get('/api/soc/network/analytics', (req: any, res: any) => {
    res.json(networkAnalytics(scopedEvents(req)));
  });

  app.post('/api/soc/network/pcap', (req: any, res: any) => {
    const buf = decodeBase64Capped(String(req.body?.pcapBase64 || ''),
      CAPS.pcapBytes);
    if (!buf || !buf.length)
      return res.status(400).json({ error: 'pcapBase64 (classic pcap, <=5MiB) is required' });
    let summary: any;
    try { summary = parsePcap(buf); } catch (e: any) {
      return res.status(400).json({ error: String(e.message || e).slice(0, 300) });
    }
    let flowsIngested = 0;
    if (req.body?.ingestFlows === true) {
      const instanceId = ctx.createInstanceId(req, req.body?.instanceId);
      flowsIngested = ingestFlows(summary.flows, instanceId, 'pcap');
    }
    ctx.audit(req, 'soc-network-pcap',
      `packets=${summary.packets} flows=${flowsIngested}`);
    const { flows, ...rest } = summary;
    void flows;
    res.json({ ...rest, flowsIngested });
  });

  app.post('/api/soc/sigma/correlate', (req: any, res: any) => {
    const events = Array.isArray(req.body?.events)
      ? req.body.events.slice(0, CAPS.correlateEvents) : null;
    if (!events || !events.length ||
        events.some((e: any) => !e || typeof e !== 'object'))
      return res.status(400).json({ error: 'events[] is required' });
    let rules = getSocSigmaRules().filter((r) => ctx.inScope(req, r));
    if (req.body?.ruleId)
      rules = rules.filter((r) => r.id === req.body.ruleId);
    if (!rules.length)
      return res.json({ results: [], hits: 0,
        note: 'no imported Sigma rules in scope; import one first' });
    const results = rules.map((rule) => correlateSigma(rule, events, req.body));
    const hits = results.reduce((a, r) => a + r.hits.length, 0);
    ctx.audit(req, 'soc-sigma-correlate',
      `events=${events.length} rules=${rules.length} hits=${hits}`);
    res.json({ results, hits, eventsEvaluated: events.length,
      rulesEvaluated: rules.length });
  });

  app.get('/api/soc/mitre/coverage', (req: any, res: any) => {
    const rules = getSocSigmaRules().filter((r) => ctx.inScope(req, r));
    res.json(mitreCoverage(rules));
  });

  // BloodHound-lite owned principals.
  const graphFor = (req: any) => {
    const instanceId = ctx.createInstanceId(req, req.query?.instanceId);
    return getSocGraphs().find((g) => g.instanceId === instanceId &&
      ctx.inScope(req, g)) || null;
  };
  app.post('/api/soc/graph/owned', (req: any, res: any) => {
    if (!isAdmin(req))
      return res.status(403).json({ error: 'admin role required' });
    const nodeIds = Array.isArray(req.body?.nodeIds)
      ? req.body.nodeIds.slice(0, CAPS.ownedPerInstance)
          .map((v: any) => str(v, 300)).filter(Boolean) : null;
    if (!nodeIds)
      return res.status(400).json({ error: 'nodeIds[] is required (empty array clears)' });
    const instanceId = ctx.createInstanceId(req, req.body?.instanceId);
    state.owned[instanceId] = [...new Set<string>(nodeIds)];
    ctx.audit(req, 'soc-graph-owned', `count=${state.owned[instanceId].length}`);
    res.json({ owned: state.owned[instanceId] });
  });
  app.get('/api/soc/graph/owned-paths', (req: any, res: any) => {
    const g = graphFor(req);
    if (!g)
      return res.json({ imported: false, state: 'no-graph-imported', paths: [] });
    const instanceId = ctx.createInstanceId(req, req.query?.instanceId);
    const ownedList = state.owned[instanceId] || [];
    const find = (v: string) => g.nodes.find((n: any) =>
      n.id.toLowerCase() === v.toLowerCase() ||
      n.name.toLowerCase() === v.toLowerCase());
    const targets = new Set(g.nodes.filter((n: any) => n.highValue)
      .map((n: any) => n.id));
    const paths: any[] = [];
    const unknown: string[] = [];
    for (const owned of ownedList) {
      const node = find(owned);
      if (!node) { unknown.push(owned); continue; }
      const path = targets.size
        ? shortestPath(g, node.id, targets, false) : null;
      paths.push({ owned: { id: node.id, name: node.name, type: node.type },
        path,
        severity: path ? (path.hops <= 2 ? 10 : path.hops <= 4 ? 9 : 8) : 3,
        routedTo: path ? 'gustavo' : 'ai' });
    }
    res.json({ imported: true, owned: ownedList.length, unknown, paths,
      note: 'Paths computed only from the imported graph and the ' +
        'owned list you marked; Horus does not collect from your domain.' });
  });

  // Fleet artifact hunt.
  app.post('/api/soc/agents/hunt', (req: any, res: any) => {
    if (!isAdmin(req))
      return res.status(403).json({ error: 'admin role required for fleet hunts' });
    const paths = Array.isArray(req.body?.paths)
      ? req.body.paths.slice(0, 50).map((p: any) => str(p, 500)).filter(Boolean)
      : [];
    if (!paths.length)
      return res.status(400).json({ error: 'paths[] is required' });
    const wanted = Array.isArray(req.body?.agentIds)
      ? new Set(req.body.agentIds.map((v: any) => str(v, 200))) : null;
    const maxAgents = Math.max(1, Math.min(CAPS.huntAgents,
      Number(req.body?.maxAgents) || CAPS.huntAgents));
    const agents = ctx.getAgents()
      .filter((a) => ctx.inScope(req, a) &&
        (!wanted || wanted.has(a.id) || wanted.has(a.name)))
      .slice(0, maxAgents);
    const queued = agents.map((agent) => {
      const cmd = ctx.queueCommand(agent, 'artifact_collect', {
        paths,
        includeContent: req.body?.includeContent === true,
        maxBytesPerFile: Math.min(262144,
          Math.max(0, Number(req.body?.maxBytesPerFile) || 65536)),
        hunt: true,
      }, req.auth?.email || '');
      return { agentId: agent.id, commandId: cmd?.id || null };
    });
    ctx.audit(req, 'soc-agent-hunt',
      `agents=${queued.length} paths=${paths.length}`);
    res.status(202).json({ queued: queued.length, agents: queued,
      note: queued.length
        ? 'Results arrive via the agent command channel per agent.'
        : 'No in-scope agents matched; nothing was queued.' });
  });
}

export const _test = { parseEveText, parseZeekLog, parsePcap,
  correlateSigma, mitreCoverage, networkAnalytics, parseAggregation,
  parseTimeframe, CAPS };
