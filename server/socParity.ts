// Phase 52: SOC / network parity depth (Gustavo directive 2026-12-28:
// Horus must cover the 24 SOC L1-L3 tools + relevant network tools).
// This module adds the previously-missing pieces, honestly:
//   * Key-gated enrichment: VirusTotal, AbuseIPDB, urlscan.io, ANY.RUN
//     (submit/status; no verdict is invented -- the provider response is
//     returned, and without a key the state is not-configured).
//   * Key/instance-gated CTI sync: MISP + OpenCTI indicator pull into a
//     bounded, tenant-scoped IOC store (deduped).
//   * Sigma rule import (documented subset) + evaluation against events.
//   * Case observables (TheHive-style) with analyzer hooks into enrich.
//   * Flow records: JSON ingest (NetFlow v9/IPFIX/sFlow normalized) +
//     binary NetFlow v5 parsing + search (ntopng/Arkime-lite, bounded).
//   * Service/uptime checks: TCP, HTTP, DNS, ICMP (system ping, bounded,
//     no shell), SNMPv2c GET (minimal BER) with bounded sample history
//     (Zabbix/PRTG/Nagios-lite).
//   * IPAM: subnets + allocations with conflict validation (NetBox-lite).
//   * Static file analysis (Ghidra-lite): PE/ELF parse, sections,
//     entropy, imports, strings, hashes. No execution, no decompiler
//     claim.
//   * Agent jobs: artifact collection (Velociraptor-lite) and packet
//     capture (Wireshark-lite) queued through the agent command channel;
//     the agent reports honestly when tcpdump is absent.
// Design unchanged: API + existing Integrations configuration only.
// No fake data: unconfigured providers say so; empty stores are empty.
// Paid per-endpoint / 2-month trial / Terms unchanged (see TERMS.md).
import crypto from 'crypto';
import net from 'net';
import dns from 'dns/promises';
import { spawn } from 'child_process';
import dgram from 'dgram';
import { safeFetch, readJsonCapped, clampLimit, decodeBase64Capped } from './security';

export interface SocParityContext {
  getIntegrations: () => any;
  getCases: () => any[];
  getAgents: () => any[];
  queueCommand: (agent: any, type: string, params: any, createdBy: string) => any;
  audit: (req: any, action: string, detail?: string) => void;
  inScope: (req: any, record: any) => boolean;
  createInstanceId: (req: any, requested?: unknown) => string;
}

// --- bounded state (kv-persisted via snapshotState) -------------------------
interface SocState {
  iocs: any[]; observables: any[]; sigmaRules: any[]; flows: any[];
  checks: any[]; subnets: any[]; allocations: any[]; enrichments: any[];
  providerUsage: Record<string, { day: string; count: number; lastAt: number }>;
}
const emptyState = (): SocState => ({
  iocs: [], observables: [], sigmaRules: [], flows: [], checks: [],
  subnets: [], allocations: [], enrichments: [], providerUsage: {},
});
let state: SocState = emptyState();
export const getSocParityState = () => state;
export function setSocParityState(next: any) {
  state = { ...emptyState(), ...(next && typeof next === 'object' ? next : {}) };
  for (const k of ['iocs', 'observables', 'sigmaRules', 'flows', 'checks',
    'subnets', 'allocations', 'enrichments'] as const)
    if (!Array.isArray(state[k])) (state as any)[k] = [];
  if (!state.providerUsage || typeof state.providerUsage !== 'object')
    state.providerUsage = {};
}
export function clearSocParityState() { state = emptyState(); }

const CAPS = {
  iocsPerInstance: 5000, observablesPerInstance: 5000, sigmaPerInstance: 500,
  flowsPerInstance: 10000, checksPerInstance: 200, subnetsPerInstance: 500,
  allocationsPerInstance: 5000, enrichmentsPerInstance: 1000,
  samplesPerCheck: 200,
};
const id = (p: string) => `${p}-${crypto.randomUUID()}`;
const now = () => new Date().toISOString();
const str = (v: unknown, max = 500) => String(v ?? '').slice(0, max).trim();

// --- providers ---------------------------------------------------------------
export const SOC_PROVIDERS: Record<string, {
  label: string; envKey: string; defaultBase: string; needsBase: boolean;
  kinds: string[]; note: string;
}> = {
  virustotal: { label: 'VirusTotal', envKey: 'VIRUSTOTAL_API_KEY',
    defaultBase: 'https://www.virustotal.com/api/v3', needsBase: false,
    kinds: ['ip', 'domain', 'url', 'hash'],
    note: 'VirusTotal API v3 lookup; requires a VirusTotal API key.' },
  abuseipdb: { label: 'AbuseIPDB', envKey: 'ABUSEIPDB_API_KEY',
    defaultBase: 'https://api.abuseipdb.com/api/v2', needsBase: false,
    kinds: ['ip'], note: 'AbuseIPDB v2 check; requires an AbuseIPDB API key.' },
  urlscan: { label: 'urlscan.io', envKey: 'URLSCAN_API_KEY',
    defaultBase: 'https://urlscan.io/api/v1', needsBase: false,
    kinds: ['url'],
    note: 'urlscan.io scan submit/status; requires a urlscan API key. A submitted scan has no verdict until urlscan finishes it.' },
  anyrun: { label: 'ANY.RUN', envKey: 'ANYRUN_API_KEY',
    defaultBase: 'https://api.any.run/v1', needsBase: false,
    kinds: ['url'],
    note: 'ANY.RUN sandbox submit/status; requires an ANY.RUN API key. No local sandbox verdict is invented.' },
  misp: { label: 'MISP', envKey: 'MISP_API_KEY', defaultBase: '',
    needsBase: true, kinds: ['sync'],
    note: 'MISP attribute restSearch pull; requires your MISP instance URL + auth key.' },
  opencti: { label: 'OpenCTI', envKey: 'OPENCTI_API_KEY', defaultBase: '',
    needsBase: true, kinds: ['sync'],
    note: 'OpenCTI GraphQL indicator pull; requires your OpenCTI instance URL + API token.' },
};

function providerConfig(ctx: SocParityContext, name: string) {
  const meta = SOC_PROVIDERS[name];
  const cfg = ctx.getIntegrations()?.[name] || {};
  const apiKey = str(cfg.apiKey, 1000) || process.env[meta.envKey] || '';
  const baseUrl = (str(cfg.baseUrl, 500) || meta.defaultBase).replace(/\/+$/, '');
  return { meta, apiKey, baseUrl,
    configured: !!apiKey && (!meta.needsBase || !!baseUrl) };
}

function rateGate(name: string): string | null {
  const minInterval = Math.max(0,
    Number(process.env.SOC_PROVIDER_MIN_INTERVAL_MS ?? 1000) || 0);
  const dailyCap = Math.max(1,
    Number(process.env.SOC_PROVIDER_DAILY_CAP ?? 500) || 500);
  const day = now().slice(0, 10);
  const u = state.providerUsage[name] ||= { day, count: 0, lastAt: 0 };
  if (u.day !== day) { u.day = day; u.count = 0; }
  if (u.count >= dailyCap)
    return `${SOC_PROVIDERS[name].label} daily call cap (${dailyCap}) reached; raise SOC_PROVIDER_DAILY_CAP if your plan allows more.`;
  if (minInterval && Date.now() - u.lastAt < minInterval)
    return `${SOC_PROVIDERS[name].label} calls are rate-bounded (${minInterval}ms apart); retry shortly.`;
  u.count++; u.lastAt = Date.now();
  return null;
}

async function providerFetch(url: string, init: RequestInit = {}) {
  const res = await safeFetch(url, {
    ...init, signal: AbortSignal.timeout(20000),
  } as any, 2_000_000);
  const json = await readJsonCapped(res, 2_000_000).catch(() => null);
  return { status: res.status, ok: res.ok, json };
}

const INDICATOR_RE: Record<string, RegExp> = {
  ip: /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]{2,45}$/,
  domain: /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/,
  hash: /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/,
};

async function enrich(ctx: SocParityContext, provider: string,
  kind: string, value: string, action: string): Promise<any> {
  const { meta, apiKey, baseUrl, configured } = providerConfig(ctx, provider);
  if (!configured)
    return { configured: false, provider, label: meta.label,
      error: `not-configured: set ${meta.envKey} (or Integrations > ${meta.label} API key${meta.needsBase ? ' + instance URL' : ''}) to enable ${meta.label}. No result was invented.` };
  const gate = rateGate(provider);
  if (gate) return { configured: true, provider, error: gate, rateLimited: true };
  let url = '', init: RequestInit = { headers: {} as any };
  const headers = init.headers as Record<string, string>;
  if (provider === 'virustotal') {
    const seg = kind === 'ip' ? 'ip_addresses' : kind === 'domain' ? 'domains'
      : kind === 'hash' ? 'files' : 'urls';
    const ident = kind === 'url'
      ? Buffer.from(value).toString('base64url').replace(/=+$/, '')
      : encodeURIComponent(value);
    url = `${baseUrl}/${seg}/${ident}`;
    headers['x-apikey'] = apiKey;
  } else if (provider === 'abuseipdb') {
    url = `${baseUrl}/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`;
    headers.Key = apiKey; headers.Accept = 'application/json';
  } else if (provider === 'urlscan') {
    headers['API-Key'] = apiKey; headers['Content-Type'] = 'application/json';
    if (action === 'status') url = `${baseUrl}/result/${encodeURIComponent(value)}/`;
    else {
      url = `${baseUrl}/scan/`;
      init.method = 'POST';
      init.body = JSON.stringify({ url: value, visibility: 'private' });
    }
  } else if (provider === 'anyrun') {
    headers.Authorization = `API-Key ${apiKey}`;
    headers['Content-Type'] = 'application/json';
    if (action === 'status') url = `${baseUrl}/analysis/${encodeURIComponent(value)}`;
    else {
      url = `${baseUrl}/analysis`;
      init.method = 'POST';
      init.body = JSON.stringify({ obj_type: 'url', obj_url: value });
    }
  } else {
    return { configured: true, provider,
      error: `${meta.label} is a sync provider; use POST /api/soc/sync.` };
  }
  const r = await providerFetch(url, init);
  // Summarize only fields the provider actually returned.
  const d = r.json?.data?.attributes || r.json?.data || r.json || {};
  const summary: any = { httpStatus: r.status };
  if (provider === 'virustotal' && d.last_analysis_stats)
    summary.lastAnalysisStats = d.last_analysis_stats;
  if (provider === 'virustotal' && d.reputation !== undefined)
    summary.reputation = d.reputation;
  if (provider === 'abuseipdb' && d.abuseConfidenceScore !== undefined) {
    summary.abuseConfidenceScore = d.abuseConfidenceScore;
    summary.totalReports = d.totalReports ?? null;
    summary.countryCode = d.countryCode ?? null;
    summary.isp = d.isp ?? null;
  }
  if (provider === 'urlscan') {
    summary.uuid = r.json?.uuid || r.json?.task?.uuid || null;
    summary.resultUrl = r.json?.result || r.json?.task?.reportURL || null;
    summary.verdicts = r.json?.verdicts || null;
    summary.pending = !r.json?.verdicts && r.ok;
  }
  if (provider === 'anyrun') {
    summary.taskId = d.taskid || d.taskId || r.json?.data?.taskid || null;
    summary.status = d.status || null;
    summary.verdict = d.verdict || null;
    summary.pending = r.ok && !summary.verdict;
  }
  return { configured: true, provider, label: meta.label, kind, value,
    ok: r.ok, summary,
    ...(r.ok ? {} : { error: `${meta.label} returned HTTP ${r.status}`,
      providerError: JSON.stringify(r.json || {}).slice(0, 500) }) };
}

function upsertIocs(instanceId: string, incoming: any[], source: string) {
  let added = 0, updated = 0;
  const mine = state.iocs.filter((i) => i.instanceId === instanceId);
  for (const raw of incoming.slice(0, 2000)) {
    const type = str(raw.type, 30).toLowerCase();
    const value = str(raw.value, 1000);
    if (!type || !value) continue;
    const found = mine.find((i) => i.type === type &&
      i.value.toLowerCase() === value.toLowerCase());
    if (found) { found.lastSeen = now(); found.source = source; updated++; continue; }
    if (mine.length + added >= CAPS.iocsPerInstance) break;
    const rec = { id: id('ioc'), instanceId, type, value, source,
      firstSeen: now(), lastSeen: now(),
      confidence: Number(raw.confidence) || null,
      reference: str(raw.reference, 500) || null };
    state.iocs.unshift(rec); mine.push(rec); added++;
  }
  return { added, updated, total: mine.length };
}

async function syncProvider(ctx: SocParityContext, provider: string,
  instanceId: string): Promise<any> {
  const { meta, apiKey, baseUrl, configured } = providerConfig(ctx, provider);
  if (!configured)
    return { configured: false, provider, label: meta.label,
      error: `not-configured: set ${meta.envKey} + instance URL (Integrations > ${meta.label}) to enable sync. No indicators were invented.` };
  const gate = rateGate(provider);
  if (gate) return { configured: true, provider, error: gate, rateLimited: true };
  let incoming: any[] = [];
  if (provider === 'misp') {
    const r = await providerFetch(`${baseUrl}/attributes/restSearch`, {
      method: 'POST',
      headers: { Authorization: apiKey, Accept: 'application/json',
        'Content-Type': 'application/json' },
      body: JSON.stringify({ returnFormat: 'json', limit: 1000,
        to_ids: true }),
    });
    if (!r.ok) return { configured: true, provider, ok: false,
      error: `MISP returned HTTP ${r.status}` };
    const attrs = r.json?.response?.Attribute || r.json?.Attribute || [];
    incoming = (Array.isArray(attrs) ? attrs : []).map((a: any) => ({
      type: a.type, value: a.value, reference: a.uuid || '' }));
  } else if (provider === 'opencti') {
    const query = 'query { indicators(first: 1000) { edges { node ' +
      '{ id name pattern indicator_types valid_from } } } }';
    const r = await providerFetch(`${baseUrl}/graphql`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json' },
      body: JSON.stringify({ query }),
    });
    if (!r.ok) return { configured: true, provider, ok: false,
      error: `OpenCTI returned HTTP ${r.status}` };
    const edges = r.json?.data?.indicators?.edges || [];
    incoming = (Array.isArray(edges) ? edges : []).map((e: any) => {
      const pattern = String(e?.node?.pattern || '');
      const m = /\[([a-z0-9-]+):value\s*=\s*'([^']+)'\]/.exec(pattern) ||
        /\[file:hashes\.'SHA-256'\s*=\s*'([^']+)'\]/.exec(pattern);
      return m ? { type: m[2] ? m[1] : 'sha256', value: m[2] || m[1],
        reference: e.node.id || '' }
        : { type: 'pattern', value: pattern, reference: e?.node?.id || '' };
    }).filter((i: any) => i.value);
  } else {
    return { configured: true, provider,
      error: `${meta.label} is an enrichment provider; use POST /api/soc/enrich.` };
  }
  const res = upsertIocs(instanceId, incoming, meta.label);
  return { configured: true, provider, label: meta.label, ok: true,
    fetched: incoming.length, ...res };
}

// --- Sigma subset -------------------------------------------------------------
// Supported: title/id/description/level/logsource, detection selections of
// field: value | [values], modifiers contains/startswith/endswith, and
// condition: <selection> | all of them | 1 of them | a and b | a or b.
// Anything else is reported in `unsupported`, never silently dropped.
export function parseSigma(yamlText: string) {
  const unsupported: string[] = [];
  const root: any = {};
  const lines = String(yamlText || '').split(/\r?\n/);
  if (lines.length > 2000) throw new Error('Sigma rule too large (2000 line cap)');
  // Minimal indentation YAML subset parser (maps, scalars, flow/block lists).
  const stack: Array<{ indent: number; obj: any }> = [{ indent: -1, obj: root }];
  let pendingList: { indent: number; arr: any[]; holder: any; key: string } | null = null;
  const scalar = (v: string): any => {
    v = v.trim().replace(/^['"]|['"]$/g, '');
    if (v === 'true') return true;
    if (v === 'false') return false;
    if (/^-?\d+(\.\d+)?$/.test(v)) return Number(v);
    return v;
  };
  for (const rawLine of lines) {
    if (!rawLine.trim() || rawLine.trim().startsWith('#')) continue;
    const indent = rawLine.length - rawLine.trimStart().length;
    const line = rawLine.trim();
    if (line.startsWith('- ') || line === '-') {
      const item = scalar(line.slice(1));
      if (pendingList && indent >= pendingList.indent - 1) {
        if (!pendingList.arr.length)
          pendingList.holder[pendingList.key] = pendingList.arr;
        pendingList.arr.push(item);
      } else unsupported.push(`list item without parent: ${line.slice(0, 80)}`);
      continue;
    }
    const m = /^([^:]+):\s*(.*)$/.exec(line);
    if (!m) { unsupported.push(`unparsed line: ${line.slice(0, 80)}`); continue; }
    const key = m[1].trim().replace(/^['"]|['"]$/g, '');
    const val = m[2].trim();
    while (stack.length > 1 && indent <= stack[stack.length - 1].indent)
      stack.pop();
    const parent = stack[stack.length - 1].obj;
    pendingList = null;
    if (val === '') {
      parent[key] = {};
      stack.push({ indent, obj: parent[key] });
      // A following "- item" block turns this slot into a list.
      pendingList = { indent: indent + 1, arr: [], holder: parent, key };
    } else if (val.startsWith('[') && val.endsWith(']')) {
      parent[key] = val.slice(1, -1).split(',')
        .map((s) => scalar(s)).filter((s) => s !== '');
    } else if (val.startsWith('{')) {
      unsupported.push(`flow mapping not supported: ${key}`);
      parent[key] = val;
    } else parent[key] = scalar(val);
  }
  return { root, unsupported };
}

// Phase 53 Sigma depth: modifiers equals/contains/startswith/endswith
// plus re, cidr, lt/lte/gt/gte, exists, and a trailing |all (every
// value must match instead of any). A selection that is a plain list
// is a Sigma keywords selection (substring search over the event).
const SIGMA_MODIFIERS = ['equals', 'contains', 'startswith', 'endswith',
  're', 'cidr', 'lt', 'lte', 'gt', 'gte', 'exists'];
function sigmaSelections(detection: any, unsupported: string[]) {
  const selections: Record<string, any> = {};
  for (const [name, sel] of Object.entries(detection || {})) {
    if (name === 'condition' || name === 'timeframe') {
      if (name === 'timeframe')
        unsupported.push('timeframe: per-event evaluate ignores it; ' +
          'use POST /api/soc/sigma/correlate for aggregation');
      continue;
    }
    if (Array.isArray(sel)) {
      // keywords selection
      selections[name] = [{ field: '__keywords__', modifier: 'keywords',
        values: sel.map((v: any) => String(v).slice(0, 500)) }];
      continue;
    }
    if (!sel || typeof sel !== 'object') {
      unsupported.push(`selection ${name}: only field maps / keyword lists supported`);
      continue;
    }
    const fields: any[] = [];
    for (const [rawField, rawVal] of Object.entries(sel as any)) {
      const [field, ...modsRaw] = rawField.split('|').map((s) => s.trim());
      const mods = modsRaw.map((m) => m.toLowerCase());
      const all = mods.includes('all');
      const core = mods.filter((m) => m !== 'all');
      const modifier = core[0] || 'equals';
      if (!SIGMA_MODIFIERS.includes(modifier) || core.length > 1) {
        unsupported.push(`field ${rawField}: modifier not in supported subset`);
        continue;
      }
      const values = Array.isArray(rawVal) ? rawVal : [rawVal];
      fields.push({ field, modifier, values, all });
    }
    selections[name] = fields;
  }
  return selections;
}

function sigmaValueMatch(modifier: string, actual: any, want: any): boolean {
  if (modifier === 'exists')
    return (actual !== undefined && actual !== null) ===
      (want === true || String(want).toLowerCase() === 'true');
  if (actual === undefined || actual === null) return false;
  if (['lt', 'lte', 'gt', 'gte'].includes(modifier)) {
    const a = Number(actual), w = Number(want);
    if (!Number.isFinite(a) || !Number.isFinite(w)) return false;
    return modifier === 'lt' ? a < w : modifier === 'lte' ? a <= w
      : modifier === 'gt' ? a > w : a >= w;
  }
  if (modifier === 'cidr') {
    const cidr = parseCidr(String(want));
    const ipInt = ipv4ToInt(String(actual).trim());
    return !!cidr && ipInt !== null &&
      ipInt >= cidr.network && ipInt <= cidr.broadcast;
  }
  if (modifier === 're') {
    const pattern = String(want);
    if (pattern.length > 500) return false;
    try { return new RegExp(pattern, 'i').test(String(actual).slice(0, 10000)); }
    catch { return false; }
  }
  const a = String(actual).toLowerCase();
  const w = String(want).toLowerCase();
  // Sigma wildcards in equals/contains values: * = any run, ? = one char.
  if ((modifier === 'equals' || modifier === 'contains') &&
      /[*?]/.test(w)) {
    const re = new RegExp('^' + w.replace(/[.+^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
    return modifier === 'equals' ? re.test(a)
      : a.split(/\s+/).some((tok) => re.test(tok)) || re.test(a);
  }
  return modifier === 'contains' ? a.includes(w)
    : modifier === 'startswith' ? a.startsWith(w)
    : modifier === 'endswith' ? a.endsWith(w)
    : a === w;
}

function eventField(event: any, field: string) {
  if (event && Object.prototype.hasOwnProperty.call(event, field))
    return event[field];
  return field.split('.').reduce((o: any, k) =>
    (o && typeof o === 'object' ? o[k] : undefined), event);
}

export function evaluateSigma(rule: any, event: any) {
  const selResults: Record<string, boolean> = {};
  const eventText = JSON.stringify(event || {}).toLowerCase();
  for (const [name, fields] of Object.entries(rule.selections || {})) {
    selResults[name.toLowerCase()] = (fields as any[]).every((f) => {
      if (f.modifier === 'keywords')
        return f.values.some((v: any) =>
          eventText.includes(String(v).toLowerCase()));
      const actual = eventField(event, f.field);
      const test = (v: any) => sigmaValueMatch(f.modifier, actual, v);
      return f.all ? f.values.every(test) : f.values.some(test);
    });
  }
  let cond = String(rule.condition || '').trim().toLowerCase();
  const names = Object.keys(selResults);
  let matched = false;
  // Sigma pattern terms anywhere in the condition, e.g.
  // "1 of selection* and not filter": resolve each to a synthetic
  // selection, then boolean-evaluate the rewritten condition.
  let patIdx = 0;
  cond = cond.replace(/\b(all|1|any) of ([\w]+\*?|them)(?=\s|\)|$)/g,
    (_m, quant: string, pat: string) => {
      const picked = pat === 'them' ? names
        : names.filter((n) => n.startsWith(pat.replace(/\*$/, '')));
      const key = `__pat${patIdx++}`;
      selResults[key] = picked.length > 0 && (quant === 'all'
        ? picked.every((n) => selResults[n])
        : picked.some((n) => selResults[n]));
      return key;
    });
  if (!cond)
    matched = names.length > 0 && names.every((n) => selResults[n]);
  else if (/^[\w\s()]+$/.test(cond)) {
    // Safe boolean evaluation over selection names only (no eval()).
    const tokens = cond.replace(/\(/g, ' ( ').replace(/\)/g, ' ) ')
      .split(/\s+/).filter(Boolean);
    let pos = 0;
    const peek = () => tokens[pos];
    const parseOr = (): boolean => {
      let v = parseAnd();
      while (peek() === 'or') { pos++; v = parseAnd() || v; }
      return v;
    };
    const parseAnd = (): boolean => {
      let v = parseAtom();
      while (peek() === 'and') { pos++; v = parseAtom() && v; }
      return v;
    };
    const parseAtom = (): boolean => {
      const t = tokens[pos++];
      if (t === '(') { const v = parseOr(); if (peek() === ')') pos++; return v; }
      if (t === 'not') return !parseAtom();
      return !!selResults[t];
    };
    try { matched = parseOr(); } catch { matched = false; }
  }
  return { matched, selections: selResults };
}

// --- flow ---------------------------------------------------------------------
export function parseNetflowV5(buf: Buffer) {
  if (buf.length < 24) throw new Error('NetFlow v5 packet too short');
  const version = buf.readUInt16BE(0);
  if (version !== 5) throw new Error(`not NetFlow v5 (version ${version})`);
  const count = Math.min(buf.readUInt16BE(2), 1000);
  const sysUptime = buf.readUInt32BE(4);
  const unixSecs = buf.readUInt32BE(8);
  const records: any[] = [];
  const ip = (o: number) => [0, 1, 2, 3].map((i) => buf[o + i]).join('.');
  for (let i = 0; i < count; i++) {
    const o = 24 + i * 48;
    if (o + 48 > buf.length) break;
    records.push({
      srcIp: ip(o), dstIp: ip(o + 4), nextHop: ip(o + 8),
      packets: buf.readUInt32BE(o + 16), bytes: buf.readUInt32BE(o + 20),
      srcPort: buf.readUInt16BE(o + 32), dstPort: buf.readUInt16BE(o + 34),
      protocol: buf[o + 38], tcpFlags: buf[o + 37],
      firstSeen: new Date(unixSecs * 1000 -
        Math.max(0, sysUptime - buf.readUInt32BE(o + 24))).toISOString(),
      lastSeen: new Date(unixSecs * 1000 -
        Math.max(0, sysUptime - buf.readUInt32BE(o + 28))).toISOString(),
    });
  }
  return records;
}

function normalizeFlow(raw: any, instanceId: string, source: string) {
  const rec = {
    id: id('flow'), instanceId, source,
    srcIp: str(raw.srcIp || raw.src || raw.sourceAddress, 64),
    dstIp: str(raw.dstIp || raw.dst || raw.destinationAddress, 64),
    srcPort: Number(raw.srcPort ?? raw.sourcePort) || 0,
    dstPort: Number(raw.dstPort ?? raw.destinationPort) || 0,
    protocol: raw.protocol ?? null,
    bytes: Number(raw.bytes ?? raw.octets) || 0,
    packets: Number(raw.packets) || 0,
    firstSeen: str(raw.firstSeen || raw.start, 40) || now(),
    lastSeen: str(raw.lastSeen || raw.end, 40) || now(),
    service: str(raw.service, 40) || null,
    connState: str(raw.connState, 20) || null,
    receivedAt: now(),
  };
  if (!rec.srcIp || !rec.dstIp) return null;
  return rec;
}

// --- checks -------------------------------------------------------------------
function tcpCheck(host: string, port: number, timeoutMs: number) {
  return new Promise<{ ok: boolean; latencyMs: number; error?: string }>(
    (resolve) => {
      const started = Date.now();
      const sock = net.connect({ host, port });
      const done = (ok: boolean, error?: string) => {
        sock.destroy();
        resolve({ ok, latencyMs: Date.now() - started, error });
      };
      sock.setTimeout(timeoutMs, () => done(false, 'timeout'));
      sock.once('connect', () => done(true));
      sock.once('error', (e: any) => done(false, e.code || e.message));
    });
}

function icmpCheck(host: string, timeoutMs: number) {
  return new Promise<{ ok: boolean; latencyMs: number; error?: string }>(
    (resolve) => {
      const started = Date.now();
      const secs = Math.max(1, Math.ceil(timeoutMs / 1000));
      const args = process.platform === 'win32'
        ? ['-n', '1', '-w', String(timeoutMs), host]
        : ['-c', '1', '-W', String(secs), host];
      const child = spawn('ping', args, { shell: false });
      let out = '';
      child.stdout.on('data', (d) => { out += d; });
      child.on('error', (e: any) => resolve({ ok: false,
        latencyMs: Date.now() - started,
        error: `ping unavailable: ${e.code || e.message}` }));
      child.on('close', (code) => {
        const m = /time[=<]([\d.]+)\s*ms/.exec(out);
        resolve({ ok: code === 0,
          latencyMs: m ? Number(m[1]) : Date.now() - started,
          ...(code === 0 ? {} : { error: 'no reply' }) });
      });
    });
}

// Minimal SNMPv2c GET (BER): enough for sysUpTime/sysDescr style OIDs.
function berLen(n: number): Buffer {
  if (n < 128) return Buffer.from([n]);
  const bytes: number[] = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const berTlv = (tag: number, body: Buffer) =>
  Buffer.concat([Buffer.from([tag]), berLen(body.length), body]);
function berOid(oid: string): Buffer {
  const parts = oid.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (const p of parts.slice(2)) {
    const enc = [p & 0x7f];
    let v = p >> 7;
    while (v > 0) { enc.unshift(0x80 | (v & 0x7f)); v >>= 7; }
    out.push(...enc);
  }
  return berTlv(0x06, Buffer.from(out));
}
function snmpGet(host: string, port: number, community: string,
  oid: string, timeoutMs: number) {
  return new Promise<{ ok: boolean; latencyMs: number; value?: string; error?: string }>(
    (resolve) => {
      const started = Date.now();
      const requestId = crypto.randomInt(1, 2 ** 30);
      const intTlv = (n: number) => {
        const b: number[] = [];
        let v = n;
        do { b.unshift(v & 0xff); v >>= 8; } while (v > 0);
        if (b[0] & 0x80) b.unshift(0);
        return berTlv(0x02, Buffer.from(b));
      };
      const varbind = berTlv(0x30,
        Buffer.concat([berOid(oid), Buffer.from([0x05, 0x00])]));
      const pdu = berTlv(0xa0, Buffer.concat([intTlv(requestId),
        intTlv(0), intTlv(0), berTlv(0x30, varbind)]));
      const msg = berTlv(0x30, Buffer.concat([intTlv(1),
        berTlv(0x04, Buffer.from(community)), pdu]));
      const udp = dgram.createSocket('udp4');
      const done = (r: any) => { try { udp.close(); } catch { /* closed */ }
        resolve({ latencyMs: Date.now() - started, ...r }); };
      const timer = setTimeout(() => done({ ok: false, error: 'timeout' }),
        timeoutMs);
      udp.once('error', (e: any) => { clearTimeout(timer);
        done({ ok: false, error: e.code || e.message }); });
      udp.once('message', (buf: Buffer) => {
        clearTimeout(timer);
        // Extract the last TLV value printable form (honest raw summary).
        const text = buf.toString('latin1').replace(/[^\x20-\x7e]/g, '.');
        done({ ok: buf.length > 0, value: text.slice(-120) });
      });
      udp.send(msg, port, host, (e: any) => {
        if (e) { clearTimeout(timer); done({ ok: false, error: e.message }); }
      });
    });
}

async function runCheck(check: any) {
  const timeoutMs = Math.min(10000, Math.max(200,
    Number(check.timeoutMs) || 3000));
  let result: any;
  if (check.type === 'tcp')
    result = await tcpCheck(check.host, check.port, timeoutMs);
  else if (check.type === 'icmp')
    result = await icmpCheck(check.host, timeoutMs);
  else if (check.type === 'dns') {
    const started = Date.now();
    try {
      const addrs = await dns.lookup(check.host, { all: true });
      result = { ok: addrs.length > 0, latencyMs: Date.now() - started,
        value: addrs.map((a) => a.address).join(',') };
    } catch (e: any) {
      result = { ok: false, latencyMs: Date.now() - started,
        error: e.code || e.message };
    }
  } else if (check.type === 'http') {
    const started = Date.now();
    try {
      const res = await safeFetch(check.url,
        { signal: AbortSignal.timeout(timeoutMs) } as any, 200_000);
      const expect = Number(check.expectStatus) || 0;
      result = { ok: expect ? res.status === expect : res.status < 400,
        latencyMs: Date.now() - started, value: `HTTP ${res.status}` };
    } catch (e: any) {
      result = { ok: false, latencyMs: Date.now() - started,
        error: String(e.message || e).slice(0, 300) };
    }
  } else if (check.type === 'snmp') {
    result = await snmpGet(check.host, check.port || 161,
      check.community || 'public',
      check.oid || '1.3.6.1.2.1.1.3.0', timeoutMs);
  } else result = { ok: false, latencyMs: 0, error: 'unknown check type' };
  const sample = { at: now(), ...result };
  check.samples = [...(check.samples || []), sample]
    .slice(-CAPS.samplesPerCheck);
  check.lastResult = sample;
  check.status = result.ok ? 'up' : 'down';
  return sample;
}

// --- IPAM ---------------------------------------------------------------------
const ipv4ToInt = (ip: string) => {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) ||
      p < 0 || p > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
};
function parseCidr(cidr: string) {
  const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/.exec(cidr.trim());
  if (!m) return null;
  const base = ipv4ToInt(m[1]);
  const prefix = Number(m[2]);
  if (base === null || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (base & mask) >>> 0;
  return { network, broadcast: (network | (~mask >>> 0)) >>> 0, prefix,
    size: 2 ** (32 - prefix) };
}

// --- static analysis (Ghidra-lite) --------------------------------------------
function entropy(buf: Buffer) {
  if (!buf.length) return 0;
  const counts = new Array(256).fill(0);
  for (const b of buf) counts[b]++;
  let h = 0;
  for (const c of counts) {
    if (!c) continue;
    const p = c / buf.length;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 1000) / 1000;
}
function extractStrings(buf: Buffer, cap = 200) {
  const out: string[] = [];
  let cur = '';
  for (const b of buf) {
    if (b >= 0x20 && b < 0x7f) cur += String.fromCharCode(b);
    else { if (cur.length >= 6) out.push(cur.slice(0, 200)); cur = ''; }
    if (out.length >= cap) break;
  }
  if (cur.length >= 6 && out.length < cap) out.push(cur.slice(0, 200));
  // UTF-16LE strings
  cur = '';
  for (let i = 0; i + 1 < buf.length && out.length < cap; i += 2) {
    const b = buf[i];
    if (buf[i + 1] === 0 && b >= 0x20 && b < 0x7f) cur += String.fromCharCode(b);
    else { if (cur.length >= 6) out.push(cur.slice(0, 200)); cur = ''; }
  }
  return out;
}
export function analyzeFile(name: string, buf: Buffer) {
  const result: any = {
    name: str(name, 200), size: buf.length,
    sha256: crypto.createHash('sha256').update(buf).digest('hex'),
    md5: crypto.createHash('md5').update(buf).digest('hex'),
    entropy: entropy(buf), format: 'unknown', sections: [],
    imports: [], strings: extractStrings(buf), indicators: [],
    note: 'Static analysis only (Ghidra-lite): the file was not executed and no decompilation was performed.',
  };
  if (buf.length >= 64 && buf[0] === 0x4d && buf[1] === 0x5a) {
    result.format = 'PE';
    const peOff = buf.readUInt32LE(0x3c);
    if (peOff + 24 <= buf.length &&
        buf.toString('latin1', peOff, peOff + 4) === 'PE\0\0') {
      const machine = buf.readUInt16LE(peOff + 4);
      const nSections = Math.min(buf.readUInt16LE(peOff + 6), 96);
      const optSize = buf.readUInt16LE(peOff + 20);
      const optOff = peOff + 24;
      const magic = optOff + 2 <= buf.length ? buf.readUInt16LE(optOff) : 0;
      result.pe = { machine: `0x${machine.toString(16)}`,
        bits: magic === 0x20b ? 64 : magic === 0x10b ? 32 : null,
        sections: nSections };
      const dirOff = optOff + (magic === 0x20b ? 112 : 96);
      let importRva = 0;
      if (dirOff + 16 <= buf.length) importRva = buf.readUInt32LE(dirOff + 8);
      const secOff = optOff + optSize;
      const rvaToOff = (rva: number) => {
        for (const s of result.sections)
          if (rva >= s.virtualAddress &&
              rva < s.virtualAddress + Math.max(s.virtualSize, s.rawSize))
            return s.rawOffset + (rva - s.virtualAddress);
        return null;
      };
      for (let i = 0; i < nSections; i++) {
        const o = secOff + i * 40;
        if (o + 40 > buf.length) break;
        const secName = buf.toString('latin1', o, o + 8)
          .replace(/\0.*$/, '');
        const virtualSize = buf.readUInt32LE(o + 8);
        const virtualAddress = buf.readUInt32LE(o + 12);
        const rawSize = buf.readUInt32LE(o + 16);
        const rawOffset = buf.readUInt32LE(o + 20);
        const chars = buf.readUInt32LE(o + 36);
        const slice = buf.subarray(rawOffset,
          Math.min(buf.length, rawOffset + rawSize));
        const sec = { name: secName, virtualAddress, virtualSize,
          rawSize, rawOffset, entropy: entropy(slice),
          writable: !!(chars & 0x80000000),
          executable: !!(chars & 0x20000000) };
        result.sections.push(sec);
        if (sec.writable && sec.executable)
          result.indicators.push(`RWX section ${secName}`);
        if (sec.entropy > 7.2 && rawSize > 1024)
          result.indicators.push(
            `high-entropy section ${secName} (${sec.entropy}) -- possibly packed/encrypted`);
        if (/upx|aspack|themida|vmp/i.test(secName))
          result.indicators.push(`packer-like section name ${secName}`);
      }
      if (importRva) {
        let off = rvaToOff(importRva);
        for (let i = 0; off !== null && i < 128; i++, off += 20) {
          if (off + 20 > buf.length) break;
          const nameRva = buf.readUInt32LE(off + 12);
          if (!nameRva) break;
          const nameOff = rvaToOff(nameRva);
          if (nameOff === null || nameOff >= buf.length) break;
          const end = buf.indexOf(0, nameOff);
          const dll = buf.toString('latin1', nameOff,
            end === -1 ? nameOff + 64 : Math.min(end, nameOff + 128));
          if (dll) result.imports.push(dll);
        }
      }
    } else result.indicators.push('MZ header without a valid PE signature');
  } else if (buf.length >= 64 && buf[0] === 0x7f &&
      buf.toString('latin1', 1, 4) === 'ELF') {
    result.format = 'ELF';
    const bits = buf[4] === 2 ? 64 : 32;
    const le = buf[5] !== 2;
    const rd16 = (o: number) => le ? buf.readUInt16LE(o) : buf.readUInt16BE(o);
    const rd32 = (o: number) => le ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
    const rd64 = (o: number) => Number(le ? buf.readBigUInt64LE(o)
      : buf.readBigUInt64BE(o));
    result.elf = { bits, endian: le ? 'little' : 'big',
      type: rd16(16), machine: rd16(18) };
    const shOff = bits === 64 ? rd64(40) : rd32(32);
    const shSize = rd16(bits === 64 ? 58 : 46);
    const shCount = Math.min(rd16(bits === 64 ? 60 : 48), 256);
    const shStrIdx = rd16(bits === 64 ? 62 : 50);
    const headers: any[] = [];
    for (let i = 0; i < shCount; i++) {
      const o = shOff + i * shSize;
      if (o + shSize > buf.length) break;
      headers.push(bits === 64
        ? { nameOff: rd32(o), type: rd32(o + 4), flags: rd64(o + 8),
            offset: rd64(o + 24), size: rd64(o + 32) }
        : { nameOff: rd32(o), type: rd32(o + 4), flags: rd32(o + 8),
            offset: rd32(o + 16), size: rd32(o + 20) });
    }
    const strTab = headers[shStrIdx];
    for (const h of headers) {
      let secName = '';
      if (strTab && strTab.offset + h.nameOff < buf.length) {
        const start = strTab.offset + h.nameOff;
        const end = buf.indexOf(0, start);
        secName = buf.toString('latin1', start,
          end === -1 ? start + 64 : Math.min(end, start + 128));
      }
      const slice = buf.subarray(h.offset,
        Math.min(buf.length, h.offset + h.size));
      const sec = { name: secName, type: h.type, size: h.size,
        entropy: h.type === 8 ? 0 : entropy(slice),
        writable: !!(h.flags & 1), executable: !!(h.flags & 4) };
      result.sections.push(sec);
      if (sec.writable && sec.executable && h.size > 0)
        result.indicators.push(`RWX section ${secName || '(unnamed)'}`);
      if (sec.entropy > 7.2 && h.size > 1024)
        result.indicators.push(
          `high-entropy section ${secName} (${sec.entropy}) -- possibly packed/encrypted`);
    }
    if (!result.sections.some((s: any) => s.name === '.symtab'))
      result.indicators.push('no .symtab (stripped or packed)');
  }
  const interesting = result.strings.filter((s: string) =>
    /https?:\/\/|powershell|cmd\.exe|rundll32|regsvr32|CreateRemoteThread|VirtualAlloc|shellcode|mimikatz/i.test(s));
  if (interesting.length)
    result.indicators.push(
      `suspicious strings present (${interesting.length} matched)`);
  result.interestingStrings = interesting.slice(0, 50);
  return result;
}

// --- phase 53 depth helpers (shared with server/socDepth.ts) -----------------
export const getSocFlows = () => state.flows;
export const getSocIocs = () => state.iocs;
export const getSocEnrichments = () => state.enrichments;
export const getSocSigmaRules = () => state.sigmaRules;

export function ingestFlows(records: any[], instanceId: string,
  source: string): number {
  let added = 0;
  for (const raw of records.slice(0, 5000)) {
    const rec = normalizeFlow(raw, instanceId, source);
    if (rec) { state.flows.unshift(rec); added++; }
  }
  const mine = state.flows.filter((f) => f.instanceId === instanceId);
  if (mine.length > CAPS.flowsPerInstance)
    state.flows = state.flows.filter((f) => f.instanceId !== instanceId ||
      mine.indexOf(f) < CAPS.flowsPerInstance);
  return added;
}

/** Enrich + record bounded history (same record the /enrich route writes). */
export async function enrichIndicator(ctx: SocParityContext,
  provider: string, kind: string, value: string, action: string,
  instanceId: string): Promise<any> {
  const result = await enrich(ctx, provider, kind || 'ip', value, action);
  state.enrichments.unshift({ id: id('enrich'), instanceId, provider,
    kind, value: value.slice(0, 500), action, at: now(),
    configured: result.configured, ok: !!result.ok,
    summary: result.summary || null, error: result.error || null });
  const mine = state.enrichments.filter((e) => e.instanceId === instanceId);
  if (mine.length > CAPS.enrichmentsPerInstance)
    state.enrichments = state.enrichments.filter((e) =>
      e.instanceId !== instanceId ||
      mine.indexOf(e) < CAPS.enrichmentsPerInstance);
  return result;
}

// --- routes -------------------------------------------------------------------
export function registerSocParityRoutes(app: any, ctx: SocParityContext) {
  const scopedList = (req: any, list: any[]) =>
    list.filter((r) => ctx.inScope(req, r));
  const isAdmin = (req: any) => req.auth?.role === 'admin';
  const capCheck = (req: any, list: any[], cap: number, label: string) => {
    const instanceId = ctx.createInstanceId(req, req.body?.instanceId);
    const count = list.filter((r) => r.instanceId === instanceId).length;
    return count >= cap
      ? { instanceId, error: `${label} cap reached for this workspace (${cap}); delete old records first.` }
      : { instanceId, error: null };
  };

  app.get('/api/soc/status', (req: any, res: any) => {
    const providers = Object.keys(SOC_PROVIDERS).map((name) => {
      const c = providerConfig(ctx, name);
      return { provider: name, label: c.meta.label,
        configured: c.configured, kinds: c.meta.kinds, note: c.meta.note,
        ...(c.configured ? {} : { state: 'not-configured' }) };
    });
    const mine = (list: any[]) => scopedList(req, list).length;
    res.json({
      providers,
      capabilities: {
        enrichment: 'key-gated (VirusTotal/AbuseIPDB/urlscan/ANY.RUN)',
        ctiSync: 'key/instance-gated (MISP/OpenCTI)',
        sigmaImport: 'subset (equals/contains/startswith/endswith/re/cidr/lt/lte/gt/gte/exists/all, keywords, and/or/not, all/1 of them/<pattern>); unsupported parts reported',
        bloodhoundLite: 'AD graph import (SharpHound/BloodHound export) + attack-path/findings queries over the imported graph only',
        enrichmentMulti: 'fan-out to configured providers; verdict only from returned fields',
        flowAnalytics: 'Zeek conn.log ingest + conversations/talkers/beaconing over ingested flows',
        flow: 'NetFlow v5 binary + normalized JSON (v9/IPFIX/sFlow) ingest + search, bounded',
        serviceChecks: 'tcp/http/dns/icmp/snmpv2c-get with bounded samples',
        ipam: 'subnets + allocations with conflict validation',
        staticAnalysis: 'PE/ELF parse, entropy, imports, strings (Ghidra-lite; no execution/decompiler)',
        artifactCollection: 'agent job, bounded (Velociraptor-lite)',
        packetCapture: 'agent job via tcpdump when present (Wireshark-lite); honest not-available otherwise',
        memoryForensics: 'partial: agent persistence/process artifacts; full Volatility plugins not claimed',
        kernelEdr: 'partial: userland agent; no kernel driver claimed',
      },
      counts: { iocs: mine(state.iocs), observables: mine(state.observables),
        sigmaRules: mine(state.sigmaRules), flows: mine(state.flows),
        checks: mine(state.checks), subnets: mine(state.subnets),
        allocations: mine(state.allocations) },
    });
  });

  app.post('/api/soc/enrich', async (req: any, res: any) => {
    const provider = str(req.body?.provider, 30).toLowerCase();
    const kind = str(req.body?.kind || req.body?.type, 20).toLowerCase();
    const value = str(req.body?.value, 2000);
    const action = str(req.body?.action, 20).toLowerCase() === 'status'
      ? 'status' : 'lookup';
    if (!SOC_PROVIDERS[provider])
      return res.status(400).json({ error: `unknown provider; use one of ${Object.keys(SOC_PROVIDERS).join(', ')}` });
    if (!value) return res.status(400).json({ error: 'value is required' });
    if (action === 'lookup' && kind && INDICATOR_RE[kind] &&
        !INDICATOR_RE[kind].test(value) && kind !== 'url')
      return res.status(400).json({ error: `value is not a valid ${kind}` });
    if (kind === 'url' && action === 'lookup') {
      try { new URL(value); } catch {
        return res.status(400).json({ error: 'value is not a valid URL' });
      }
    }
    try {
      const result = await enrich(ctx, provider, kind || 'ip', value, action);
      const instanceId = ctx.createInstanceId(req, req.body?.instanceId);
      state.enrichments.unshift({ id: id('enrich'), instanceId, provider,
        kind, value: value.slice(0, 500), action, at: now(),
        configured: result.configured, ok: !!result.ok,
        summary: result.summary || null,
        error: result.error || null });
      const mine = state.enrichments
        .filter((e) => e.instanceId === instanceId);
      if (mine.length > CAPS.enrichmentsPerInstance)
        state.enrichments = state.enrichments.filter((e) =>
          e.instanceId !== instanceId ||
          mine.indexOf(e) < CAPS.enrichmentsPerInstance);
      ctx.audit(req, 'soc-enrich', `${provider} ${kind} ${value.slice(0, 120)}`);
      res.json(result);
    } catch (e: any) {
      res.status(502).json({ configured: true, provider,
        error: `provider request failed: ${String(e.message || e).slice(0, 300)}` });
    }
  });

  app.post('/api/soc/sync', async (req: any, res: any) => {
    const provider = str(req.body?.provider, 30).toLowerCase();
    if (!SOC_PROVIDERS[provider])
      return res.status(400).json({ error: 'unknown provider' });
    try {
      const instanceId = ctx.createInstanceId(req, req.body?.instanceId);
      const result = await syncProvider(ctx, provider, instanceId);
      ctx.audit(req, 'soc-sync', `${provider} fetched=${result.fetched ?? 0}`);
      res.json(result);
    } catch (e: any) {
      res.status(502).json({ configured: true, provider,
        error: `sync failed: ${String(e.message || e).slice(0, 300)}` });
    }
  });

  app.get('/api/soc/iocs', (req: any, res: any) => {
    const q = str(req.query?.q, 200).toLowerCase();
    let list = scopedList(req, state.iocs);
    if (q) list = list.filter((i) =>
      i.value.toLowerCase().includes(q) || i.type.includes(q));
    res.json({ iocs: list.slice(0, clampLimit(req.query?.limit, 200, 1000)),
      total: list.length });
  });

  // Case observables (TheHive-style) + analyzer hook.
  app.get('/api/soc/cases/:id/observables', (req: any, res: any) => {
    const found = ctx.getCases().find((c) => c.id === req.params.id &&
      ctx.inScope(req, c));
    if (!found) return res.status(404).json({ error: 'case not found' });
    res.json({ observables: state.observables.filter((o) =>
      o.caseId === found.id && o.instanceId === found.instanceId) });
  });
  app.post('/api/soc/cases/:id/observables', (req: any, res: any) => {
    const found = ctx.getCases().find((c) => c.id === req.params.id &&
      ctx.inScope(req, c));
    if (!found) return res.status(404).json({ error: 'case not found' });
    const type = str(req.body?.type, 30).toLowerCase();
    const value = str(req.body?.value, 1000);
    if (!['ip', 'domain', 'url', 'hash', 'file', 'email', 'other'].includes(type) || !value)
      return res.status(400).json({ error: 'type (ip|domain|url|hash|file|email|other) and value are required' });
    const { error } = capCheck(req, state.observables,
      CAPS.observablesPerInstance, 'observables');
    if (error) return res.status(409).json({ error });
    const rec = { id: id('obs'), caseId: found.id,
      instanceId: found.instanceId || 'default', type, value,
      tags: Array.isArray(req.body?.tags)
        ? req.body.tags.slice(0, 20).map((t: any) => str(t, 60)) : [],
      createdAt: now(), createdBy: req.auth?.email || '', analyses: [] };
    state.observables.unshift(rec);
    ctx.audit(req, 'soc-observable-add', `${found.id} ${type} ${value.slice(0, 120)}`);
    res.status(201).json(rec);
  });
  app.post('/api/soc/observables/:id/analyze', async (req: any, res: any) => {
    const obs = state.observables.find((o) => o.id === req.params.id &&
      ctx.inScope(req, o));
    if (!obs) return res.status(404).json({ error: 'observable not found' });
    const provider = str(req.body?.provider, 30).toLowerCase() ||
      (obs.type === 'ip' ? 'abuseipdb' : obs.type === 'url' ? 'urlscan'
        : 'virustotal');
    try {
      const result = await enrich(ctx, provider, obs.type, obs.value, 'lookup');
      obs.analyses = [...(obs.analyses || []),
        { at: now(), provider, configured: result.configured,
          ok: !!result.ok, summary: result.summary || null,
          error: result.error || null }].slice(-20);
      ctx.audit(req, 'soc-observable-analyze', `${obs.id} via ${provider}`);
      res.json({ observable: obs, result });
    } catch (e: any) {
      res.status(502).json({ error: String(e.message || e).slice(0, 300) });
    }
  });

  // Sigma import / list / evaluate.
  app.post('/api/soc/sigma/import', (req: any, res: any) => {
    const yamlText = String(req.body?.yaml || req.body?.rule || '');
    if (!yamlText.trim())
      return res.status(400).json({ error: 'yaml is required' });
    let parsed: any;
    try { parsed = parseSigma(yamlText); } catch (e: any) {
      return res.status(400).json({ error: e.message });
    }
    const { root, unsupported } = parsed;
    if (!root.title || !root.detection)
      return res.status(400).json({ error: 'Sigma rule needs title and detection' });
    const selections = sigmaSelections(root.detection, unsupported);
    if (!Object.keys(selections).length)
      return res.status(400).json({ error: 'no supported selections in detection', unsupported });
    const { instanceId, error } = capCheck(req, state.sigmaRules,
      CAPS.sigmaPerInstance, 'sigma rules');
    if (error) return res.status(409).json({ error });
    const rec = { id: id('sigma'), instanceId,
      title: str(root.title, 300), sigmaId: str(root.id, 100) || null,
      description: str(root.description, 1000),
      level: str(root.level, 30) || 'medium',
      logsource: root.logsource || null, selections,
      tags: Array.isArray(root.tags)
        ? root.tags.slice(0, 50).map((t: any) => str(t, 100)) : [],
      timeframe: str(root.detection.timeframe, 20) || null,
      condition: str(root.detection.condition, 200) || 'all of them',
      unsupported, importedAt: now(), importedBy: req.auth?.email || '' };
    state.sigmaRules.unshift(rec);
    ctx.audit(req, 'soc-sigma-import', rec.title);
    res.status(201).json(rec);
  });
  app.get('/api/soc/sigma/rules', (req: any, res: any) => {
    const list = scopedList(req, state.sigmaRules);
    res.json({ rules: list.slice(0, clampLimit(req.query?.limit, 200, 500)),
      total: list.length });
  });
  app.post('/api/soc/sigma/evaluate', (req: any, res: any) => {
    // Phase 53: single event {event} or batch {events:[...]} (<=500).
    const events = Array.isArray(req.body?.events)
      ? req.body.events.slice(0, 500)
      : req.body?.event ? [req.body.event] : null;
    if (!events || !events.length ||
        events.some((e: any) => !e || typeof e !== 'object'))
      return res.status(400).json({ error: 'event object or events[] is required' });
    const rules = scopedList(req, state.sigmaRules);
    const perEvent = events.map((event: any, index: number) => {
      const results = rules.map((rule) => ({
        ruleId: rule.id, title: rule.title, level: rule.level,
        ...evaluateSigma(rule, event),
      }));
      return { index, matched: results.filter((r) => r.matched), results };
    });
    if (Array.isArray(req.body?.events))
      return res.json({ events: perEvent,
        matchedEvents: perEvent.filter((e) => e.matched.length).length,
        totalEvents: perEvent.length, rulesEvaluated: rules.length });
    res.json({ matched: perEvent[0].matched, results: perEvent[0].results });
  });

  // Flow ingest + search.
  app.post('/api/soc/flow/ingest', (req: any, res: any) => {
    const records = Array.isArray(req.body?.records) ? req.body.records : null;
    if (!records) return res.status(400).json({ error: 'records[] is required' });
    const instanceId = ctx.createInstanceId(req, req.body?.instanceId);
    const source = str(req.body?.source, 60) || 'json';
    let added = 0;
    for (const raw of records.slice(0, 1000)) {
      const rec = normalizeFlow(raw, instanceId, source);
      if (rec) { state.flows.unshift(rec); added++; }
    }
    const mine = state.flows.filter((f) => f.instanceId === instanceId);
    if (mine.length > CAPS.flowsPerInstance)
      state.flows = state.flows.filter((f) => f.instanceId !== instanceId ||
        mine.indexOf(f) < CAPS.flowsPerInstance);
    res.status(201).json({ added, rejected: records.length - added,
      total: Math.min(mine.length, CAPS.flowsPerInstance) });
  });
  app.post('/api/soc/flow/netflow5', (req: any, res: any) => {
    const buf = decodeBase64Capped(String(req.body?.packetBase64 || ''),
      256 * 1024);
    if (!buf) return res.status(400).json({ error: 'packetBase64 (<=256KiB) is required' });
    let records: any[];
    try { records = parseNetflowV5(buf); } catch (e: any) {
      return res.status(400).json({ error: e.message });
    }
    const instanceId = ctx.createInstanceId(req, req.body?.instanceId);
    let added = 0;
    for (const raw of records) {
      const rec = normalizeFlow(raw, instanceId, 'netflow-v5');
      if (rec) { state.flows.unshift(rec); added++; }
    }
    res.status(201).json({ added, parsed: records.length });
  });
  app.get('/api/soc/flow/search', (req: any, res: any) => {
    let list = scopedList(req, state.flows);
    const { src, dst, port, q } = req.query || {};
    if (src) list = list.filter((f) => f.srcIp === src);
    if (dst) list = list.filter((f) => f.dstIp === dst);
    if (port) list = list.filter((f) =>
      f.srcPort === Number(port) || f.dstPort === Number(port));
    if (q) list = list.filter((f) =>
      JSON.stringify(f).toLowerCase().includes(String(q).toLowerCase()));
    const topTalkers = [...list].sort((a, b) => b.bytes - a.bytes)
      .slice(0, 10).map((f) => ({ srcIp: f.srcIp, dstIp: f.dstIp,
        dstPort: f.dstPort, bytes: f.bytes, packets: f.packets }));
    res.json({ flows: list.slice(0, clampLimit(req.query?.limit, 200, 1000)),
      total: list.length, topTalkers });
  });

  // Service checks (admin-managed; viewer read-only via middleware).
  app.get('/api/soc/checks', (req: any, res: any) => {
    const list = scopedList(req, state.checks).map((c) => ({
      ...c, community: c.community ? '••••' : undefined }));
    res.json({ checks: list, total: list.length });
  });
  app.post('/api/soc/checks', (req: any, res: any) => {
    if (!isAdmin(req))
      return res.status(403).json({ error: 'admin role required to manage service checks' });
    const type = str(req.body?.type, 20).toLowerCase();
    if (!['tcp', 'http', 'dns', 'icmp', 'snmp'].includes(type))
      return res.status(400).json({ error: 'type must be tcp|http|dns|icmp|snmp' });
    const host = str(req.body?.host, 253);
    const url = str(req.body?.url, 1000);
    if (type === 'http') {
      try { new URL(url); } catch {
        return res.status(400).json({ error: 'valid url is required for http checks' });
      }
    } else if (!host || /[\s;|&$`]/.test(host))
      return res.status(400).json({ error: 'valid host is required' });
    if (host === '169.254.169.254')
      return res.status(400).json({ error: 'cloud metadata address is not a check target' });
    const { instanceId, error } = capCheck(req, state.checks,
      CAPS.checksPerInstance, 'service checks');
    if (error) return res.status(409).json({ error });
    const rec = { id: id('check'), instanceId,
      name: str(req.body?.name, 200) || `${type} ${host || url}`,
      type, host, url,
      port: Math.min(65535, Math.max(1, Number(req.body?.port) || 0)) || null,
      expectStatus: Number(req.body?.expectStatus) || null,
      oid: str(req.body?.oid, 100) || null,
      community: type === 'snmp' ? str(req.body?.community, 100) || 'public' : null,
      timeoutMs: Math.min(10000, Math.max(200, Number(req.body?.timeoutMs) || 3000)),
      status: 'unknown', samples: [], lastResult: null, createdAt: now() };
    if ((type === 'tcp' || type === 'snmp') && !rec.port)
      return res.status(400).json({ error: 'port is required for tcp/snmp checks' });
    state.checks.unshift(rec);
    ctx.audit(req, 'soc-check-create', `${type} ${host || url}`);
    res.status(201).json({ ...rec, community: rec.community ? '••••' : null });
  });
  app.post('/api/soc/checks/:id/run', async (req: any, res: any) => {
    if (!isAdmin(req))
      return res.status(403).json({ error: 'admin role required to run service checks' });
    const check = state.checks.find((c) => c.id === req.params.id &&
      ctx.inScope(req, c));
    if (!check) return res.status(404).json({ error: 'check not found' });
    const sample = await runCheck(check);
    ctx.audit(req, 'soc-check-run', `${check.id} ${sample.ok ? 'up' : 'down'}`);
    res.json({ check: { ...check,
      community: check.community ? '••••' : null }, sample });
  });
  app.delete('/api/soc/checks/:id', (req: any, res: any) => {
    if (!isAdmin(req))
      return res.status(403).json({ error: 'admin role required' });
    const idx = state.checks.findIndex((c) => c.id === req.params.id &&
      ctx.inScope(req, c));
    if (idx < 0) return res.status(404).json({ error: 'check not found' });
    state.checks.splice(idx, 1);
    res.json({ deleted: true });
  });

  // IPAM.
  app.get('/api/soc/ipam/subnets', (req: any, res: any) => {
    const list = scopedList(req, state.subnets).map((s) => ({ ...s,
      allocated: state.allocations.filter((a) =>
        a.subnetId === s.id).length }));
    res.json({ subnets: list, total: list.length });
  });
  app.post('/api/soc/ipam/subnets', (req: any, res: any) => {
    const cidr = str(req.body?.cidr, 50);
    const parsed = parseCidr(cidr);
    if (!parsed) return res.status(400).json({ error: 'valid IPv4 CIDR is required (e.g. 10.0.0.0/24)' });
    const { instanceId, error } = capCheck(req, state.subnets,
      CAPS.subnetsPerInstance, 'subnets');
    if (error) return res.status(409).json({ error });
    const overlap = state.subnets.find((s) => s.instanceId === instanceId &&
      parsed.network <= s.broadcast && s.network <= parsed.broadcast);
    if (overlap)
      return res.status(409).json({ error: `CIDR overlaps existing subnet ${overlap.cidr}` });
    const rec = { id: id('subnet'), instanceId, cidr,
      name: str(req.body?.name, 200), site: str(req.body?.site, 200),
      network: parsed.network, broadcast: parsed.broadcast,
      prefix: parsed.prefix, size: parsed.size, createdAt: now() };
    state.subnets.unshift(rec);
    ctx.audit(req, 'soc-ipam-subnet', cidr);
    res.status(201).json(rec);
  });
  app.get('/api/soc/ipam/allocations', (req: any, res: any) => {
    let list = scopedList(req, state.allocations);
    if (req.query?.subnetId)
      list = list.filter((a) => a.subnetId === req.query.subnetId);
    res.json({ allocations: list.slice(0,
      clampLimit(req.query?.limit, 500, 2000)), total: list.length });
  });
  app.post('/api/soc/ipam/allocations', (req: any, res: any) => {
    const subnet = state.subnets.find((s) => s.id === req.body?.subnetId &&
      ctx.inScope(req, s));
    if (!subnet) return res.status(404).json({ error: 'subnet not found' });
    const ip = str(req.body?.ip, 45);
    const ipInt = ipv4ToInt(ip);
    if (ipInt === null) return res.status(400).json({ error: 'valid IPv4 address is required' });
    if (ipInt < subnet.network || ipInt > subnet.broadcast)
      return res.status(400).json({ error: `${ip} is outside ${subnet.cidr}` });
    if (subnet.prefix < 31 && (ipInt === subnet.network ||
        ipInt === subnet.broadcast))
      return res.status(400).json({ error: `${ip} is the network/broadcast address of ${subnet.cidr}` });
    const clash = state.allocations.find((a) =>
      a.instanceId === subnet.instanceId && a.ip === ip);
    if (clash)
      return res.status(409).json({ error: `${ip} is already allocated (${clash.hostname || clash.id})` });
    const { error } = capCheck(req, state.allocations,
      CAPS.allocationsPerInstance, 'allocations');
    if (error) return res.status(409).json({ error });
    const rec = { id: id('alloc'), instanceId: subnet.instanceId,
      subnetId: subnet.id, ip, hostname: str(req.body?.hostname, 200),
      assetId: str(req.body?.assetId, 100) || null,
      status: ['active', 'reserved', 'dhcp'].includes(req.body?.status)
        ? req.body.status : 'active',
      description: str(req.body?.description, 500), createdAt: now() };
    state.allocations.unshift(rec);
    ctx.audit(req, 'soc-ipam-alloc', `${ip} in ${subnet.cidr}`);
    res.status(201).json(rec);
  });
  app.delete('/api/soc/ipam/allocations/:id', (req: any, res: any) => {
    const idx = state.allocations.findIndex((a) =>
      a.id === req.params.id && ctx.inScope(req, a));
    if (idx < 0) return res.status(404).json({ error: 'allocation not found' });
    state.allocations.splice(idx, 1);
    res.json({ deleted: true });
  });

  // Static file analysis.
  app.post('/api/soc/analyze/file', (req: any, res: any) => {
    const buf = decodeBase64Capped(String(req.body?.contentBase64 || ''),
      2 * 1024 * 1024);
    if (!buf || !buf.length)
      return res.status(400).json({ error: 'contentBase64 (<=2MiB) is required' });
    const result = analyzeFile(str(req.body?.name, 200) || 'sample', buf);
    ctx.audit(req, 'soc-analyze-file',
      `${result.name} ${result.format} ${result.sha256.slice(0, 16)}`);
    res.json(result);
  });

  // Agent DFIR jobs.
  const queueAgentJob = (req: any, res: any, type: string, params: any) => {
    if (!isAdmin(req))
      return res.status(403).json({ error: 'admin role required for agent DFIR jobs' });
    const agent = ctx.getAgents().find((a) =>
      (a.id === req.params.id || a.name === req.params.id) &&
      ctx.inScope(req, a));
    if (!agent) return res.status(404).json({ error: 'agent not found' });
    const cmd = ctx.queueCommand(agent, type, params, req.auth?.email || '');
    ctx.audit(req, `soc-${type}`, `agent ${agent.id}`);
    res.status(202).json({ queued: true, commandId: cmd?.id || null,
      agentId: agent.id, type,
      note: 'Result arrives via the agent command channel; poll the agent command results.' });
  };
  app.post('/api/soc/agents/:id/artifact-collect', (req: any, res: any) => {
    const paths = Array.isArray(req.body?.paths)
      ? req.body.paths.slice(0, 50).map((p: any) => str(p, 500)).filter(Boolean)
      : [];
    queueAgentJob(req, res, 'artifact_collect', {
      paths,
      includeContent: req.body?.includeContent === true,
      maxBytesPerFile: Math.min(262144,
        Math.max(0, Number(req.body?.maxBytesPerFile) || 65536)),
    });
  });
  app.post('/api/soc/agents/:id/packet-capture', (req: any, res: any) => {
    queueAgentJob(req, res, 'packet_capture', {
      iface: str(req.body?.iface, 64),
      filter: str(req.body?.filter, 200),
      seconds: Math.min(60, Math.max(1, Number(req.body?.seconds) || 10)),
      maxPackets: Math.min(10000,
        Math.max(1, Number(req.body?.maxPackets) || 1000)),
    });
  });
}
