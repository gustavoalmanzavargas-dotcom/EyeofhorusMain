import { safeRegExp } from '../security';
import { matchSecurityException, recordExceptionSuppression } from '../securityExceptions';
// SIEM pipeline engine: parsing, HSC normalization, decoders, CDB lookups,
// suppression/exceptions, MITRE inference, rule matching and SOC analytics.
// Pure functions over plain records so server.ts stays a thin wiring layer
// and every result is derived from data that was actually ingested.
import crypto from 'crypto';

export const uid = (p: string) => `${p}-${crypto.randomUUID()}`;
export const nowIso = () => new Date().toISOString();
export const levelToSeverity = (level: number) =>
  level >= 12 ? 'CRITICAL' : level >= 10 ? 'HIGH' : level >= 7 ? 'MEDIUM' : 'LOW';
export const severityToLevel = (sev: string) =>
  ({ CRITICAL: 14, HIGH: 11, MEDIUM: 8, LOW: 4 } as any)[String(sev || '').toUpperCase()] ?? 0;

const MITRE_MAP: Array<[RegExp, string, string]> = [
  [/failed (password|login|logon)|authentication[_ ]?fail|invalid user|brute.?force|password spray/i, 'Credential Access', 'T1110'],
  [/successful (password|login|logon)|accepted password|session opened|logon success/i, 'Initial Access', 'T1078'],
  [/powershell.*(-enc|encodedcommand|frombase64)|mimikatz|credential dump|lsass/i, 'Credential Access', 'T1003'],
  [/ransom|encrypt(ed|ion).*files|\.locked\b|shadow copy.*delet|vssadmin.*delete/i, 'Impact', 'T1486'],
  [/phish|malicious (attachment|link)|macro.*(download|execute)/i, 'Initial Access', 'T1566'],
  [/port scan|nmap|recon|enumeration|whoami|net user|nltest/i, 'Discovery', 'T1046'],
  [/lateral|psexec|wmic.*process call|pass.the.hash|smb.*admin\$/i, 'Lateral Movement', 'T1021'],
  [/persistence|run key|scheduled task.*creat|service.*creat|startup folder|crontab/i, 'Persistence', 'T1053'],
  [/privilege|sudo|runas|uac bypass|token impersonat|setuid/i, 'Privilege Escalation', 'T1068'],
  [/exfil|data.*(upload|transfer).*external|dns tunnel/i, 'Exfiltration', 'T1048'],
  [/c2|command.and.control|beacon|reverse shell/i, 'Command and Control', 'T1071'],
  [/malware|virus|trojan|backdoor|quarantine/i, 'Execution', 'T1204'],
  [/sql injection|xss|cross.site|path traversal|exploit/i, 'Initial Access', 'T1190'],
  [/firewall.*(drop|deny|block)|connection (denied|blocked|refused)/i, 'Defense Evasion', 'T1562'],
  [/file (deleted|modified|changed)|fim|integrity/i, 'Impact', 'T1565'],
  [/kerberoast|4769.*(0x17|rc4)/i, 'Credential Access', 'T1558.003'],
  [/dcsync|4662.*replicat/i, 'Credential Access', 'T1003.006'],
  [/audit log (was )?cleared|eventid[=:\s]+1102\b|wevtutil.*clear/i, 'Defense Evasion', 'T1070.001'],
  [/authorized_keys/i, 'Persistence', 'T1098.004'],
  [/account (was )?created|eventid[=:\s]+4720\b/i, 'Persistence', 'T1136'],
  [/added to.*(domain admins|administrators)|eventid[=:\s]+(4728|4732|4756)\b/i, 'Privilege Escalation', 'T1098'],
  [/certutil.*urlcache|bitsadmin.*transfer|downloadstring/i, 'Command and Control', 'T1105'],
  [/consent to application|oauth.*consent grant/i, 'Persistence', 'T1528'],
  [/inboxrule.*forward|forwardingsmtpaddress/i, 'Collection', 'T1114.003'],
  [/impossible travel/i, 'Initial Access', 'T1078'],
  [/threat intel|ioc match|known malicious/i, 'Command and Control', 'T1071'],
  [/mfa.*(push|prompt).*(sent|requested)|push bombing/i, 'Credential Access', 'T1621'],
  [/golden ticket|silver ticket/i, 'Credential Access', 'T1558.001'],
  [/pass.the.(hash|ticket)/i, 'Lateral Movement', 'T1550.002'],
  [/webshell|web shell/i, 'Persistence', 'T1505.003'],
  [/xmrig|stratum\+tcp|cryptomining/i, 'Impact', 'T1496'],
  [/rclone|exfil.*(dropbox|google drive|mega)/i, 'Exfiltration', 'T1567.002'],
  [/keylog/i, 'Collection', 'T1056.001'],
  [/docker\.sock|container escape|nsenter/i, 'Privilege Escalation', 'T1611'],
  [/kubectl get secret/i, 'Credential Access', 'T1552.007'],
  [/ssh\s+.*(-L|-R|-D)\s|ngrok|chisel/i, 'Command and Control', 'T1572'],
];
export function inferMitre(text: string): { tactic: string; technique: string } {
  for (const [re, tactic, technique] of MITRE_MAP) if (re.test(text || '')) return { tactic, technique };
  return { tactic: '', technique: '' };
}

export function parseSyslog(line: string): any {
  const raw = String(line || '').trim();
  let rest = raw, priority: number | null = null;
  const pri = /^<(\d{1,3})>/.exec(rest);
  if (pri) { priority = Number(pri[1]); rest = rest.slice(pri[0].length); }
  // RFC5424: version timestamp host app pid msgid structured msg
  const rfc5424 = /^1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\[.*?\]|-)\s?(.*)$/.exec(rest);
  if (rfc5424) {
    // Phase 59: an explicit structured-data event id is the only
    // syslog dedupe key (MSGID is a message type, not unique, and
    // identical RFC3164 lines are real repeated events that must
    // still count toward correlation thresholds).
    const sdId = /\beventId="([^"]{1,200})"/.exec(rfc5424[6] || '');
    return { raw, priority, timestamp: rfc5424[1], host: rfc5424[2], app: rfc5424[3],
      message: rfc5424[7] || raw, sourceEventId: sdId ? sdId[1] : null };
  }
  // RFC3164: Mmm dd hh:mm:ss host app[pid]: msg
  const rfc3164 = /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\[]+)(?:\[\d+\])?:\s?(.*)$/.exec(rest);
  if (rfc3164) {
    // Phase 58: RFC3164 carries no year. Returning the bare
    // "Jan  1 00:00:00" made normalizeEvent stamp the event months
    // in the past, so threshold-correlation windows (and search
    // timelines) silently excluded real syslog events. Resolve to
    // the current year, stepping back a year when that lands more
    // than a day in the future (Dec 31 log read on Jan 1).
    const parsed = new Date(`${rfc3164[1]} ${new Date().getFullYear()}`);
    if (!isNaN(parsed.getTime()) && parsed.getTime() > Date.now() + 86400e3)
      parsed.setFullYear(parsed.getFullYear() - 1);
    return { raw, priority,
      timestamp: isNaN(parsed.getTime()) ? rfc3164[1] : parsed.toISOString(),
      host: rfc3164[2], app: rfc3164[3].trim(), message: rfc3164[4] || raw };
  }
  // ISO timestamp prefix
  const iso = /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+(.*)$/.exec(rest);
  if (iso) return { raw, priority, timestamp: iso[1], host: iso[2], app: '', message: iso[3] };
  return { raw, priority, host: '', app: '', message: rest };
}

/** Parse a Wazuh alert JSON (manager alert format) or fall back to fields. */
export function parseWazuh(body: any): any {
  let doc = body;
  if (typeof body?.rawLog === 'string') {
    try { doc = JSON.parse(body.rawLog); } catch { doc = body; }
  }
  if (doc && (doc.rule || doc.agent || doc.full_log)) {
    const d = doc.data || {};
    return {
      message: doc.full_log || doc.rule?.description || body.rawLog || '',
      description: doc.rule?.description || '',
      level: Number(doc.rule?.level) || 0,
      ruleId: String(doc.rule?.id || ''),
      rule: doc.rule?.description || '',
      groups: doc.rule?.groups || [],
      agentName: doc.agent?.name || body.agentName || '',
      agentId: String(doc.agent?.id || body.agentId || ''),
      host: doc.agent?.name || doc.location || '',
      user: d.dstuser || d.srcuser || d.user || '',
      srcip: d.srcip || d.src_ip || '',
      dstip: d.dstip || '',
      technique: doc.rule?.mitre?.id?.[0] || '',
      tactic: doc.rule?.mitre?.tactic?.[0] || '',
      timestamp: doc.timestamp || '',
      decoder: doc.decoder?.name || '',
      raw: doc,
    };
  }
  return { ...body, message: body?.rawLog || body?.message || body?.description || '' };
}

function extractFields(text: string): any {
  const out: any = {};
  const ips = String(text || '').match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
  if (ips[0]) out.srcip = ips[0];
  if (ips[1]) out.dstip = ips[1];
  const user = /for (?:invalid user )?(\S+) from/i.exec(text) || /\buser(?:name)?[=:\s]+([A-Za-z0-9._\\-]+)/i.exec(text);
  if (user) out.user = user[1];
  const port = /\bport (\d{1,5})\b/i.exec(text);
  if (port) out.srcport = Number(port[1]);
  const hash = /\b[a-f0-9]{64}\b/i.exec(text) || /\b[a-f0-9]{32}\b/i.exec(text);
  if (hash) out.hash = hash[0].toLowerCase();
  return out;
}

function inferCategory(text: string, given?: string): string {
  if (given) return given;
  if (/failed (password|login|logon)|accepted password|authentication|logon|sudo|session opened/i.test(text)) return 'authentication';
  if (/dns|query.*domain/i.test(text)) return 'dns';
  if (/process|powershell|cmd\.exe|exec|command/i.test(text)) return 'process';
  if (/file|fim|integrity|quarantine/i.test(text)) return 'file';
  if (/firewall|connection|network|port scan|blocked ip/i.test(text)) return 'network';
  if (/cloud|aws|azure|gcp/i.test(text)) return 'cloud';
  return 'alert';
}

/** Normalize any ingested record into an HSC event. Only reported/extracted
 *  values are populated; nothing is invented. */
export function normalizeEvent(input: any, opts: { source: string; instanceId: string; remoteIp?: string }): any {
  const message = String(input.message || input.description || input.rawLog || input.raw || '');
  const extracted = extractFields(message);
  // Phase 65: a nested HSC record (the AI log parser's output shape:
  // event/host/user/process/source/destination/threat) must keep the
  // fields it actually carries. Before this, event.severity,
  // host.os/ip, user.domain, source.port and threat.* were silently
  // dropped, so an ingested parsed record landed at level 0 with
  // half its evidence missing.
  const nestedSeverity = input.event?.severity;
  const level = Math.max(0, Math.min(15, Number(
    input.level ?? input.severityLevel ??
    (typeof nestedSeverity === 'number' ? nestedSeverity
      : severityToLevel(nestedSeverity ?? input.severity))) || 0));
  const inferred = inferMitre(`${message} ${input.rule || ''}`);
  const tsRaw = input.timestamp || input.time || input.event?.time;
  const ts = tsRaw && !isNaN(Date.parse(String(tsRaw).replace(' ', 'T')))
    ? new Date(String(tsRaw).replace(' ', 'T')).toISOString() : nowIso();
  const hostName = input.host?.name || input.host || input.agentName || input.hostname || '';
  const userName = input.user?.name || input.user || extracted.user || '';
  const srcip = input.srcip || input.source_ip || input.source?.ip || input.sourceIp || extracted.srcip || opts.remoteIp || '';
  const category = inferCategory(message, input.category || input.event?.category);
  const outcome = input.outcome || input.event?.outcome ||
    (/fail|denied|invalid|blocked|refused/i.test(message) ? 'failure'
      : /success|accepted|allowed/i.test(message) ? 'success' : 'unknown');
  const id = uid('hsc');
  // Phase 59: explicit producer id for ingest idempotency. Only a
  // bounded string/number the producer actually sent counts; the
  // internal hsc id is never reused as a dedupe key.
  const rawSourceId = input.sourceEventId ?? input.event_id ??
    input.idempotencyKey ?? input.event?.id;
  const sourceEventId = (typeof rawSourceId === 'string' &&
      rawSourceId.trim() && rawSourceId.length <= 200)
    ? rawSourceId.trim()
    : (typeof rawSourceId === 'number' && Number.isFinite(rawSourceId))
      ? String(rawSourceId) : null;
  return {
    id, sourceEventId, timestamp: ts, instanceId: opts.instanceId, ingestionSource: opts.source,
    message, raw: typeof input.raw === 'string' ? input.raw : message,
    level, ruleId: String(input.ruleId || ''), rule: input.rule || input.ruleDescription || '',
    agentId: String(input.agentId || ''), agentName: input.agentName || hostName,
    suppressed: false, decoderMatched: null as string | null, cdbMatches: [] as string[],
    event: {
      id, time: ts, category, action: input.action || input.event?.action || message.slice(0, 120),
      outcome, dataset: input.dataset || input.event?.dataset || `${opts.source}.events`, severity: level,
    },
    organization: { id: opts.instanceId },
    host: hostName ? { id: String(input.agentId || input.host?.id || hostName), name: hostName, os: input.os || input.host?.os || '', ip: input.hostIp || input.host?.ip || input.ip || '' } : undefined,
    user: userName ? { name: userName, domain: input.domain || input.user?.domain || '' } : undefined,
    process: input.process?.name || input.processName
      ? { name: input.process?.name || input.processName, command_line: input.commandLine || input.process?.command_line || '',
          pid: Number(input.process?.pid) || undefined } : undefined,
    file: input.file?.path || input.filePath || input.file?.hash || input.hash || extracted.hash
      ? { name: input.file?.name || '', path: input.file?.path || input.filePath || '', hash: input.file?.hash || input.hash || extracted.hash || '' } : undefined,
    source_ip: srcip,
    source: srcip ? { ip: srcip, port: Number(input.srcport || input.source?.port || extracted.srcport) || undefined } : undefined,
    destination: (input.dstip || input.destination_ip || input.destination?.ip || extracted.dstip || input.destination?.domain || input.domainName)
      ? { ip: input.dstip || input.destination_ip || input.destination?.ip || extracted.dstip || '',
          port: Number(input.dstport || input.destination?.port) || undefined,
          domain: input.domainName || input.destination?.domain || '' } : undefined,
    dns: input.dnsQuestion ? { question: input.dnsQuestion } : undefined,
    threat: {
      indicator: input.indicator || input.threat?.indicator || extracted.hash || srcip || '',
      technique: input.technique || input.threat?.technique || inferred.technique,
      tactic: input.tactic || input.threat?.tactic || inferred.tactic,
    },
    risk: { score: Math.min(100, level * 7), severity: levelToSeverity(level) },
    fields: { ...(input.fields || {}), ...(input.data || {}) },
    rawJson: JSON.stringify(input).slice(0, 8000),
  };
}

export function getField(event: any, field: string): any {
  if (!field) return undefined;
  const aliases: Record<string, string> = {
    user: 'user.name', host: 'host.name', hostname: 'host.name', agent: 'agentName',
    srcip: 'source_ip', source_ip: 'source_ip', ip: 'source_ip', process: 'process.name',
    hash: 'file.hash', domain: 'destination.domain', category: 'event.category',
    action: 'event.action', outcome: 'event.outcome', dataset: 'event.dataset',
    technique: 'threat.technique', tactic: 'threat.tactic', severity: 'risk.severity',
  };
  const path = aliases[field] || field;
  let cur: any = event;
  for (const p of path.split('.')) { if (cur == null) return undefined; cur = cur[p]; }
  if (cur === undefined && event.fields) cur = event.fields[field];
  return cur;
}

/** Apply operator decoders: {pattern (regex w/ named groups), prematch,
 *  extract:{field:regex}, category}. Returns matched decoder name or null. */
export function applyDecoders(event: any, decoders: any[]): string | null {
  for (const dec of decoders || []) {
    if (dec.status && /disabled|inactive/i.test(dec.status)) continue;
    const text = event.message || '';
    try {
      if (dec.prematch && !text.toLowerCase().includes(String(dec.prematch).toLowerCase())) continue;
      let matched = false;
      if (dec.pattern) {
        const m = safeRegExp(dec.pattern)?.exec(String(text).slice(0, 20000));
        if (!m) continue;
        matched = true;
        if (m.groups) for (const [k, v] of Object.entries(m.groups)) if (v) setField(event, k, v);
      }
      if (dec.extract && typeof dec.extract === 'object') {
        for (const [field, pattern] of Object.entries(dec.extract)) {
          const m = safeRegExp(String(pattern))?.exec(String(text).slice(0, 20000));
          if (m) { matched = true; setField(event, field, m[1] ?? m[0]); }
        }
      }
      if (!dec.pattern && !dec.extract && dec.prematch) matched = true;
      if (matched) {
        event.decoderMatched = dec.name || dec.id;
        if (dec.category) event.event.category = dec.category;
        return event.decoderMatched;
      }
    } catch { /* invalid operator regex: decoder simply does not match */ }
  }
  return null;
}
function setField(event: any, field: string, value: any) {
  event.fields = event.fields || {};
  event.fields[field] = value;
  if (field === 'user' || field === 'username') event.user = { ...(event.user || {}), name: value };
  if (field === 'srcip' || field === 'source_ip') { event.source_ip = value; event.source = { ip: value }; }
  if (field === 'host' || field === 'hostname') event.host = { ...(event.host || { id: value, os: '', ip: '' }), name: value };
  if (field === 'process') event.process = { name: value };
  if (field === 'dstip' || field === 'destination_ip')
    event.destination = { ...(event.destination || {}), ip: value };
  if (field === 'domain')
    event.destination = { ...(event.destination || {}), domain: value };
  if (field === 'hash')
    event.file = { ...(event.file || { name: '', path: '' }), hash: String(value).toLowerCase() };
  if (field === 'srcport' && event.source) event.source.port = Number(value) || undefined;
  if (field === 'dstport' && event.destination) event.destination.port = Number(value) || undefined;
  if (field === 'command' || field === 'commandLine')
    event.process = { ...(event.process || { name: '' }), command_line: value };
}

export function cdbMatches(event: any, cdbLists: any[]): string[] {
  const candidates = [event.source_ip, event.destination?.ip, event.user?.name, event.host?.name,
    event.file?.hash, event.destination?.domain, event.threat?.indicator]
    .filter(Boolean).map((v: string) => String(v).toLowerCase());
  const hits: string[] = [];
  for (const list of cdbLists || []) {
    const entries = (list.entries || []).map((e: any) =>
      String(typeof e === 'string' ? e : e.key ?? e.value ?? '').toLowerCase());
    if (candidates.some((c) => entries.includes(c))) hits.push(list.name || list.id);
  }
  return hits;
}

function fieldValueMatches(event: any, field: string, value: string): boolean {
  const actual = getField(event, field);
  if (actual !== undefined && String(actual).toLowerCase() === String(value).toLowerCase()) return true;
  // Free-text fields (rule/message) match by containment.
  if (['rule', 'message', 'description'].includes(field))
    return String(event.message || event.rule || '').toLowerCase().includes(String(value).toLowerCase());
  return false;
}

export function suppressionReason(event: any, suppressionRules: any[], exceptions: any[], opts: { dryRun?: boolean } = {}): string | null {
  for (const s of suppressionRules || []) {
    if (s.active === false) continue;
    if (s.expiration && Date.parse(s.expiration) < Date.now()) continue;
    if (s.field && s.value && fieldValueMatches(event, s.field, s.value)) {
      // Phase 28 dry-run (DevTools simulation): report the match
      // without touching counters -- a simulation is not evidence.
      if (!opts.dryRun) {
        s.suppressedEventsCount = (s.suppressedEventsCount || 0) + 1;
        s.lastSuppressed = nowIso();
      }
      return `suppression:${s.name || s.id}`;
    }
  }
  // Security exceptions: only Active, in-window, approved records apply,
  // and every stated condition must match (see server/securityExceptions.ts).
  // Rule-scoped exceptions whose rule the event itself does not carry are
  // decided per-alert in the rule engine, not here.
  for (const e of exceptions || []) {
    if (matchSecurityException(event, e)) {
      if (!opts.dryRun) recordExceptionSuppression(e, event);
      event.exceptionId = e.id;
      event.exceptionTitle = e.title || '';
      return `exception:${e.title || e.id}`;
    }
  }
  return null;
}

/** Real match condition for a rule/detection record. Supports
 *  condition{field,operator,value}, matchField/matchOperator/matchValue,
 *  pattern/contains (message), category, minLevel, cdbList. A rule with no
 *  condition never matches (honest: nothing to evaluate). */
export function ruleMatches(rule: any, event: any): boolean {
  if (rule.enabled === false || /disabled/i.test(rule.status || '')) return false;
  const cond = rule.condition || (rule.matchField
    ? { field: rule.matchField, operator: rule.matchOperator || '==', value: rule.matchValue } : null);
  let hasCondition = false;
  if (cond?.field) {
    hasCondition = true;
    const actual = getField(event, cond.field);
    const expected = cond.value;
    const op = String(cond.operator || '==').toLowerCase();
    const ok =
      op === 'contains' ? String(actual ?? event.message ?? '').toLowerCase().includes(String(expected).toLowerCase())
      : op === 'regex' || op === 'matches' ? safeRegex(expected).test(String(actual ?? event.message ?? ''))
      : op === '!=' ? String(actual ?? '').toLowerCase() !== String(expected).toLowerCase()
      : op === '>=' ? Number(actual) >= Number(expected)
      : op === '>' ? Number(actual) > Number(expected)
      : op === '<=' ? Number(actual) <= Number(expected)
      : op === '<' ? Number(actual) < Number(expected)
      : op === 'in' ? String(expected).split(',').map((s: string) => s.trim().toLowerCase()).includes(String(actual ?? '').toLowerCase())
      : String(actual ?? '').toLowerCase() === String(expected).toLowerCase();
    if (!ok) return false;
  }
  if (rule.pattern) { hasCondition = true; if (!safeRegex(rule.pattern).test(event.message || '')) return false; }
  if (rule.contains) { hasCondition = true; if (!String(event.message || '').toLowerCase().includes(String(rule.contains).toLowerCase())) return false; }
  if (rule.category && rule.matchCategory !== false && cond?.field !== 'category' && rule.requireCategory) {
    hasCondition = true; if (event.event.category !== rule.category) return false;
  }
  if (rule.minLevel != null && rule.minLevel !== '') { hasCondition = true; if (event.level < Number(rule.minLevel)) return false; }
  if (rule.cdbList) { hasCondition = true; if (!(event.cdbMatches || []).includes(rule.cdbList)) return false; }
  return hasCondition;
}
function safeRegex(p: any): RegExp { return safeRegExp(String(p)) || /$^/; }

export function parseDurationMs(text: any, fallback = 0): number {
  const m = /(\d+(?:\.\d+)?)\s*(s|sec|m|min|h|hr|d|day)/i.exec(String(text || ''));
  if (!m) return fallback;
  const n = Number(m[1]);
  return n * ({ s: 1e3, sec: 1e3, m: 6e4, min: 6e4, h: 36e5, hr: 36e5, d: 864e5, day: 864e5 } as any)[m[2].toLowerCase()];
}

// --- SOC analytics derived from real alerts/events -------------------------
// --- Alert correlation (incident graph + attack-discovery stories) --------
// Real correlation over stored alerts, shared by both views so they can
// never disagree: two alerts link only when they share a concrete entity
// (host, user, source/destination IP, domain, file hash, IOC indicator or
// case) AND occur within the correlation window. A shared MITRE technique
// or a killchain-ordered tactic progression only strengthens an existing
// entity link; technique alone never creates one (too generic). Every edge
// carries its score and human-readable reasons so an analyst can audit why
// alerts were grouped. This is deterministic correlation, not ML/AI, and it
// does not attribute activity to any threat actor.
export const TACTIC_ORDER = [
  'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution',
  'Persistence', 'Privilege Escalation', 'Defense Evasion',
  'Credential Access', 'Discovery', 'Lateral Movement', 'Collection',
  'Command and Control', 'Exfiltration', 'Impact',
];
const ENTITY_WEIGHTS: Record<string, number> = {
  case: 50, hash: 40, ioc: 40, domain: 30, dstip: 30, user: 25,
  host: 20, srcip: 20, process: 5, technique: 5,
};
export interface CorrelationOptions {
  windowHours?: number; limit?: number; offset?: number; minLevel?: number;
  clusterLimit?: number; clusterOffset?: number; nodeLimit?: number;
}
/** Phase 8B scale: correlation considers the most recent 5,000 alerts by
 *  default (was 500) and up to 20,000 on request; `offset` pages into
 *  older alerts. Candidate pairs come from an entity index (one bucket
 *  per host/user/IP/domain/hash/IOC/case), chained consecutively in time
 *  inside each bucket, so work grows with alerts x entities-per-alert --
 *  never with alert pairs. Graph/story rendering is paginated separately
 *  (clusterLimit/nodeLimit) so a 5k-alert consideration set cannot
 *  produce an unbounded response. */
export const CORRELATION_DEFAULT_LIMIT = 5000;
export const CORRELATION_MAX_LIMIT = 20000;

export function alertTimeMs(a: any): number {
  for (const v of [a?.eventTimestamp, a?.createdAt, a?.timestamp, a?.lastSeen]) {
    if (!v) continue;
    const ms = Date.parse(String(v).includes('T') ? String(v) : `${String(v).replace(' ', 'T')}Z`);
    if (Number.isFinite(ms)) return ms;
  }
  return NaN;
}

/** Concrete entities an alert actually carries. Values are normalized for
 *  matching (case-insensitive); the display label keeps the stored value. */
export function alertEntities(a: any): Array<{ key: string; type: string; label: string }> {
  const out: Array<{ key: string; type: string; label: string }> = [];
  const seen = new Set<string>();
  const add = (type: string, value: any) => {
    const label = String(value ?? '').trim();
    if (!label) return;
    const key = `${type}:${label.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key); out.push({ key, type, label });
  };
  add('host', a.agentName || a.agent || a.host?.name || a.host);
  add('user', a.user?.name || a.user);
  add('srcip', a.srcip || a.source_ip || a.source?.ip);
  add('dstip', a.dstip || a.destination_ip || a.destination?.ip);
  add('domain', a.domain || a.destination?.domain);
  add('hash', a.hash || a.file?.hash);
  // Indicator defaults to the source IP / hash at ingest; only count it as
  // its own entity when it adds information beyond those fields.
  const ind = String(a.indicator || '').trim();
  if (ind && ind.toLowerCase() !== String(a.srcip || '').toLowerCase() &&
      ind.toLowerCase() !== String(a.hash || a.file?.hash || '').toLowerCase())
    add('ioc', ind);
  add('case', a.caseId);
  add('process', a.process?.name || a.processName);
  add('technique', a.technique);
  return out;
}

export function correlateAlerts(alerts: any[], opts: CorrelationOptions = {}) {
  const startedAt = performance.now();
  const windowHours = Math.min(720, Math.max(1, Number(opts.windowHours) || 24));
  const limit = Math.min(CORRELATION_MAX_LIMIT,
    Math.max(1, Number(opts.limit) || CORRELATION_DEFAULT_LIMIT));
  const offset = Math.max(0, Math.floor(Number(opts.offset) || 0));
  const minLevel = Number(opts.minLevel) || 0;
  const windowMs = windowHours * 3600e3;
  const eligible = (alerts || [])
    .filter((a) => a && a.id && (Number(a.level) || 0) >= minLevel)
    .map((a) => ({ a, t: alertTimeMs(a), entities: alertEntities(a) }))
    .sort((x, y) => (Number.isFinite(y.t) ? y.t : 0) - (Number.isFinite(x.t) ? x.t : 0));
  const considered = eligible.slice(offset, offset + limit);
  const byId = new Map(considered.map((c) => [c.a.id, c]));

  // Entity frequency drives a rarity factor: an entity present on most
  // alerts (e.g. one busy host) is weaker evidence than a rare hash.
  const freq = new Map<string, number>();
  for (const c of considered) for (const e of c.entities) freq.set(e.key, (freq.get(e.key) || 0) + 1);
  const rarity = (key: string) => {
    const f = freq.get(key) || 1;
    if (considered.length < 10 || f <= 2) return 1;
    return Math.max(0.35, Math.min(1, Math.log(considered.length / f + 1) / Math.log(considered.length / 2 + 1)));
  };

  // Candidate pairs: alerts sharing an entity, chained in time order so a
  // busy entity cannot produce a quadratic clique. Consecutive-in-time
  // links preserve the connected component and stay explainable.
  const pairShared = new Map<string, Map<string, { type: string; label: string }>>();
  const byEntity = new Map<string, typeof considered>();
  for (const c of considered) for (const e of c.entities) {
    if (e.type === 'technique' || e.type === 'process') continue; // boost-only
    (byEntity.get(e.key) || byEntity.set(e.key, []).get(e.key)!).push(c);
  }
  for (const [key, list] of byEntity) {
    // Buckets inherit the newest-first order of `considered`; index from
    // the end for oldest-first chaining without re-sorting each bucket.
    const label = list[list.length - 1].entities.find((e) => e.key === key)!;
    for (let i = list.length - 2; i >= 0; i--) {
      const x = list[i + 1], y = list[i];
      if (x.a.id === y.a.id) continue;
      if (Number.isFinite(x.t) && Number.isFinite(y.t) && Math.abs(y.t - x.t) > windowMs) continue;
      const pk = [x.a.id, y.a.id].sort().join('|');
      (pairShared.get(pk) || pairShared.set(pk, new Map()).get(pk)!).set(key, label);
    }
  }

  const edges: any[] = [];
  const parent = new Map<string, string>(considered.map((c) => [c.a.id, c.a.id]));
  const find = (id: string): string => {
    let r = id; while (parent.get(r) !== r) r = parent.get(r)!;
    while (parent.get(id) !== r) { const n = parent.get(id)!; parent.set(id, r); id = n; }
    return r;
  };
  for (const [pk, sharedMap] of pairShared) {
    const [idA, idB] = pk.split('|');
    const x = byId.get(idA)!, y = byId.get(idB)!;
    const shared = [...sharedMap.entries()].map(([key, e]) => ({ key, ...e }));
    let score = shared.reduce((s, e) => s + (ENTITY_WEIGHTS[e.type] || 10) * rarity(e.key), 0);
    const reasons = shared.map((e) => `shared ${e.type} "${e.label}"`);
    const techX = x.entities.find((e) => e.type === 'technique');
    const techY = y.entities.find((e) => e.type === 'technique');
    if (techX && techY && techX.key === techY.key) {
      score += ENTITY_WEIGHTS.technique; reasons.push(`same technique ${techX.label}`);
    }
    const [early, late] = (x.t || 0) <= (y.t || 0) ? [x, y] : [y, x];
    const ti = TACTIC_ORDER.indexOf(early.a.tactic || '');
    const tj = TACTIC_ORDER.indexOf(late.a.tactic || '');
    if (ti >= 0 && tj > ti) {
      score += 10;
      reasons.push(`tactic progression ${early.a.tactic} -> ${late.a.tactic}`);
    }
    const deltaMin = Number.isFinite(x.t) && Number.isFinite(y.t)
      ? Math.round(Math.abs(y.t - x.t) / 60000) : null;
    if (deltaMin !== null) reasons.push(`${deltaMin} min apart (window ${windowHours}h)`);
    score = Math.round(Math.min(100, score));
    if (score < 15) continue; // e.g. only a ubiquitous host: too weak alone
    edges.push({
      from: `alert:${early.a.id}`, to: `alert:${late.a.id}`,
      fromAlertId: early.a.id, toAlertId: late.a.id,
      relation: 'correlated', score, shared, reasons, timeDeltaMinutes: deltaMin,
    });
    parent.set(find(idA), find(idB));
  }
  edges.sort((a, b) => b.score - a.score);

  const groups = new Map<string, typeof considered>();
  for (const c of considered) {
    const r = find(c.a.id);
    (groups.get(r) || groups.set(r, []).get(r)!).push(c);
  }
  const edgesByRoot = new Map<string, any[]>();
  for (const e of edges) {
    const r = find(e.fromAlertId);
    (edgesByRoot.get(r) || edgesByRoot.set(r, []).get(r)!).push(e);
  }
  const clusters = [...groups.entries()]
    .filter(([, g]) => g.length >= 2)
    .map(([root, g]) => {
      const sorted = [...g].sort((x, y) => (x.t || 0) - (y.t || 0));
      const alertIds = sorted.map((c) => c.a.id);
      return {
        alerts: sorted.map((c) => c.a), alertIds,
        edges: edgesByRoot.get(root) || [],
        // Deterministic fingerprint of exact membership: identical
        // membership recomputes to the same value; the persisted
        // cluster registry (server.ts) keeps the ID stable when
        // membership grows/shrinks by overlap matching.
        fingerprint: `cluster-${crypto.createHash('sha256')
          .update([...alertIds].sort().join('|')).digest('hex').slice(0, 12)}`,
      };
    })
    .sort((a, b) => b.alerts.length - a.alerts.length ||
      a.fingerprint.localeCompare(b.fingerprint));
  return {
    windowHours, limit, offset, minLevel,
    totalAlerts: eligible.length, consideredAlerts: considered.length,
    truncated: offset + considered.length < eligible.length,
    nextOffset: offset + considered.length < eligible.length
      ? offset + considered.length : null,
    entityBuckets: byEntity.size, candidatePairs: pairShared.size,
    computeMs: Math.round((performance.now() - startedAt) * 10) / 10,
    clusters, edges,
    singletonAlerts: considered.length - clusters.reduce((n, c) => n + c.alerts.length, 0),
    method: 'deterministic correlation: shared host/user/IP/domain/hash/IOC/case within the time window; ' +
      'shared technique and tactic progression only strengthen an entity link; not ML, no actor attribution',
  };
}

export function incidentGraph(alerts: any[], opts: CorrelationOptions = {}) {
  const corr = correlateAlerts(alerts, opts);
  const inClusters = new Set(corr.clusters.flatMap((c) => c.alertIds));
  // Rendering is paginated independently of consideration: clusters are
  // returned largest-first in clusterLimit/clusterOffset pages (default
  // 50), and alert nodes are capped at nodeLimit (default 500) plus the
  // 25 most recent singletons, so uncorrelated alerts stay visible and
  // honestly labeled while a 5k-alert consideration set stays bounded.
  const clusterLimit = Math.min(500, Math.max(1, Number(opts.clusterLimit) || 50));
  const clusterOffset = Math.max(0, Math.floor(Number(opts.clusterOffset) || 0));
  const nodeLimit = Math.min(5000, Math.max(1, Number(opts.nodeLimit) || 500));
  const pageClusters = corr.clusters.slice(clusterOffset, clusterOffset + clusterLimit);
  const shown: any[] = [];
  const shownIds = new Set<string>();
  for (const c of pageClusters) {
    for (const a of c.alerts) {
      if (shown.length >= nodeLimit) break;
      if (!shownIds.has(a.id)) { shownIds.add(a.id); shown.push(a); }
    }
    if (shown.length >= nodeLimit) break;
  }
  const clusteredShown = shown.length;
  // Most recent singletons in one pass over the consideration window
  // (the previous filter+indexOf was O(n^2) at scale).
  const recent = [...(alerts || [])]
    .filter((a) => a && a.id && (Number(a.level) || 0) >= corr.minLevel)
    .sort((x, y) => (alertTimeMs(y) || 0) - (alertTimeMs(x) || 0))
    .slice(corr.offset, corr.offset + corr.limit);
  let singletonsShown = 0;
  for (const a of recent) {
    if (singletonsShown >= 25) break;
    if (inClusters.has(a.id) || shownIds.has(a.id)) continue;
    shownIds.add(a.id); shown.push(a); singletonsShown += 1;
  }
  const nodes = new Map<string, any>();
  const edges: any[] = [];
  const addNode = (id: string, node: any) => { if (!nodes.has(id)) nodes.set(id, node); };
  for (const a of shown) {
    const aid = `alert:${a.id}`;
    addNode(aid, {
      id: aid, type: 'alert', label: a.rule || a.description || a.id, alertId: a.id,
      level: Number(a.level) || 0, severity: a.severity || levelToSeverity(Number(a.level) || 0),
      tactic: a.tactic || '', technique: a.technique || '', status: a.status || '',
      timestamp: a.eventTimestamp || a.createdAt || a.timestamp || '',
      correlated: inClusters.has(a.id),
    });
    for (const e of alertEntities(a)) {
      if (e.type === 'process') continue;
      addNode(e.key, { id: e.key, type: e.type, label: e.label });
      edges.push({ from: aid, to: e.key, relation: e.type });
    }
  }
  const correlated = corr.edges.filter((e) => shownIds.has(e.fromAlertId) && shownIds.has(e.toAlertId));
  return {
    nodes: [...nodes.values()], edges: [...edges, ...correlated],
    correlatedPairs: correlated.length,
    totalCorrelatedPairs: corr.edges.length,
    clusters: pageClusters.map((c) => ({
      // Fingerprint ID until the server registry assigns/keeps the
      // stable persisted ID (server.ts replaces this on the way out).
      id: c.fingerprint, fingerprint: c.fingerprint,
      alertIds: c.alertIds, alertCount: c.alerts.length,
      maxLevel: c.alerts.reduce((m, a) => Math.max(m, Number(a.level) || 0), 0),
      edgeCount: c.edges.length,
      strongestLinkScore: c.edges.reduce((m, e) => Math.max(m, e.score), 0),
    })),
    clusterCount: corr.clusters.length, clusterLimit, clusterOffset,
    nextClusterOffset: clusterOffset + pageClusters.length < corr.clusters.length
      ? clusterOffset + pageClusters.length : null,
    nodeLimit, clusteredAlertsShown: clusteredShown,
    clusteredAlertsTotal: inClusters.size,
    nodesTruncated: clusteredShown < pageClusters.reduce((n, c) => n + c.alerts.length, 0),
    windowHours: corr.windowHours, limit: corr.limit, offset: corr.offset,
    nextOffset: corr.nextOffset,
    totalAlerts: corr.totalAlerts,
    consideredAlerts: corr.consideredAlerts, truncated: corr.truncated,
    entityBuckets: corr.entityBuckets, candidatePairs: corr.candidatePairs,
    computeMs: corr.computeMs,
    singletonAlerts: corr.singletonAlerts, method: corr.method,
    generatedAt: nowIso(),
  };
}

export function attackStories(alerts: any[], previous: any[] = [], opts: CorrelationOptions = {}) {
  const corr = correlateAlerts(alerts, opts);
  const prevById = new Map<string, any>();
  const prevByAlert = new Map<string, any>();
  for (const s of previous || []) {
    if (!s) continue;
    if (s.id) prevById.set(s.id, s);
    if (Array.isArray(s.alertIds)) for (const x of s.alertIds)
      if (!prevByAlert.has(x)) prevByAlert.set(x, s);
  }
  const stories: any[] = [];
  for (const cluster of corr.clusters) {
    const sorted = cluster.alerts; // time-ordered by correlateAlerts
    const maxLevel = Math.max(...sorted.map((a) => Number(a.level) || 0));
    const entities = sorted.flatMap((a) => alertEntities(a));
    const byType = (type: string) =>
      [...new Set(entities.filter((e) => e.type === type).map((e) => e.label))];
    // Primary entity: the strongest shared link entity in the cluster.
    const sharedCounts = new Map<string, { type: string; label: string; n: number }>();
    for (const e of cluster.edges) for (const s of e.shared) {
      const cur = sharedCounts.get(s.key) || { type: s.type, label: s.label, n: 0 };
      cur.n += 1; sharedCounts.set(s.key, cur);
    }
    const primary = [...sharedCounts.values()]
      .sort((a, b) => (ENTITY_WEIGHTS[b.type] || 0) - (ENTITY_WEIGHTS[a.type] || 0) || b.n - a.n)[0];
    const hosts = byType('host'), users = byType('user');
    const id = `HD-${crypto.createHash('sha256')
      .update(`${sorted[0].id}|${primary ? `${primary.type}:${primary.label}` : ''}`)
      .digest('hex').slice(0, 8)}`;
    // A stored story keeps its status when the cluster grows: match by id
    // or by any overlapping alert (indexed, not a scan per cluster).
    const prev = prevById.get(id) ||
      cluster.alertIds.map((x) => prevByAlert.get(x)).find(Boolean);
    const tactics = [...new Set(sorted.map((a) => a.tactic).filter(Boolean))]
      .sort((a, b) => TACTIC_ORDER.indexOf(a) - TACTIC_ORDER.indexOf(b));
    const avgEdge = cluster.edges.length
      ? cluster.edges.reduce((s, e) => s + e.score, 0) / cluster.edges.length : 0;
    const entityTypes = new Set([...sharedCounts.values()].map((s) => s.type)).size;
    // Documented, deterministic risk: severity dominates, then cluster
    // size, link strength, entity diversity and killchain breadth.
    const riskScore = Math.min(100, Math.round(
      maxLevel * 4 + Math.min(20, sorted.length * 3) + avgEdge * 0.2 +
      entityTypes * 3 + tactics.length * 2));
    const confidence = avgEdge >= 45 && entityTypes >= 2 ? 'CRITICAL'
      : avgEdge >= 25 || entityTypes >= 2 ? 'HIGH' : 'MEDIUM';
    const linkSummary = [...sharedCounts.values()]
      .map((s) => `${s.type} "${s.label}"`).join(', ');
    const actions = ['Review linked alerts and correlation evidence'];
    if (hosts.length) actions.push(`Consider isolating host ${hosts.join(', ')} via the agent command channel`);
    if (users.length) actions.push(`Review/disable account ${users.join(', ')} if compromise is confirmed`);
    const ips = [...byType('srcip'), ...byType('dstip')];
    if (ips.length) actions.push(`Consider blocking IP ${[...new Set(ips)].join(', ')} at the perimeter`);
    if (byType('hash').length) actions.push('Hunt the shared file hash across the fleet');
    actions.push('Open a case if not already created');
    stories.push({
      id,
      title: primary
        ? `Correlated activity linked by ${primary.type} "${primary.label}"`
        : `Correlated activity (${sorted.length} alerts)`,
      summary: `${sorted.length} alerts correlated within ${corr.windowHours}h windows via ${linkSummary || 'shared entities'} ` +
        `(deterministic correlation of stored alerts, not AI-generated; no threat-actor attribution).`,
      confidence, riskScore,
      startTime: sorted[0].eventTimestamp || sorted[0].createdAt || sorted[0].timestamp,
      lastUpdate: sorted[sorted.length - 1].eventTimestamp ||
        sorted[sorted.length - 1].createdAt || sorted[sorted.length - 1].timestamp,
      status: prev?.status || 'Investigating',
      alertIds: cluster.alertIds,
      affectedEntities: {
        users, endpoints: hosts, servers: [],
        ips: [...new Set(ips)], domains: byType('domain'),
        hashes: byType('hash'), indicators: byType('ioc'),
      },
      clusterFingerprint: cluster.fingerprint,
      totalStages: sorted.length,
      stagesTruncated: sorted.length > 500,
      stages: sorted.slice(0, 500).map((a, i) => ({
        stageNumber: i + 1, tactic: a.tactic || '', technique: a.technique || '',
        timestamp: a.eventTimestamp || a.createdAt || a.timestamp,
        description: a.description || a.rule || '',
        severity: levelToSeverity(Number(a.level) || 0), source: a.rule || '',
        alertId: a.id, host: a.agentName || a.agent || '', user: a.user || '',
      })),
      mitreCoverage: [...new Set(sorted.map((a) => a.technique).filter(Boolean))],
      tacticProgression: tactics,
      correlation: {
        windowHours: corr.windowHours, edgeCount: cluster.edges.length,
        averageLinkScore: Math.round(avgEdge), sharedEntityTypes: entityTypes,
        edges: cluster.edges.map((e) => ({
          fromAlertId: e.fromAlertId, toAlertId: e.toAlertId, score: e.score,
          shared: e.shared, reasons: e.reasons, timeDeltaMinutes: e.timeDeltaMinutes,
        })),
      },
      threatActor: 'Unknown (not attributed)',
      recommendedActions: actions,
      method: corr.method,
    });
  }
  return stories.sort((a, b) => b.riskScore - a.riskScore);
}

/** Statistical baseline anomalies — honestly labeled, not an ML model. */
export function statisticalAnomalies(events: any[], alerts: any[]) {
  const out: any[] = [];
  const counts = (items: any[], fn: (x: any) => string) => {
    const m = new Map<string, number>();
    for (const i of items) { const k = fn(i); if (k) m.set(k, (m.get(k) || 0) + 1); }
    return m;
  };
  // Rare process / rare user / rare host (seen once while dataset is large)
  if (events.length >= 20) {
    for (const [label, map, type] of [
      ['process', counts(events, (e) => e.process?.name || ''), 'Rare Process'],
      ['user', counts(events, (e) => e.user?.name || ''), 'Unusual DNS Query'],
    ] as any[]) {
      for (const [name, n] of map) if (n === 1) out.push({
        id: uid('anomaly'), anomalyType: type === 'Rare Process' ? type : 'Rare Process',
        entity: name, anomalyScore: 60,
        baselineDescription: `${events.length} normalized events in dataset`,
        observedValue: `${label} "${name}" seen once`,
        whyUnusual: `Statistical rarity: 1 occurrence in ${events.length} events (baseline/statistical detection, not a trained ML model).`,
        timestamp: nowIso(), confidence: 50, method: 'statistical-baseline',
      });
    }
  }
  // Failed-auth burst per user/host
  const failures = events.filter((e) => e.event?.category === 'authentication' && e.event?.outcome === 'failure');
  for (const [entity, n] of counts(failures, (e) => e.user?.name || e.host?.name || e.source_ip || '')) {
    if (n >= 5) out.push({
      id: uid('anomaly'), anomalyType: 'Abnormal Login Time', entity, anomalyScore: Math.min(100, 50 + n * 5),
      baselineDescription: `${failures.length} failed-auth events total`,
      observedValue: `${n} failures for ${entity}`,
      whyUnusual: 'Failed-authentication count above burst threshold (statistical, not ML).',
      timestamp: nowIso(), confidence: 70, method: 'statistical-baseline',
    });
  }
  // Hourly volume spike (z-score over hourly buckets)
  const hours = counts(events, (e) => String(e.timestamp || '').slice(0, 13));
  const vals = [...hours.values()];
  if (vals.length >= 4) {
    const mean = vals.reduce((a, b) => a + b, 0) / vals.length;
    const sd = Math.sqrt(vals.reduce((a, b) => a + (b - mean) ** 2, 0) / vals.length) || 1;
    for (const [hour, n] of hours) {
      const z = (n - mean) / sd;
      if (z >= 2 && n > mean) out.push({
        id: uid('anomaly'), anomalyType: 'Data Exfiltration Spike', entity: hour,
        anomalyScore: Math.min(100, Math.round(50 + z * 15)),
        baselineDescription: `hourly mean ${mean.toFixed(1)} events, sd ${sd.toFixed(1)}`,
        observedValue: `${n} events in hour ${hour} (z=${z.toFixed(2)})`,
        whyUnusual: 'Hourly volume >2 standard deviations above baseline (statistical, not ML).',
        timestamp: nowIso(), confidence: 65, method: 'statistical-baseline',
      });
    }
  }
  return out.slice(0, 100);
}

export function entityAnalytics(events: any[], alerts: any[]) {
  const profiles = new Map<string, any>();
  const touch = (type: string, name: string) => {
    if (!name) return null;
    const id = `${type}:${name}`;
    if (!profiles.has(id)) profiles.set(id, {
      id, entityType: type, name, identifier: name, riskScore: 0, riskTier: 'LOW',
      lastSeen: '', riskContributors: [], timelineEvents: 0,
      peerComparison: { peerAverage: 0, percentile: 0, anomalousActivities: [] },
    });
    return profiles.get(id);
  };
  for (const e of events) {
    for (const p of [touch('User', e.user?.name), touch('Host', e.host?.name)]) {
      if (!p) continue;
      p.timelineEvents += 1;
      if (e.timestamp > p.lastSeen) p.lastSeen = e.timestamp;
      if (e.event?.outcome === 'failure') p.riskContributors.push({
        reason: `Failed ${e.event.category} event`, points: 5, timestamp: e.timestamp, category: e.event.category });
    }
  }
  for (const a of alerts) {
    for (const p of [touch('User', a.user), touch('Host', a.agentName)]) {
      if (!p) continue;
      const pts = Math.max(1, Number(a.level) || 0);
      p.riskContributors.push({ reason: a.rule || a.description || 'Alert', points: pts, timestamp: a.timestamp, category: a.tactic || 'alert' });
      if (String(a.timestamp) > p.lastSeen) p.lastSeen = a.timestamp;
    }
  }
  const list = [...profiles.values()];
  for (const p of list) {
    p.riskScore = Math.min(100, p.riskContributors.reduce((s: number, c: any) => s + c.points, 0));
    p.riskTier = p.riskScore >= 75 ? 'CRITICAL' : p.riskScore >= 50 ? 'HIGH' : p.riskScore >= 25 ? 'MEDIUM' : 'LOW';
    p.riskContributors = p.riskContributors.slice(-20);
  }
  const avg = list.length ? list.reduce((s, p) => s + p.riskScore, 0) / list.length : 0;
  for (const p of list) {
    p.peerComparison.peerAverage = Math.round(avg * 10) / 10;
    p.peerComparison.percentile = list.length
      ? Math.round(100 * list.filter((x) => x.riskScore <= p.riskScore).length / list.length) : 0;
    p.method = 'risk scoring from stored alerts/events (statistical, not ML)';
  }
  return list.sort((a, b) => b.riskScore - a.riskScore);
}

export const SLA_HOURS: Record<string, number> = { CRITICAL: 1, HIGH: 4, MEDIUM: 24, LOW: 72 };
export function slaFields(priorityOrLevel: any, createdAt: string, status?: string) {
  const key = typeof priorityOrLevel === 'number'
    ? levelToSeverity(priorityOrLevel) : String(priorityOrLevel || 'MEDIUM').toUpperCase();
  const hours = SLA_HOURS[key] ?? 24;
  const created = Date.parse(createdAt) || Date.now();
  const due = created + hours * 3600e3;
  const remainingMin = Math.round((due - Date.now()) / 60000);
  const closed = /closed|resolved|acknowledged/i.test(status || '');
  return {
    slaDueAt: new Date(due).toISOString(), slaHours: hours,
    slaRemainingMinutes: remainingMin,
    slaStatus: closed ? 'MET/CLOSED' : remainingMin < 0 ? 'BREACHED' : remainingMin < 60 ? 'AT RISK' : 'WITHIN SLA',
    slaTimer: closed ? 'Closed' : remainingMin < 0 ? `Breached by ${Math.abs(remainingMin)}m` : `${remainingMin}m remaining`,
  };
}
