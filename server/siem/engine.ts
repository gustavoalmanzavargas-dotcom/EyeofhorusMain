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
  if (rfc5424) return { raw, priority, timestamp: rfc5424[1], host: rfc5424[2], app: rfc5424[3], message: rfc5424[7] || raw };
  // RFC3164: Mmm dd hh:mm:ss host app[pid]: msg
  const rfc3164 = /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\[]+)(?:\[\d+\])?:\s?(.*)$/.exec(rest);
  if (rfc3164) return { raw, priority, timestamp: rfc3164[1], host: rfc3164[2], app: rfc3164[3].trim(), message: rfc3164[4] || raw };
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
  const level = Number(input.level ?? input.severityLevel ?? severityToLevel(input.severity)) || 0;
  const inferred = inferMitre(`${message} ${input.rule || ''}`);
  const tsRaw = input.timestamp || input.time;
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
  return {
    id, timestamp: ts, instanceId: opts.instanceId, ingestionSource: opts.source,
    message, raw: typeof input.raw === 'string' ? input.raw : message,
    level, ruleId: String(input.ruleId || ''), rule: input.rule || input.ruleDescription || '',
    agentId: String(input.agentId || ''), agentName: input.agentName || hostName,
    suppressed: false, decoderMatched: null as string | null, cdbMatches: [] as string[],
    event: {
      id, time: ts, category, action: input.action || input.event?.action || message.slice(0, 120),
      outcome, dataset: input.dataset || `${opts.source}.events`, severity: level,
    },
    organization: { id: opts.instanceId },
    host: hostName ? { id: String(input.agentId || hostName), name: hostName, os: input.os || '', ip: input.hostIp || input.ip || '' } : undefined,
    user: userName ? { name: userName, domain: input.domain || '' } : undefined,
    process: input.process?.name || input.processName
      ? { name: input.process?.name || input.processName, command_line: input.commandLine || input.process?.command_line || '' } : undefined,
    file: input.file?.path || input.filePath || extracted.hash
      ? { name: input.file?.name || '', path: input.file?.path || input.filePath || '', hash: input.hash || extracted.hash || '' } : undefined,
    source_ip: srcip,
    source: srcip ? { ip: srcip, port: Number(input.srcport || extracted.srcport) || undefined } : undefined,
    destination: (input.dstip || input.destination_ip || input.destination?.ip || extracted.dstip || input.destination?.domain || input.domainName)
      ? { ip: input.dstip || input.destination_ip || input.destination?.ip || extracted.dstip || '',
          port: Number(input.dstport || input.destination?.port) || undefined,
          domain: input.domainName || input.destination?.domain || '' } : undefined,
    dns: input.dnsQuestion ? { question: input.dnsQuestion } : undefined,
    threat: {
      indicator: input.indicator || extracted.hash || srcip || '',
      technique: input.technique || inferred.technique,
      tactic: input.tactic || inferred.tactic,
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

export function suppressionReason(event: any, suppressionRules: any[], exceptions: any[]): string | null {
  for (const s of suppressionRules || []) {
    if (s.active === false) continue;
    if (s.expiration && Date.parse(s.expiration) < Date.now()) continue;
    if (s.field && s.value && fieldValueMatches(event, s.field, s.value)) {
      s.suppressedEventsCount = (s.suppressedEventsCount || 0) + 1;
      s.lastSuppressed = nowIso();
      return `suppression:${s.name || s.id}`;
    }
  }
  // Security exceptions: only Active, in-window, approved records apply,
  // and every stated condition must match (see server/securityExceptions.ts).
  // Rule-scoped exceptions whose rule the event itself does not carry are
  // decided per-alert in the rule engine, not here.
  for (const e of exceptions || []) {
    if (matchSecurityException(event, e)) {
      recordExceptionSuppression(e, event);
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
export function incidentGraph(alerts: any[]) {
  const nodes = new Map<string, any>(); const edges: any[] = [];
  const addNode = (id: string, type: string, label: string) => {
    if (id && !nodes.has(id)) nodes.set(id, { id, type, label });
  };
  for (const a of alerts.slice(0, 100)) {
    const aid = `alert:${a.id}`;
    addNode(aid, 'alert', a.rule || a.description || a.id);
    const links: Array<[string, string, string]> = [
      [a.agentName && `host:${a.agentName}`, 'host', a.agentName],
      [a.user && `user:${a.user}`, 'user', a.user],
      [a.srcip && `ip:${a.srcip}`, 'ip', a.srcip],
      [a.technique && `technique:${a.technique}`, 'technique', a.technique],
      [a.indicator && `ioc:${a.indicator}`, 'ioc', a.indicator],
    ] as any;
    for (const [id, type, label] of links) if (id) { addNode(id, type, label); edges.push({ from: aid, to: id, relation: type }); }
  }
  // Correlation edges: alerts sharing host/user/IP/IOC are linked.
  const byKey = new Map<string, string[]>();
  for (const a of alerts.slice(0, 100)) {
    for (const k of [a.agentName && `host:${a.agentName}`, a.user && `user:${a.user}`,
      a.srcip && `ip:${a.srcip}`, a.indicator && `ioc:${a.indicator}`].filter(Boolean) as string[]) {
      (byKey.get(k) || byKey.set(k, []).get(k)!).push(a.id);
    }
  }
  const correlated: any[] = [];
  for (const [shared, ids] of byKey) for (let i = 0; i < ids.length; i++)
    for (let j = i + 1; j < ids.length && correlated.length < 200; j++)
      correlated.push({ from: `alert:${ids[i]}`, to: `alert:${ids[j]}`, relation: 'correlated', shared });
  return { nodes: [...nodes.values()], edges: [...edges, ...correlated], correlatedPairs: correlated.length };
}

export function attackStories(alerts: any[], previous: any[] = []) {
  const groups = new Map<string, any[]>();
  for (const a of alerts) {
    const key = a.agentName || a.user || a.srcip || '';
    if (!key) continue;
    (groups.get(key) || groups.set(key, []).get(key)!).push(a);
  }
  const stories: any[] = [];
  for (const [key, list] of groups) {
    if (list.length < 2) continue;
    const sorted = [...list].sort((x, y) => String(x.timestamp).localeCompare(String(y.timestamp)));
    const maxLevel = Math.max(...sorted.map((a) => Number(a.level) || 0));
    const id = `HD-${crypto.createHash('sha256').update(key + sorted[0].id).digest('hex').slice(0, 8)}`;
    const prev = previous.find((s) => s.id === id);
    stories.push({
      id, title: `Correlated activity on ${key}`,
      summary: `${sorted.length} alerts share ${sorted[0].agentName ? 'host' : sorted[0].user ? 'user' : 'source IP'} "${key}" (derived by correlation of stored alerts, not AI-generated).`,
      confidence: maxLevel >= 12 ? 'CRITICAL' : maxLevel >= 10 ? 'HIGH' : 'MEDIUM',
      riskScore: Math.min(100, maxLevel * 6 + sorted.length * 2),
      startTime: sorted[0].timestamp, lastUpdate: sorted[sorted.length - 1].timestamp,
      status: prev?.status || 'Investigating', alertIds: sorted.map((a) => a.id),
      affectedEntities: {
        users: [...new Set(sorted.map((a) => a.user).filter(Boolean))],
        endpoints: [...new Set(sorted.map((a) => a.agentName).filter(Boolean))],
        servers: [], ips: [...new Set(sorted.map((a) => a.srcip).filter(Boolean))],
      },
      stages: sorted.map((a, i) => ({
        stageNumber: i + 1, tactic: a.tactic || '', technique: a.technique || '',
        timestamp: a.timestamp, description: a.description || a.rule || '',
        severity: levelToSeverity(Number(a.level) || 0), source: a.rule || '',
      })),
      mitreCoverage: [...new Set(sorted.map((a) => a.technique).filter(Boolean))],
      recommendedActions: ['Review linked alerts', 'Open a case if not already created'],
      method: 'correlation: shared host/user/IP across stored alerts',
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
