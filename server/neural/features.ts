// Feature extraction for the neural engine: static file features for
// malware classification (beyond signatures) and event/ticket features for
// severity scoring + white-noise triage. Pure functions over real input;
// every feature is measured from the submitted bytes/record, never invented.
import crypto from 'crypto';
import { clamp } from './ml';

export const FILE_FEATURES = [
  'logSize', 'entropy', 'maxChunkEntropy', 'entropyStd', 'printableRatio',
  'zeroByteRatio', 'highByteRatio', 'stringCountPerKb', 'avgStringLen',
  'suspiciousStringRatio', 'urlCount', 'ipCount', 'isPE', 'isELF', 'isScript',
  'peSections', 'peMaxSectionEntropy', 'peExecutableSections', 'peImportStrings',
  'overlayRatio', 'extensionMismatch', 'packedIndicators', 'base64BlobRatio',
  'knownBadHash',
] as const;

export const EVENT_FEATURES = [
  'levelNorm', 'criticalKeyword', 'malwareKeyword', 'authFailure',
  'failureOutcome', 'nightHour', 'weekend', 'rareHost', 'rareUser',
  'repeatCountLog', 'hasTechnique', 'categoryAuth', 'categoryNetwork',
  'categoryFile', 'categoryProcess', 'blacklistMatch', 'externalIp',
  'messageLengthLog', 'urgencyKeyword', 'knownNoiseKeyword',
] as const;

const SUSPICIOUS_STRINGS = [
  'virtualalloc', 'writeprocessmemory', 'createremotethread', 'shellcode',
  'mimikatz', 'sekurlsa', 'lsass', 'ransom', 'bitcoin', 'wallet.dat',
  'vssadmin', 'shadow copy', 'bcdedit', 'powershell -enc', 'encodedcommand',
  'frombase64string', 'downloadstring', 'invoke-expression', 'iex(',
  'wscript.shell', 'cmd.exe /c', 'reg add', 'schtasks /create',
  'cryptencrypt', 'aesencrypt', 'keylogger', 'getasynckeystate',
  'socket', 'connect(', 'reverse shell', 'bind shell', 'cobalt',
  'meterpreter', 'beacon', 'c2', 'exfiltrat', 'credential dump',
];

function shannonEntropy(buf: Buffer): number {
  if (!buf.length) return 0;
  const counts = new Array(256).fill(0);
  for (const b of buf) counts[b]++;
  let h = 0;
  for (const c of counts) if (c) { const p = c / buf.length; h -= p * Math.log2(p); }
  return h;
}

export interface FileFeatures {
  vector: number[];
  named: Record<string, number>;
  sha256: string; md5: string; size: number;
  fileType: string; strings: string[];
}

const EXEC_EXT = /\.(exe|dll|sys|scr|com|bat|cmd|ps1|vbs|js|jar|msi|elf|so|dylib)$/i;
const DOC_EXT = /\.(txt|md|pdf|docx?|xlsx?|pptx?|csv|json|xml|log|png|jpe?g|gif)$/i;

/** Extract static features from real file bytes. `knownBadHashes` is the
 *  operator/threat-intel hash set (reputation); the EICAR test file hash is
 *  recognised separately and labelled as a test file, not real malware. */
export function extractFileFeatures(
  buf: Buffer, filename = '', knownBadHashes: Set<string> = new Set(),
): FileFeatures {
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const md5 = crypto.createHash('md5').update(buf).digest('hex');
  const size = buf.length;
  const entropy = shannonEntropy(buf);

  const chunkSize = 4096;
  const chunkEntropies: number[] = [];
  for (let i = 0; i < size; i += chunkSize)
    chunkEntropies.push(shannonEntropy(buf.subarray(i, Math.min(size, i + chunkSize))));
  const maxChunkEntropy = chunkEntropies.length ? Math.max(...chunkEntropies) : 0;
  const meanChunk = chunkEntropies.reduce((a, b) => a + b, 0) / (chunkEntropies.length || 1);
  const entropyStd = Math.sqrt(
    chunkEntropies.reduce((a, b) => a + (b - meanChunk) ** 2, 0) / (chunkEntropies.length || 1));

  let printable = 0, zeros = 0, high = 0;
  for (const b of buf) {
    if (b === 0) zeros++;
    if (b >= 0x80) high++;
    if ((b >= 0x20 && b < 0x7f) || b === 9 || b === 10 || b === 13) printable++;
  }
  // ASCII + UTF-16LE strings (>=4 chars)
  const text = buf.toString('latin1');
  const strings = text.match(/[\x20-\x7e]{4,}/g) || [];
  const wide = (text.match(/(?:[\x20-\x7e]\x00){4,}/g) || [])
    .map((s) => s.replace(/\x00/g, ''));
  const allStrings = [...strings, ...wide];
  const lowerText = `${text}\n${wide.join('\n')}`.toLowerCase();
  const suspiciousHits = SUSPICIOUS_STRINGS.filter((s) => lowerText.includes(s)).length;
  const urlCount = (lowerText.match(/https?:\/\/[^\s"'<>]+/g) || []).length;
  const ipCount = (lowerText.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).length;
  const base64Blobs: string[] = text.match(/[A-Za-z0-9+/]{120,}={0,2}/g) || [];
  const base64Bytes = base64Blobs.reduce((a, s) => a + s.length, 0);

  // PE parsing (DOS header -> PE signature -> COFF -> section table)
  const isPE = size > 0x40 && buf[0] === 0x4d && buf[1] === 0x5a;
  let peSections = 0, peMaxSectionEntropy = 0, peExecutableSections = 0, overlayRatio = 0;
  let fileType = 'unknown';
  if (isPE) {
    fileType = 'pe';
    try {
      const peOff = buf.readUInt32LE(0x3c);
      if (peOff + 24 <= size && buf.toString('latin1', peOff, peOff + 4) === 'PE\0\0') {
        peSections = buf.readUInt16LE(peOff + 6);
        const optSize = buf.readUInt16LE(peOff + 20);
        const secTable = peOff + 24 + optSize;
        let lastEnd = 0;
        for (let s = 0; s < Math.min(peSections, 32); s++) {
          const off = secTable + s * 40;
          if (off + 40 > size) break;
          const rawSize = buf.readUInt32LE(off + 16);
          const rawPtr = buf.readUInt32LE(off + 20);
          const chars = buf.readUInt32LE(off + 36);
          if (chars & 0x20000000) peExecutableSections++; // IMAGE_SCN_MEM_EXECUTE
          if (rawPtr < size && rawSize > 0) {
            const sec = buf.subarray(rawPtr, Math.min(size, rawPtr + rawSize));
            peMaxSectionEntropy = Math.max(peMaxSectionEntropy, shannonEntropy(sec));
            lastEnd = Math.max(lastEnd, rawPtr + rawSize);
          }
        }
        if (lastEnd > 0 && lastEnd < size) overlayRatio = (size - lastEnd) / size;
      }
    } catch { /* malformed PE: header features stay at measured defaults */ }
  }
  const isELF = size > 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46;
  if (isELF) fileType = 'elf';
  const head = text.slice(0, 512);
  const isScript = /^#!/.test(head) || /<\?php|<script|function\s+\w+\s*\(|powershell|import\s+\w+/i.test(head)
    || /\.(ps1|bat|cmd|vbs|js|sh|py|pl|rb)$/i.test(filename);
  if (fileType === 'unknown' && isScript) fileType = 'script';
  if (fileType === 'unknown' && printable / Math.max(1, size) > 0.95) fileType = 'text';

  const importStrings = ['kernel32', 'ntdll', 'ws2_32', 'wininet', 'advapi32', 'user32', 'shell32']
    .filter((s) => lowerText.includes(s)).length;
  const packedIndicators =
    (entropy > 7.2 ? 1 : 0) + (peMaxSectionEntropy > 7.5 ? 1 : 0) +
    (/upx|aspack|themida|vmprotect|packed/i.test(lowerText) ? 1 : 0) +
    (overlayRatio > 0.3 ? 1 : 0);
  const extensionMismatch =
    (DOC_EXT.test(filename) && (isPE || isELF)) || (EXEC_EXT.test(filename) && fileType === 'text') ? 1 : 0;

  const named: Record<string, number> = {
    logSize: Math.log10(size + 1),
    entropy, maxChunkEntropy, entropyStd,
    printableRatio: printable / Math.max(1, size),
    zeroByteRatio: zeros / Math.max(1, size),
    highByteRatio: high / Math.max(1, size),
    stringCountPerKb: allStrings.length / Math.max(1, size / 1024),
    avgStringLen: allStrings.length
      ? allStrings.reduce((a, s) => a + s.length, 0) / allStrings.length : 0,
    suspiciousStringRatio: suspiciousHits / SUSPICIOUS_STRINGS.length,
    urlCount: Math.min(urlCount, 50), ipCount: Math.min(ipCount, 50),
    isPE: isPE ? 1 : 0, isELF: isELF ? 1 : 0, isScript: isScript ? 1 : 0,
    peSections, peMaxSectionEntropy, peExecutableSections,
    peImportStrings: importStrings, overlayRatio, extensionMismatch,
    packedIndicators, base64BlobRatio: base64Bytes / Math.max(1, size),
    knownBadHash: knownBadHashes.has(sha256) || knownBadHashes.has(md5) ? 1 : 0,
  };
  return {
    vector: FILE_FEATURES.map((f) => named[f] ?? 0),
    named, sha256, md5, size, fileType,
    strings: allStrings.slice(0, 50),
  };
}

export const EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';
export const EICAR_MD5 = '44d88612fea8a8f36de82e1278abb02f';

const CRITICAL_KW = /ransom|encrypt(ed|ing)? (files|data)|shadow copy|vssadmin.*delet|mimikatz|credential dump|lsass|domain controller|data (breach|exfil)|exfiltrat|reverse shell|cobalt|meterpreter|backdoor|rootkit|wiper|destructive/i;
const MALWARE_KW = /malware|virus|trojan|quarantine|infected|payload|shellcode|beacon|c2\b|command.and.control|phish|macro.*download/i;
const AUTH_FAIL_KW = /failed (password|login|logon)|authentication[_ ]?fail|invalid user|brute.?force|password spray|account lockout/i;
const URGENCY_KW = /urgent|critical|outage|down\b|emergency|immediately|production.*(down|impact)|sev ?1/i;
const NOISE_KW = /heartbeat|health ?check|keepalive|scheduled (scan|backup|job)|backup (completed|successful)|update (completed|installed)|patch (applied|completed)|routine|informational|test (alert|event|notification)|synthetic monitor|uptime check/i;

export interface EventContext {
  /** Corpus frequencies for rarity features (from stored telemetry). */
  hostCounts?: Map<string, number>;
  userCounts?: Map<string, number>;
  corpusSize?: number;
  blacklistIps?: Set<string>;
}

/** Features for any alert/event/ticket-shaped record (uniform across
 *  Cyverax Horus Shield alerts, Horus Support tickets and other Cyverax Nova apps). */
export function extractEventFeatures(input: any, ctx: EventContext = {}): {
  vector: number[]; named: Record<string, number>; signals: string[];
} {
  const text = `${input.rule || ''} ${input.title || ''} ${input.description || ''} ${input.message || ''} ${input.subject || ''}`;
  const level = Number(input.level ?? input.severityLevel ?? input.priorityLevel) ||
    ({ critical: 14, high: 11, medium: 8, low: 4 } as any)[String(input.severity || input.priority || '').toLowerCase()] || 0;
  const ts = Date.parse(input.timestamp || input.createdAt || '') || Date.now();
  const d = new Date(ts);
  const hour = d.getUTCHours();
  const host = input.agentName || input.host?.name || input.host || input.hostname || '';
  const user = input.user?.name || input.user || input.requester || '';
  const corpus = Math.max(1, ctx.corpusSize || 0);
  const rare = (counts: Map<string, number> | undefined, key: string) =>
    !key || !counts || corpus < 20 ? 0.5 : clamp(1 - (counts.get(key) || 0) / corpus);
  const category = String(input.event?.category || input.category || '').toLowerCase();
  const srcip = input.source_ip || input.srcip || input.source?.ip || '';
  const isPrivate = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(srcip);

  const named: Record<string, number> = {
    levelNorm: clamp(level / 15),
    criticalKeyword: CRITICAL_KW.test(text) ? 1 : 0,
    malwareKeyword: MALWARE_KW.test(text) ? 1 : 0,
    authFailure: AUTH_FAIL_KW.test(text) ? 1 : 0,
    failureOutcome: /fail|denied|blocked|invalid/i.test(`${input.event?.outcome || ''} ${text}`) ? 1 : 0,
    nightHour: hour < 6 || hour >= 22 ? 1 : 0,
    weekend: [0, 6].includes(d.getUTCDay()) ? 1 : 0,
    rareHost: rare(ctx.hostCounts, host),
    rareUser: rare(ctx.userCounts, user),
    repeatCountLog: Math.log10(1 + (Number(input.count) || 1)),
    hasTechnique: input.technique || input.threat?.technique ? 1 : 0,
    categoryAuth: category === 'authentication' ? 1 : 0,
    categoryNetwork: category === 'network' ? 1 : 0,
    categoryFile: category === 'file' ? 1 : 0,
    categoryProcess: category === 'process' ? 1 : 0,
    blacklistMatch: srcip && ctx.blacklistIps?.has(srcip) ? 1 : 0,
    externalIp: srcip && !isPrivate ? 1 : 0,
    messageLengthLog: Math.log10(1 + text.length),
    urgencyKeyword: URGENCY_KW.test(text) ? 1 : 0,
    knownNoiseKeyword: NOISE_KW.test(text) ? 1 : 0,
  };
  const signals: string[] = [];
  if (named.criticalKeyword) signals.push('critical-indicator keyword');
  if (named.malwareKeyword) signals.push('malware indicator');
  if (named.blacklistMatch) signals.push('blacklisted source IP');
  if (named.knownNoiseKeyword) signals.push('known-noise pattern (heartbeat/routine)');
  if (named.authFailure) signals.push('authentication failure');
  if (named.nightHour) signals.push('off-hours activity');
  return { vector: EVENT_FEATURES.map((f) => named[f] ?? 0), named, signals };
}

/** Entity behavioral vector for anomaly detection (per user/host window). */
export const ENTITY_FEATURES = [
  'eventCountLog', 'failureRatio', 'avgLevel', 'maxLevel', 'distinctPeers',
  'distinctCategories', 'nightRatio', 'externalIpRatio', 'alertCountLog',
] as const;

export function entityVectors(events: any[], alerts: any[]): Array<{
  entity: string; entityType: 'user' | 'host'; vector: number[]; eventCount: number;
}> {
  const groups = new Map<string, { type: 'user' | 'host'; events: any[]; alerts: number }>();
  const add = (type: 'user' | 'host', name: string, e: any) => {
    if (!name) return;
    const key = `${type}:${name}`;
    if (!groups.has(key)) groups.set(key, { type, events: [], alerts: 0 });
    groups.get(key)!.events.push(e);
  };
  for (const e of events) { add('user', e.user?.name || '', e); add('host', e.host?.name || e.agentName || '', e); }
  for (const a of alerts) {
    for (const [type, name] of [['user', a.user], ['host', a.agentName]] as const) {
      const g = groups.get(`${type}:${name}`);
      if (g) g.alerts++;
    }
  }
  return [...groups.entries()].map(([key, g]) => {
    const evs = g.events;
    const failures = evs.filter((e) => e.event?.outcome === 'failure').length;
    const levels = evs.map((e) => Number(e.level) || 0);
    const peers = new Set(evs.map((e) => e.source_ip || e.destination?.ip).filter(Boolean));
    const cats = new Set(evs.map((e) => e.event?.category).filter(Boolean));
    const night = evs.filter((e) => {
      const h = new Date(e.timestamp).getUTCHours(); return h < 6 || h >= 22;
    }).length;
    const ext = evs.filter((e) => e.source_ip &&
      !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(e.source_ip)).length;
    return {
      entity: key.split(':').slice(1).join(':'), entityType: g.type,
      eventCount: evs.length,
      vector: [
        Math.log10(1 + evs.length), evs.length ? failures / evs.length : 0,
        levels.reduce((a, b) => a + b, 0) / Math.max(1, levels.length),
        Math.max(0, ...levels), peers.size, cats.size,
        evs.length ? night / evs.length : 0, evs.length ? ext / evs.length : 0,
        Math.log10(1 + g.alerts),
      ],
    };
  });
}
