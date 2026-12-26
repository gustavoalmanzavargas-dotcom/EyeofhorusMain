import crypto from 'crypto';
import net from 'net';
import tls from 'tls';
import express, { type Express, type Request } from 'express';
import { requireFeature } from './suites';
import {
  KvStore, actorOf, asyncRoute, cleanStr, nowIso, requireAdmin, requireMasterAdmin,
  sha256Hex, timingSafeEqualStr, uid, type SuitesContext,
} from './suitesStore';
import { recInstance, inScopeAdd, scopedAdd, createInstanceAdd } from './additionsShared';
import { decodeBase64Capped } from './security';

// ---------------------------------------------------------------------------
// Email archiving.
//
// Ingestion paths (all real): .eml / mbox upload (JSON or text/plain),
// journaling webhook (per-archive token, hashed at rest), and IMAP sync
// (minimal IMAP4rev1 client over TLS/plain; the mailbox password is
// supplied per sync or via ARCHIVE_IMAP_PASSWORD and is never stored).
// Messages are deduplicated by SHA-256 of the raw message, hashed for
// integrity, full-text searchable, exportable as .eml/mbox, and governed
// by immutable retention: a message cannot be deleted before its
// retention date, and a legal hold blocks deletion/purge indefinitely.
//
// Phase-3 depth: Message-ID dedupe (in addition to content hash),
// attachment inventory (filename/type/size/SHA-256 + text preview) with
// subject/body/attachment search, a scheduled retention job, legal holds
// blocking export (not just deletion), export manifests with per-message
// hashes, per-instance journaling webhook tokens with replay protection
// (HMAC timestamp+nonce and/or idempotency key), and a scheduled/manual
// integrity-verification job.
//
// Honest limits: raw messages are stored in the app database (base64), so
// very large mailboxes belong in object storage -- that migration is a
// needs-Gustavo storage decision. Upload size is capped (25 MB text).
// ---------------------------------------------------------------------------

interface RetentionPolicy {
  instanceId?: string;
  id: string; name: string; retentionDays: number;
  matchDomain: string; // '' = applies to all
  createdAt: string; createdBy: string;
}

interface LegalHold {
  instanceId?: string;
  id: string; name: string; reason: string;
  matchQuery: string; // substring matched against from/to/subject/body; '' = all messages
  active: boolean; createdAt: string; createdBy: string; releasedAt: string | null;
}

interface AttachmentInfo {
  filename: string; contentType: string; sizeBytes: number;
  sha256: string; textPreview: string;
}

interface ArchivedMessage {
  instanceId?: string;
  id: string; hash: string; messageId: string;
  from: string; to: string; cc: string; subject: string;
  date: string; bodyText: string; sizeBytes: number;
  attachments?: AttachmentInfo[];
  source: string; ingestedAt: string; ingestedBy: string;
  retentionPolicyId: string | null; retentionUntil: string | null;
  rawBase64: string;
}

interface WebhookToken {
  id: string; instanceId: string; label: string; tokenHash: string;
  createdAt: string; createdBy: string; revoked: boolean;
  lastUsedAt: string | null; uses: number;
}

interface JobConfig {
  enabled: boolean; intervalHours: number;
  lastRunAt: string | null; nextRunAt: string | null;
  lastResult: Record<string, any> | null;
}

interface ArchiveAuditEntry {
  id: string; at: string; actor: string; action: string;
  instanceId: string; detail: string;
}

interface ArchiveState {
  policies: RetentionPolicy[]; holds: LegalHold[];
  messages: ArchivedMessage[];
  webhookTokenHash: string;
  webhookInstanceId?: string;
  webhookTokens?: WebhookToken[];
  webhookDeliveries?: Array<Record<string, any>>;
  retentionJob?: JobConfig;
  integrityJob?: JobConfig;
  integrityRuns?: Array<Record<string, any>>;
  exports?: Array<Record<string, any>>;
  audit?: ArchiveAuditEntry[];
  imap: { host: string; port: number; secure: boolean; user: string; mailbox: string };
}

const store = new KvStore<ArchiveState>('ws5.archive', () => ({
  policies: [], holds: [], messages: [], webhookTokenHash: '',
  webhookTokens: [], webhookDeliveries: [],
  integrityRuns: [], exports: [], audit: [],
  imap: { host: '', port: 993, secure: true, user: '', mailbox: 'INBOX' },
}));

function defaultJob(): JobConfig {
  return {
    enabled: true, intervalHours: 24, lastRunAt: null,
    // First run is a day out so an upgrade never purges/verifies by surprise;
    // operators can run either job immediately from the API.
    nextRunAt: new Date(Date.now() + 24 * 3600_000).toISOString(),
    lastResult: null,
  };
}

/** Fill phase-3 fields on state persisted by earlier versions. */
function normalize(state: ArchiveState): ArchiveState {
  state.policies ||= []; state.holds ||= []; state.messages ||= [];
  state.webhookTokens ||= []; state.webhookDeliveries ||= [];
  state.integrityRuns ||= []; state.exports ||= []; state.audit ||= [];
  state.retentionJob = { ...defaultJob(), ...(state.retentionJob || {}) };
  state.integrityJob = { ...defaultJob(), ...(state.integrityJob || {}) };
  // Migrate the single legacy webhook token into the per-instance list.
  if (state.webhookTokenHash &&
      !state.webhookTokens.some((t) => t.tokenHash === state.webhookTokenHash)) {
    state.webhookTokens.push({
      id: 'arctok_legacy', instanceId: state.webhookInstanceId || 'default',
      label: 'Legacy journaling token', tokenHash: state.webhookTokenHash,
      createdAt: nowIso(), createdBy: 'migration', revoked: false,
      lastUsedAt: null, uses: 0,
    });
  }
  for (const m of state.messages) {
    if (!Array.isArray(m.attachments) || !m.bodyText) {
      try {
        const parsed = parseEml(Buffer.from(m.rawBase64, 'base64').toString('utf8'));
        if (!Array.isArray(m.attachments)) m.attachments = parsed.attachments;
        if (!m.bodyText) m.bodyText = parsed.bodyText;
      } catch { m.attachments ||= []; }
    }
  }
  // Prune expired replay-protection records.
  const now = Date.now();
  state.webhookDeliveries = state.webhookDeliveries.filter(
    (d) => !d.expiresAt || new Date(d.expiresAt).getTime() > now);
  return state;
}

async function loadState(): Promise<ArchiveState> { return normalize(await store.load()); }
async function mutateState<R>(fn: (s: ArchiveState) => R): Promise<R> {
  return store.mutate((s) => fn(normalize(s)));
}

function audit(state: ArchiveState, actor: string, action: string,
               instanceId: string, detail: string): void {
  state.audit!.push({
    id: uid('arcaudit'), at: nowIso(), actor, action,
    instanceId: instanceId || 'default', detail: String(detail || '').slice(0, 1000),
  });
  if (state.audit!.length > 1000) state.audit = state.audit!.slice(-1000);
}

// --- .eml parsing -----------------------------------------------------------

function decodeEncodedWords(value: string): string {
  return value.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (_m, _charset, enc, text) => {
    try {
      if (enc.toLowerCase() === 'b') return Buffer.from(text, 'base64').toString('utf8');
      return Buffer.from(text.replace(/_/g, ' ').replace(/=([0-9A-Fa-f]{2})/g,
        (_x: string, h: string) => String.fromCharCode(parseInt(h, 16))), 'binary').toString('utf8');
    } catch { return text; }
  });
}

function parseHeaders(raw: string): { headers: Record<string, string>; body: string } {
  const splitAt = raw.search(/\r?\n\r?\n/);
  const head = splitAt === -1 ? raw : raw.slice(0, splitAt);
  const body = splitAt === -1 ? '' : raw.slice(splitAt).replace(/^\r?\n\r?\n/, '');
  const headers: Record<string, string> = {};
  let current = '';
  for (const line of head.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && current) {
      headers[current] += ' ' + line.trim();
      continue;
    }
    const idx = line.indexOf(':');
    if (idx > 0) {
      current = line.slice(0, idx).trim().toLowerCase();
      headers[current] = line.slice(idx + 1).trim();
    }
  }
  return { headers, body };
}

function extractTextBody(headers: Record<string, string>, body: string): string {
  const contentType = headers['content-type'] || '';
  const boundary = /boundary="?([^";]+)"?/.exec(contentType)?.[1];
  if (boundary && /multipart\//i.test(contentType)) {
    const parts = body.split(`--${boundary}`);
    for (const part of parts) {
      const trimmed = part.replace(/^\r?\n/, '');
      // Skip the preamble before the first boundary and the closing "--".
      if (!trimmed.trim() || trimmed.trim() === '--') continue;
      const { headers: ph, body: pb } = parseHeaders(trimmed);
      if (/multipart\//i.test(ph['content-type'] || '')) {
        const nested = extractTextBody(ph, pb);
        if (nested) return nested;
        continue;
      }
      // Attachments are inventoried separately; the body is the first
      // non-attachment text/plain part.
      if (/attachment/i.test(ph['content-disposition'] || '')) continue;
      if (/text\/plain/i.test(ph['content-type'] || 'text/plain')) {
        const text = decodeBody(ph, pb).trim();
        if (text) return text;
      }
    }
    return '';
  }
  return decodeBody(headers, body).trim();
}

// Phase 40: a base64 part is refused from its encoded length before
// decoding (25 MB, matching the upload/IMAP message cap); oversize
// falls through to the raw body exactly like a decode failure did.
const MAX_PART_BYTES = 25 * 1024 * 1024;
function decodeBody(headers: Record<string, string>, body: string): string {
  const encoding = (headers['content-transfer-encoding'] || '').toLowerCase();
  try {
    if (encoding === 'base64') {
      const buf = decodeBase64Capped(body, MAX_PART_BYTES);
      if (buf) return buf.toString('utf8');
    }
    if (encoding === 'quoted-printable') {
      return Buffer.from(body.replace(/=\r?\n/g, '').replace(/=([0-9A-Fa-f]{2})/g,
        (_m, h) => String.fromCharCode(parseInt(h, 16))), 'binary').toString('utf8');
    }
  } catch { /* fall through to raw */ }
  return body;
}

function decodePartBytes(headers: Record<string, string>, body: string): Buffer {
  const encoding = (headers['content-transfer-encoding'] || '').toLowerCase();
  try {
    if (encoding === 'base64') {
      const buf = decodeBase64Capped(body, MAX_PART_BYTES);
      if (buf) return buf;
    }
    if (encoding === 'quoted-printable') {
      return Buffer.from(body.replace(/=\r?\n/g, '').replace(/=([0-9A-Fa-f]{2})/g,
        (_m, h) => String.fromCharCode(parseInt(h, 16))), 'binary');
    }
  } catch { /* fall through */ }
  return Buffer.from(body, 'utf8');
}

function extractAttachments(headers: Record<string, string>, body: string,
                            out: AttachmentInfo[] = []): AttachmentInfo[] {
  const contentType = headers['content-type'] || '';
  const boundary = /boundary="?([^";]+)"?/.exec(contentType)?.[1];
  if (boundary && /multipart\//i.test(contentType)) {
    for (const part of body.split(`--${boundary}`)) {
      const trimmed = part.replace(/^\r?\n/, '');
      if (!trimmed.trim() || trimmed.trim() === '--') continue;
      const { headers: ph, body: pb } = parseHeaders(trimmed);
      extractAttachments(ph, pb, out);
    }
    return out;
  }
  const disposition = headers['content-disposition'] || '';
  const filenameRaw = /filename\*?=(?:"([^"]+)"|([^;\s]+))/i.exec(disposition)?.slice(1).find(Boolean)
    || /name=(?:"([^"]+)"|([^;\s]+))/i.exec(contentType)?.slice(1).find(Boolean) || '';
  const isAttachment = /attachment/i.test(disposition) || !!filenameRaw;
  if (!isAttachment) return out;
  const filename = decodeEncodedWords(filenameRaw).replace(/^.*[\\/]/, '').slice(0, 300)
    || 'unnamed-attachment';
  const type = (contentType.split(';')[0] || 'application/octet-stream').trim().toLowerCase();
  const bytes = decodePartBytes(headers, body.replace(/\r?\n--$/, ''));
  out.push({
    filename, contentType: type, sizeBytes: bytes.length,
    sha256: sha256Hex(bytes),
    textPreview: /^text\//.test(type) ? bytes.toString('utf8').slice(0, 2000) : '',
  });
  return out.slice(0, 100);
}

export function parseEml(raw: string) {
  const { headers, body } = parseHeaders(raw);
  const dateRaw = headers['date'] || '';
  const parsedDate = dateRaw ? new Date(dateRaw) : null;
  return {
    messageId: (headers['message-id'] || '').replace(/[<>]/g, '').trim(),
    from: decodeEncodedWords(headers['from'] || ''),
    to: decodeEncodedWords(headers['to'] || ''),
    cc: decodeEncodedWords(headers['cc'] || ''),
    subject: decodeEncodedWords(headers['subject'] || '(no subject)'),
    date: parsedDate && !isNaN(parsedDate.getTime()) ? parsedDate.toISOString() : '',
    bodyText: extractTextBody(headers, body).slice(0, 200_000),
    attachments: extractAttachments(headers, body),
  };
}

export function splitMbox(content: string): string[] {
  // mbox "From " separator lines at line starts.
  const parts = content.split(/\r?\n(?=From [^\n]*\r?\n)/);
  return parts
    .map((p) => p.replace(/^From [^\n]*\r?\n/, '').trim())
    .filter((p) => p.length > 0 && /:/.test(p.split(/\r?\n/)[0] || ''));
}

// --- Ingestion core ---------------------------------------------------------

function policyFor(state: ArchiveState, from: string, to: string, instanceId = 'default'): RetentionPolicy | null {
  const hay = `${from} ${to}`.toLowerCase();
  const mine = state.policies.filter((p) => recInstance(p) === instanceId);
  return mine.find((p) => p.matchDomain && hay.includes(p.matchDomain.toLowerCase()))
    || mine.find((p) => !p.matchDomain)
    || null;
}

/** Line-ending-insensitive form so the same message dedupes across
 *  .eml (CRLF), mbox (LF) and webhook deliveries. */
export function normalizeRaw(raw: string): string {
  return raw.replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim();
}

function ingestRaw(state: ArchiveState, raw: string, source: string, by: string, instanceId = 'default') {
  const hash = sha256Hex(normalizeRaw(raw));
  const parsed = parseEml(raw);
  // Message-ID dedupe first: the same message re-journaled with different
  // transport headers (different bytes/hash) is still one archived message.
  if (parsed.messageId) {
    const byId = state.messages.find((m) => recInstance(m) === instanceId &&
      m.messageId && m.messageId.toLowerCase() === parsed.messageId.toLowerCase());
    if (byId) {
      return { status: 'duplicate' as const, id: byId.id, hash: byId.hash,
               dedupeReason: 'message_id' as const, messageId: parsed.messageId };
    }
  }
  const existing = state.messages.find((m) => m.hash === hash && recInstance(m) === instanceId);
  if (existing) {
    return { status: 'duplicate' as const, id: existing.id, hash,
             dedupeReason: 'content_hash' as const, messageId: parsed.messageId };
  }
  const policy = policyFor(state, parsed.from, parsed.to, instanceId);
  const baseDate = parsed.date ? new Date(parsed.date) : new Date();
  const retentionUntil = policy
    ? new Date(baseDate.getTime() + policy.retentionDays * 86400_000).toISOString()
    : null;
  const message: ArchivedMessage = {
    id: uid('msg'), instanceId, hash, ...parsed,
    sizeBytes: Buffer.byteLength(raw, 'utf8'),
    source, ingestedAt: nowIso(), ingestedBy: by,
    retentionPolicyId: policy?.id || null, retentionUntil,
    rawBase64: Buffer.from(raw, 'utf8').toString('base64'),
  };
  state.messages.push(message);
  return { status: 'archived' as const, id: message.id, hash,
           dedupeReason: null, messageId: parsed.messageId,
           attachments: (message.attachments || []).length };
}

function attachmentHay(m: ArchivedMessage): string {
  return (m.attachments || [])
    .map((a) => `${a.filename} ${a.contentType} ${a.textPreview}`).join(' ');
}

function holdsFor(state: ArchiveState, m: ArchivedMessage): LegalHold[] {
  const hay = `${m.from} ${m.to} ${m.subject} ${m.bodyText} ${attachmentHay(m)}`.toLowerCase();
  return state.holds.filter((h) => h.active && recInstance(h) === recInstance(m) &&
    (!h.matchQuery || hay.includes(h.matchQuery.toLowerCase())));
}

function publicMessage(state: ArchiveState, m: ArchivedMessage, includeBody = false) {
  const { rawBase64: _omit, bodyText, ...rest } = m;
  return {
    ...rest,
    ...(includeBody ? { bodyText } : { bodyPreview: bodyText.slice(0, 280) }),
    legalHoldIds: holdsFor(state, m).map((h) => h.id),
    integrityHash: m.hash,
  };
}

function searchMessages(state: ArchiveState, query: Record<string, any>, req?: any): ArchivedMessage[] {
  const q = cleanStr(query.q, 500).toLowerCase();
  const from = cleanStr(query.from, 200).toLowerCase();
  const to = cleanStr(query.to, 200).toLowerCase();
  const subject = cleanStr(query.subject, 500).toLowerCase();
  const body = cleanStr(query.body, 500).toLowerCase();
  const attachment = cleanStr(query.attachment, 500).toLowerCase();
  const messageId = cleanStr(query.messageId, 500).replace(/[<>]/g, '').toLowerCase();
  const hasAttachment = query.hasAttachment === true || query.hasAttachment === 'true';
  const after = query.after ? new Date(String(query.after)).getTime() : NaN;
  const before = query.before ? new Date(String(query.before)).getTime() : NaN;
  return state.messages.filter((m) => {
    if (req && !inScopeAdd(req, m)) return false;
    if (q && !`${m.from} ${m.to} ${m.cc} ${m.subject} ${m.bodyText} ${attachmentHay(m)}`.toLowerCase().includes(q)) return false;
    if (from && !m.from.toLowerCase().includes(from)) return false;
    if (to && !m.to.toLowerCase().includes(to)) return false;
    if (subject && !m.subject.toLowerCase().includes(subject)) return false;
    if (body && !m.bodyText.toLowerCase().includes(body)) return false;
    if (attachment && !attachmentHay(m).toLowerCase().includes(attachment)) return false;
    if (hasAttachment && !(m.attachments || []).length) return false;
    if (messageId && (m.messageId || '').toLowerCase() !== messageId) return false;
    const t = m.date ? new Date(m.date).getTime() : NaN;
    if (!isNaN(after) && (isNaN(t) || t < after)) return false;
    if (!isNaN(before) && (isNaN(t) || t > before)) return false;
    return true;
  }).sort((a, b) => (b.date || b.ingestedAt).localeCompare(a.date || a.ingestedAt));
}

// --- Retention + integrity jobs --------------------------------------------

function runRetention(state: ArchiveState, actor: string,
                      inScope: (m: ArchivedMessage) => boolean,
                      dryRun = false, auditInstance = 'default') {
  const now = Date.now();
  let purged = 0, heldSkipped = 0, notExpired = 0;
  const purgedIds: string[] = [];
  state.messages = state.messages.filter((m) => {
    if (!inScope(m)) return true;
    const expired = m.retentionUntil && new Date(m.retentionUntil).getTime() <= now;
    if (!expired) { notExpired++; return true; }
    if (holdsFor(state, m).length > 0) { heldSkipped++; return true; }
    purged++; purgedIds.push(m.id);
    return dryRun; // dry run keeps everything
  });
  const result = {
    at: nowIso(), actor, dryRun,
    purged: dryRun ? 0 : purged, wouldPurge: dryRun ? purged : purged,
    heldSkipped, notExpired, purgedIds: purgedIds.slice(0, 100),
    remaining: state.messages.length,
  };
  if (!dryRun) {
    audit(state, actor, 'archive.retention.run', auditInstance,
      `Retention job purged ${purged}, held-skipped ${heldSkipped}, not-expired ${notExpired}.`);
  }
  return result;
}

function verifyMessage(m: ArchivedMessage): { ok: boolean; problems: string[] } {
  const problems: string[] = [];
  const raw = Buffer.from(m.rawBase64, 'base64').toString('utf8');
  if (sha256Hex(normalizeRaw(raw)) !== m.hash) problems.push('content hash mismatch');
  try {
    const parsed = parseEml(raw);
    if ((parsed.messageId || '') !== (m.messageId || '')) problems.push('Message-ID mismatch');
    const stored = (m.attachments || []).map((a) => `${a.filename}:${a.sha256}`).sort();
    const fresh = parsed.attachments.map((a) => `${a.filename}:${a.sha256}`).sort();
    if (JSON.stringify(stored) !== JSON.stringify(fresh)) {
      problems.push('attachment inventory mismatch');
    }
  } catch { problems.push('message no longer parses'); }
  return { ok: problems.length === 0, problems };
}

function runIntegrity(state: ArchiveState, actor: string,
                      inScope: (m: ArchivedMessage) => boolean, limit = 1000,
                      auditInstance = 'default') {
  const started = Date.now();
  const targets = state.messages.filter(inScope).slice(0, Math.min(Math.max(limit, 1), 5000));
  const failed: Array<Record<string, any>> = [];
  for (const m of targets) {
    const check = verifyMessage(m);
    if (!check.ok) failed.push({ id: m.id, messageId: m.messageId, problems: check.problems });
  }
  const run = {
    id: uid('integrity'), at: nowIso(), actor,
    checked: targets.length, ok: targets.length - failed.length,
    failedCount: failed.length, failed: failed.slice(0, 100),
    durationMs: Date.now() - started,
    totalMessages: state.messages.filter(inScope).length,
    truncated: state.messages.filter(inScope).length > targets.length,
  };
  state.integrityRuns!.push(run);
  if (state.integrityRuns!.length > 50) state.integrityRuns = state.integrityRuns!.slice(-50);
  audit(state, actor, 'archive.integrity.run', auditInstance,
    `Integrity job checked ${run.checked}, ok ${run.ok}, failed ${run.failedCount}.`);
  return run;
}

function buildManifest(state: ArchiveState, found: ArchivedMessage[],
                       total: number, format: string, actor: string,
                       query: Record<string, any>) {
  const messages = found.map((m) => ({
    id: m.id, messageId: m.messageId, hash: m.hash,
    from: m.from, to: m.to, subject: m.subject, date: m.date,
    sizeBytes: m.sizeBytes, retentionUntil: m.retentionUntil,
    legalHoldIds: holdsFor(state, m).map((h) => h.id),
    attachments: (m.attachments || []).map((a) => ({
      filename: a.filename, contentType: a.contentType,
      sizeBytes: a.sizeBytes, sha256: a.sha256,
    })),
  }));
  const manifest: Record<string, any> = {
    exportId: uid('export'), generatedAt: nowIso(), generatedBy: actor,
    format, total, exported: found.length, truncated: total > found.length,
    query: {
      q: cleanStr(query.q, 500), from: cleanStr(query.from, 200),
      to: cleanStr(query.to, 200), subject: cleanStr(query.subject, 500),
      attachment: cleanStr(query.attachment, 500),
      after: cleanStr(query.after, 100), before: cleanStr(query.before, 100),
    },
    messages,
  };
  manifest.manifestHash = sha256Hex(JSON.stringify({ ...manifest }));
  return manifest;
}

// --- Minimal IMAP client ----------------------------------------------------

// Phase 39: a misbehaving/compromised IMAP server (or a mailbox with
// huge messages) must not OOM the console. Per-message cap matches the
// 25 MB upload cap; total + line-buffer caps bound the whole sync.
const IMAP_MAX_MESSAGE_BYTES = 25 * 1024 * 1024;
const IMAP_MAX_TOTAL_BYTES = 128 * 1024 * 1024;
const IMAP_MAX_LINE_BYTES = 1024 * 1024;
async function imapFetchAll(cfg: ArchiveState['imap'], password: string, limit: number): Promise<string[]> {
  return new Promise((resolve, reject) => {
    const socket: net.Socket = cfg.secure
      ? tls.connect({ host: cfg.host, port: cfg.port, servername: cfg.host })
      : net.connect({ host: cfg.host, port: cfg.port });
    let buffer = '';
    let stage = 0;
    const messages: string[] = [];
    let totalBytes = 0;
    let settled = false;
    const fail = (e: Error) => {
      if (settled) return; settled = true;
      clearTimeout(timer); socket.destroy(); reject(e);
    };
    const timer = setTimeout(() => fail(new Error('IMAP sync timed out.')), 60_000);
    const quote = (s: string) => `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
    const send = (line: string) => socket.write(line + '\r\n');

    socket.on('error', (e) => fail(e));
    socket.on('data', (chunk) => {
      if (settled) return;
      buffer += chunk.toString('utf8');
      if (buffer.length > IMAP_MAX_MESSAGE_BYTES + IMAP_MAX_LINE_BYTES) {
        fail(new Error('IMAP response exceeds the size cap; sync refused.'));
        return;
      }
      const lines = buffer.split('\r\n');
      // Keep the partial tail for the next chunk unless a FETCH literal is complete.
      if (stage === 3) {
        // Parse "* n FETCH (BODY[] {len}\r\n<raw>)" literals from the buffer.
        let consumed = true;
        while (consumed) {
          consumed = false;
          const m = /\{(\d+)\}\r\n/.exec(buffer);
          if (m) {
            const start = m.index + m[0].length;
            const len = parseInt(m[1], 10);
            if (!Number.isSafeInteger(len) || len > IMAP_MAX_MESSAGE_BYTES) {
              fail(new Error(
                `IMAP message of ${m[1]} bytes exceeds the 25 MB per-message cap; sync refused.`));
              return;
            }
            if (buffer.length >= start + len) {
              totalBytes += len;
              if (totalBytes > IMAP_MAX_TOTAL_BYTES || messages.length >= limit) {
                fail(new Error('IMAP sync exceeds the total size/count cap; sync refused.'));
                return;
              }
              messages.push(buffer.slice(start, start + len));
              buffer = buffer.slice(start + len);
              consumed = true;
            }
          }
        }
        if (/\r\nA004 (OK|NO|BAD)/.test(buffer) || buffer.startsWith('A004 ')) {
          send('A005 LOGOUT');
          stage = 4;
        }
        return;
      }
      buffer = lines.pop() || '';
      if (buffer.length > IMAP_MAX_LINE_BYTES) {
        fail(new Error('IMAP response line exceeds the size cap; sync refused.'));
        return;
      }
      for (const line of lines) {
        if (stage === 0 && line.startsWith('* OK')) {
          send(`A001 LOGIN ${quote(cfg.user)} ${quote(password)}`); stage = 1;
        } else if (stage === 1 && line.startsWith('A001 ')) {
          if (!line.startsWith('A001 OK')) { fail(new Error(`IMAP login failed: ${line.slice(0, 200)}`)); return; }
          send(`A002 SELECT ${quote(cfg.mailbox || 'INBOX')}`); stage = 2;
        } else if (stage === 2 && line.startsWith('A002 ')) {
          if (!line.startsWith('A002 OK')) { fail(new Error(`IMAP SELECT failed: ${line.slice(0, 200)}`)); return; }
          send('A003 SEARCH ALL'); stage = 25 as any;
        } else if ((stage as any) === 25 && line.startsWith('* SEARCH')) {
          const ids = line.replace('* SEARCH', '').trim().split(/\s+/).filter(Boolean).slice(-limit);
          (socket as any)._ids = ids;
        } else if ((stage as any) === 25 && line.startsWith('A003 ')) {
          const ids: string[] = (socket as any)._ids || [];
          if (ids.length === 0) { send('A005 LOGOUT'); stage = 4; }
          else { buffer = ''; send(`A004 FETCH ${ids.join(',')} (BODY.PEEK[])`); stage = 3; }
        } else if (stage === 4 && (line.startsWith('A005 ') || line.startsWith('* BYE'))) {
          if (!settled) { settled = true; clearTimeout(timer); socket.end(); resolve(messages); }
        }
      }
    });
  });
}

// --- Routes -----------------------------------------------------------------

let archiveJobsStarted = false;
let archiveTickRunning = false;

export function registerArchiveRoutes(app: Express, _ctx: SuitesContext): void {
  const gate = requireFeature('emailArchiving');
  if (!archiveJobsStarted) {
    archiveJobsStarted = true;
    const timer = setInterval(() => {
      // Phase 45: single-flight -- a slow retention/integrity mutate
      // must not stack overlapping ticks behind it in the store queue.
      if (archiveTickRunning) return;
      archiveTickRunning = true;
      mutateState((s) => {
        const now = Date.now();
        for (const [job, run] of [
          [s.retentionJob!, () => runRetention(s, 'system', () => true)],
          [s.integrityJob!, () => runIntegrity(s, 'system', () => true)],
        ] as Array<[JobConfig, () => Record<string, any>]>) {
          if (job.enabled && job.nextRunAt &&
              new Date(job.nextRunAt).getTime() <= now) {
            job.lastResult = run();
            job.lastRunAt = nowIso();
            job.nextRunAt = new Date(
              now + Math.max(job.intervalHours, 1) * 3600_000).toISOString();
          }
        }
      }).catch(() => undefined)
        .finally(() => { archiveTickRunning = false; });
    }, 60_000);
    timer.unref?.();
  }

  app.get('/api/archive/status', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    const msgs = scopedAdd(req, state.messages);
    res.json({
      messages: msgs.length,
      totalBytes: msgs.reduce((n: number, m: any) => n + m.sizeBytes, 0),
      policies: scopedAdd(req, state.policies).length,
      activeLegalHolds: scopedAdd(req, state.holds).filter((h: any) => h.active).length,
      messagesWithAttachments: msgs.filter((m: any) => (m.attachments || []).length > 0).length,
      attachments: msgs.reduce((n: number, m: any) => n + (m.attachments || []).length, 0),
      webhookConfigured: state.webhookTokens!.some(
        (t) => !t.revoked && inScopeAdd(req, t)),
      webhookTokens: state.webhookTokens!.filter(
        (t) => !t.revoked && inScopeAdd(req, t)).length,
      retentionJob: state.retentionJob,
      integrityJob: state.integrityJob,
      lastIntegrityRun: state.integrityRuns![state.integrityRuns!.length - 1] || null,
      auditEntries: scopedAdd(req, state.audit!).length,
      imap: req.auth?.role === 'admin' ? { ...state.imap, passwordStored: false } : { configured: !!state.imap.host, passwordStored: false },
      storage: 'app_database_base64',
      limits: 'Raw messages are stored in the app database; very large mailboxes should move ' +
        'to object storage (needs-Gustavo storage decision). Uploads capped at 25 MB.',
    });
  }));

  // Retention policies
  app.get('/api/archive/policies', gate, asyncRoute(async (req: any, res) => {
    res.json(scopedAdd(req, (await loadState()).policies));
  }));
  app.post('/api/archive/policies', gate, requireAdmin, asyncRoute(async (req, res) => {
    const retentionDays = Number(req.body?.retentionDays);
    if (!cleanStr(req.body?.name, 200) || !Number.isFinite(retentionDays) || retentionDays < 1) {
      res.status(400).json({ error: 'name and retentionDays (>=1) are required.' }); return;
    }
    const policy: RetentionPolicy = {
      id: uid('ret'), instanceId: createInstanceAdd(req, req.body?.instanceId),
      name: cleanStr(req.body.name, 200),
      retentionDays: Math.floor(retentionDays),
      matchDomain: cleanStr(req.body.matchDomain, 200).toLowerCase(),
      createdAt: nowIso(), createdBy: actorOf(req),
    };
    await mutateState((s) => {
      s.policies.push(policy);
      audit(s, actorOf(req), 'archive.policy.create', recInstance(policy),
        `Retention policy ${policy.id} (${policy.name}, ${policy.retentionDays}d) created.`);
    });
    res.status(201).json(policy);
  }));
  app.delete('/api/archive/policies/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    await mutateState((s) => { s.policies = s.policies.filter((p) => !(p.id === req.params.id && inScopeAdd(req, p))); });
    res.json({ success: true, note: 'Existing messages keep the retention date stamped at ingest.' });
  }));

  // Legal holds
  app.get('/api/archive/legal-holds', gate, asyncRoute(async (req: any, res) => {
    res.json(scopedAdd(req, (await loadState()).holds));
  }));
  app.post('/api/archive/legal-holds', gate, requireAdmin, asyncRoute(async (req, res) => {
    if (!cleanStr(req.body?.name, 200)) {
      res.status(400).json({ error: 'name is required.' }); return;
    }
    const hold: LegalHold = {
      id: uid('hold'), instanceId: createInstanceAdd(req, req.body?.instanceId),
      name: cleanStr(req.body.name, 200),
      reason: cleanStr(req.body.reason, 1000),
      matchQuery: cleanStr(req.body.matchQuery, 500),
      active: true, createdAt: nowIso(), createdBy: actorOf(req), releasedAt: null,
    };
    const affected = await mutateState((s) => {
      s.holds.push(hold);
      const n = s.messages.filter((m) => holdsFor(s, m).some((h) => h.id === hold.id)).length;
      audit(s, actorOf(req), 'archive.legal-hold.create', recInstance(hold),
        `Legal hold ${hold.id} (${hold.name}) created; ${n} message(s) currently held. ` +
        'Held messages cannot be deleted or exported.');
      return n;
    });
    res.status(201).json({ ...hold, messagesCurrentlyHeld: affected });
  }));
  app.post('/api/archive/legal-holds/:id/release', gate, requireAdmin, asyncRoute(async (req, res) => {
    const hold = await mutateState((s) => {
      const h = s.holds.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (h) {
        h.active = false; h.releasedAt = nowIso();
        audit(s, actorOf(req), 'archive.legal-hold.release', recInstance(h),
          `Legal hold ${h.id} (${h.name}) released.`);
      }
      return h || null;
    });
    if (!hold) { res.status(404).json({ error: 'Legal hold not found.' }); return; }
    res.json(hold);
  }));

  // Ingestion: JSON .eml / mbox
  app.post('/api/archive/messages', gate, asyncRoute(async (req, res) => {
    const raw = typeof req.body?.raw === 'string' ? req.body.raw
      : typeof req.body?.eml === 'string' ? req.body.eml : '';
    const mbox = typeof req.body?.mbox === 'string' ? req.body.mbox : '';
    if (!raw && !mbox) {
      res.status(400).json({ error: 'Provide raw/eml (single message) or mbox (multiple messages).' });
      return;
    }
    const raws = mbox ? splitMbox(mbox) : [raw];
    const results = await mutateState((s) =>
      raws.slice(0, 1000).map((r) => ingestRaw(s, r, mbox ? 'mbox_upload' : 'eml_upload', actorOf(req), createInstanceAdd(req, req.body?.instanceId))));
    res.status(201).json({
      received: raws.length,
      archived: results.filter((r) => r.status === 'archived').length,
      duplicates: results.filter((r) => r.status === 'duplicate').length,
      results,
    });
  }));

  // Ingestion: text/plain upload (larger cap than the JSON body limit)
  app.post('/api/archive/upload', gate,
    express.text({ type: ['text/plain', 'message/rfc822'], limit: '25mb' }),
    asyncRoute(async (req, res) => {
      const content = typeof req.body === 'string' ? req.body : '';
      if (!content) { res.status(400).json({ error: 'Empty upload body.' }); return; }
      const format = cleanStr(req.query.format as string, 20).toLowerCase();
      const raws = format === 'mbox' ? splitMbox(content) : [content];
      const results = await mutateState((s) =>
        raws.slice(0, 1000).map((r) => ingestRaw(s, r, format === 'mbox' ? 'mbox_upload' : 'eml_upload', actorOf(req), createInstanceAdd(req, req.query?.instanceId))));
      res.status(201).json({
        received: raws.length,
        archived: results.filter((r) => r.status === 'archived').length,
        duplicates: results.filter((r) => r.status === 'duplicate').length,
        results,
      });
    }));

  // Journaling webhook tokens: one (or more) per instance; creating a token
  // for one instance never invalidates another instance's token.
  app.post('/api/archive/webhook-token', gate, requireAdmin, asyncRoute(async (req: any, res) => {
    const token = `eoh_arc_${crypto.randomBytes(24).toString('base64url')}`;
    const instanceId = createInstanceAdd(req, req.body?.instanceId);
    const record: WebhookToken = {
      id: uid('arctok'), instanceId,
      label: cleanStr(req.body?.label, 200) || 'Journaling webhook',
      tokenHash: sha256Hex(token),
      createdAt: nowIso(), createdBy: actorOf(req), revoked: false,
      lastUsedAt: null, uses: 0,
    };
    await mutateState((s) => {
      s.webhookTokens!.push(record);
      audit(s, actorOf(req), 'archive.webhook-token.create', instanceId,
        `Webhook token ${record.id} (${record.label}) created for instance ${instanceId}.`);
    });
    res.status(201).json({
      id: record.id, token, instanceId, header: 'x-archive-token',
      endpoint: 'POST /api/archive/ingest/webhook',
      replayProtection: 'Optional but recommended: send x-archive-timestamp ' +
        '(unix seconds), x-archive-nonce (unique per delivery) and ' +
        'x-archive-signature = hex HMAC-SHA256(token, "<timestamp>.<nonce>.<raw body>"). ' +
        'Timestamps older than 5 minutes and reused nonces are rejected. ' +
        'Alternatively send an idempotency-key header: a replay with the same ' +
        'key and body returns the original result; same key, different body is 409.',
      note: 'Shown once; only its hash is stored. Point mail journaling at this endpoint. ' +
        'Other instances\' tokens are unaffected.',
    });
  }));

  app.get('/api/archive/webhook-tokens', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    res.json(state.webhookTokens!
      .filter((t) => inScopeAdd(req, t))
      .map(({ tokenHash: _omit, ...t }) => t));
  }));

  app.delete('/api/archive/webhook-tokens/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const found = await mutateState((s) => {
      const t = s.webhookTokens!.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!t) return false;
      t.revoked = true;
      if (s.webhookTokenHash === t.tokenHash) s.webhookTokenHash = '';
      audit(s, actorOf(req), 'archive.webhook-token.revoke', recInstance(t),
        `Webhook token ${t.id} revoked.`);
      return true;
    });
    if (!found) { res.status(404).json({ error: 'Webhook token not found.' }); return; }
    res.json({ success: true, revoked: true });
  }));

  app.post('/api/archive/ingest/webhook',
    express.text({ type: ['text/plain', 'message/rfc822'], limit: '25mb' }),
    asyncRoute(async (req, res) => {
      const state = await loadState();
      const presented = cleanStr(req.get('x-archive-token'), 200);
      const tokenRecord = presented
        ? state.webhookTokens!.find((t) => !t.revoked &&
            timingSafeEqualStr(sha256Hex(presented), t.tokenHash))
        : undefined;
      if (!tokenRecord) {
        res.status(401).json({ error: 'Invalid archive webhook token.' }); return;
      }
      const raw = typeof req.body === 'string' && req.body
        ? req.body
        : (typeof (req.body as any)?.raw === 'string' ? (req.body as any).raw : '');
      if (!raw) { res.status(400).json({ error: 'Message body is required (raw .eml text or JSON {raw}).' }); return; }
      const bodyHash = sha256Hex(normalizeRaw(raw));
      const instanceId = tokenRecord.instanceId || 'default';

      // Replay protection 1: HMAC timestamp + nonce (all-or-nothing).
      const tsHeader = cleanStr(req.get('x-archive-timestamp'), 50);
      const nonce = cleanStr(req.get('x-archive-nonce'), 200);
      const signature = cleanStr(req.get('x-archive-signature'), 200).toLowerCase();
      if (tsHeader || nonce || signature) {
        if (!tsHeader || !nonce || !signature) {
          res.status(400).json({ error: 'x-archive-timestamp, x-archive-nonce and x-archive-signature must be sent together.' });
          return;
        }
        const ts = Number(tsHeader);
        if (!Number.isFinite(ts) || Math.abs(Date.now() / 1000 - ts) > 300) {
          res.status(401).json({ error: 'Webhook timestamp outside the 5-minute replay window.' });
          return;
        }
        const expected = crypto.createHmac('sha256', presented)
          .update(`${tsHeader}.${nonce}.${raw}`).digest('hex');
        if (!timingSafeEqualStr(signature, expected)) {
          res.status(401).json({ error: 'Invalid webhook signature.' }); return;
        }
        const nonceHash = sha256Hex(`${tokenRecord.id}:${nonce}`);
        const replay = await mutateState((s) => {
          if (s.webhookDeliveries!.some((d) => d.nonceHash === nonceHash)) return true;
          s.webhookDeliveries!.push({
            id: uid('delivery'), nonceHash, instanceId, bodyHash, at: nowIso(),
            expiresAt: new Date(Date.now() + 3600_000).toISOString(),
          });
          return false;
        });
        if (replay) {
          res.status(409).json({ error: 'Webhook nonce already used; replay rejected.' });
          return;
        }
      }

      // Replay protection 2: idempotency key.
      const idempotencyKey = cleanStr(req.get('idempotency-key'), 200);
      if (idempotencyKey) {
        const keyHash = sha256Hex(`${tokenRecord.id}:${idempotencyKey}`);
        const prior = (await loadState()).webhookDeliveries!
          .find((d) => d.keyHash === keyHash);
        if (prior) {
          if (prior.bodyHash !== bodyHash) {
            res.status(409).json({ error: 'Idempotency key already used with a different message body.' });
            return;
          }
          res.status(200).json({ ...prior.result, replayed: true });
          return;
        }
        const result = await mutateState((s) => {
          const r = ingestRaw(s, raw, 'journaling_webhook', 'webhook', instanceId);
          const t = s.webhookTokens!.find((x) => x.id === tokenRecord.id);
          if (t) { t.uses += 1; t.lastUsedAt = nowIso(); }
          s.webhookDeliveries!.push({
            id: uid('delivery'), keyHash, instanceId, bodyHash, result: r,
            at: nowIso(), expiresAt: new Date(Date.now() + 7 * 24 * 3600_000).toISOString(),
          });
          audit(s, 'webhook', 'archive.webhook.ingest', instanceId,
            `Journaling delivery ${r.status} (${r.id}) via token ${tokenRecord.id}.`);
          return r;
        });
        res.status(201).json(result);
        return;
      }

      const result = await mutateState((s) => {
        const r = ingestRaw(s, raw, 'journaling_webhook', 'webhook', instanceId);
        const t = s.webhookTokens!.find((x) => x.id === tokenRecord.id);
        if (t) { t.uses += 1; t.lastUsedAt = nowIso(); }
        audit(s, 'webhook', 'archive.webhook.ingest', instanceId,
          `Journaling delivery ${r.status} (${r.id}) via token ${tokenRecord.id}.`);
        return r;
      });
      res.status(201).json(result);
    }));

  // IMAP configuration + sync (password never stored)
  app.put('/api/archive/imap', gate, requireMasterAdmin, asyncRoute(async (req, res) => {
    const imap = await mutateState((s) => {
      s.imap = {
        host: cleanStr(req.body?.host, 300),
        port: Math.min(Math.max(Number(req.body?.port) || 993, 1), 65535),
        secure: req.body?.secure !== false,
        user: cleanStr(req.body?.user, 300),
        mailbox: cleanStr(req.body?.mailbox, 200) || 'INBOX',
      };
      return s.imap;
    });
    res.json({ ...imap, passwordStored: false });
  }));

  app.post('/api/archive/imap/sync', gate, requireMasterAdmin, asyncRoute(async (req, res) => {
    const state = await loadState();
    if (!state.imap.host || !state.imap.user) {
      res.status(400).json({ error: 'IMAP host/user are not configured (PUT /api/archive/imap first).' });
      return;
    }
    const password = cleanStr(req.body?.password, 500) || process.env.ARCHIVE_IMAP_PASSWORD || '';
    if (!password) {
      res.status(400).json({
        error: 'IMAP password required: pass it in this request or set ARCHIVE_IMAP_PASSWORD. It is never stored.',
      });
      return;
    }
    const limit = Math.min(Math.max(Number(req.body?.limit) || 100, 1), 500);
    let raws: string[];
    try {
      raws = await imapFetchAll(state.imap, password, limit);
    } catch (e) {
      res.status(502).json({ error: `IMAP sync failed: ${e instanceof Error ? e.message : String(e)}` });
      return;
    }
    const results = await mutateState((s) =>
      raws.map((r) => ingestRaw(s, r, 'imap_sync', actorOf(req), createInstanceAdd(req, req.body?.instanceId))));
    res.json({
      fetched: raws.length,
      archived: results.filter((r) => r.status === 'archived').length,
      duplicates: results.filter((r) => r.status === 'duplicate').length,
    });
  }));

  // Search / read / export
  app.get('/api/archive/messages', gate, asyncRoute(async (req, res) => {
    const state = await loadState();
    const found = searchMessages(state, req.query as Record<string, any>, req);
    const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 500);
    res.json({ total: found.length, messages: found.slice(0, limit).map((m) => publicMessage(state, m)) });
  }));

  app.get('/api/archive/messages/:id', gate, asyncRoute(async (req, res) => {
    const state = await loadState();
    const m = state.messages.find((x) => x.id === req.params.id && inScopeAdd(req, x));
    if (!m) { res.status(404).json({ error: 'Message not found.' }); return; }
    res.json(publicMessage(state, m, true));
  }));

  app.get('/api/archive/messages/:id/eml', gate, asyncRoute(async (req, res) => {
    const state = await loadState();
    const m = state.messages.find((x) => x.id === req.params.id && inScopeAdd(req, x));
    if (!m) { res.status(404).json({ error: 'Message not found.' }); return; }
    const holds = holdsFor(state, m);
    if (holds.length > 0) {
      res.status(403).json({
        error: `Message is under legal hold (${holds.map((h) => h.name).join(', ')}); export blocked.`,
        legalHoldIds: holds.map((h) => h.id),
      });
      return;
    }
    const raw = Buffer.from(m.rawBase64, 'base64').toString('utf8');
    // Integrity check on every export (hash is over the normalized form).
    if (sha256Hex(normalizeRaw(raw)) !== m.hash) {
      res.status(500).json({ error: 'Integrity check failed for this archived message.' }); return;
    }
    res.setHeader('Content-Type', 'message/rfc822');
    res.setHeader('Content-Disposition', `attachment; filename="${m.id}.eml"`);
    res.send(raw);
  }));

  app.post('/api/archive/export', gate, asyncRoute(async (req, res) => {
    const state = await loadState();
    const foundAll = searchMessages(state, req.body || {}, req);
    const found = foundAll.slice(0, 500);
    const format = cleanStr(req.body?.format, 20).toLowerCase() || 'mbox';
    if (!['mbox', 'json', 'manifest'].includes(format)) {
      res.status(400).json({ error: 'format must be mbox, json, or manifest.' }); return;
    }
    // Legal hold blocks export of any held message in the selection.
    const held = found.filter((m) => holdsFor(state, m).length > 0);
    if (held.length > 0) {
      await mutateState((s) => {
        audit(s, actorOf(req), 'archive.export.blocked',
          createInstanceAdd(req, req.body?.instanceId),
          `Export blocked: ${held.length} of ${found.length} selected message(s) under legal hold.`);
      });
      res.status(403).json({
        error: `${held.length} selected message(s) are under legal hold; export blocked. ` +
          'Narrow the search to exclude held messages or release the hold.',
        heldMessageIds: held.map((m) => m.id),
        legalHoldIds: [...new Set(held.flatMap((m) => holdsFor(state, m).map((h) => h.id)))],
      });
      return;
    }
    // Integrity-verify everything being exported.
    const corrupt = found.filter((m) => !verifyMessage(m).ok);
    if (corrupt.length > 0) {
      res.status(500).json({
        error: 'Integrity check failed for selected message(s); export blocked.',
        failedMessageIds: corrupt.map((m) => m.id),
      });
      return;
    }
    const manifest = buildManifest(state, found, foundAll.length, format,
      actorOf(req), req.body || {});
    await mutateState((s) => {
      s.exports!.push(manifest);
      if (s.exports!.length > 100) s.exports = s.exports!.slice(-100);
      audit(s, actorOf(req), 'archive.export',
        createInstanceAdd(req, req.body?.instanceId),
        `Export ${manifest.exportId} (${format}): ${found.length}/${foundAll.length} ` +
        `message(s), manifestHash=${manifest.manifestHash.slice(0, 16)}…`);
    });
    if (format === 'manifest') { res.json(manifest); return; }
    if (format === 'json') {
      res.json({
        total: foundAll.length, exported: found.length,
        truncated: foundAll.length > found.length, manifest,
        messages: found.map((m) => publicMessage(state, m, true)),
      });
      return;
    }
    // mboxo escaping (phase 37): a body line starting "From " would
    // otherwise split the export into a forged extra message.
    const mbox = found.map((m) =>
      `From archive@eyeofhorus ${new Date(m.date || m.ingestedAt).toUTCString()}\n` +
      Buffer.from(m.rawBase64, 'base64').toString('utf8')
        .replace(/^(>*From )/gm, '>$1')).join('\n');
    res.setHeader('Content-Type', 'application/mbox');
    res.setHeader('Content-Disposition', 'attachment; filename="eyeofhorus-archive.mbox"');
    res.setHeader('X-Archive-Export-Id', manifest.exportId);
    res.setHeader('X-Archive-Manifest-Sha256', manifest.manifestHash);
    res.send(mbox);
  }));

  app.get('/api/archive/exports/:id/manifest', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    const manifest = state.exports!.find((e) => e.exportId === req.params.id);
    if (!manifest) { res.status(404).json({ error: 'Export manifest not found.' }); return; }
    res.json(manifest);
  }));

  // Retention job (scheduled + manual) and integrity job.
  app.get('/api/archive/retention-job', gate, asyncRoute(async (_req, res) => {
    res.json((await loadState()).retentionJob);
  }));
  app.put('/api/archive/retention-job', gate, requireMasterAdmin, asyncRoute(async (req, res) => {
    const job = await mutateState((s) => {
      if (req.body?.enabled !== undefined) s.retentionJob!.enabled = req.body.enabled === true;
      if (req.body?.intervalHours !== undefined) {
        s.retentionJob!.intervalHours =
          Math.min(Math.max(Number(req.body.intervalHours) || 24, 1), 24 * 30);
        s.retentionJob!.nextRunAt = new Date(
          Date.now() + s.retentionJob!.intervalHours * 3600_000).toISOString();
      }
      audit(s, actorOf(req), 'archive.retention-job.update',
        createInstanceAdd(req, req.body?.instanceId),
        `Retention job enabled=${s.retentionJob!.enabled} interval=${s.retentionJob!.intervalHours}h.`);
      return s.retentionJob;
    });
    res.json(job);
  }));
  app.post('/api/archive/retention-job/run', gate, requireMasterAdmin, asyncRoute(async (req: any, res) => {
    const dryRun = req.body?.dryRun === true;
    const result = await mutateState((s) => {
      const r = runRetention(s, actorOf(req), (m) => inScopeAdd(req, m), dryRun,
        createInstanceAdd(req, req.body?.instanceId));
      if (!dryRun) {
        s.retentionJob!.lastRunAt = nowIso();
        s.retentionJob!.lastResult = r;
        s.retentionJob!.nextRunAt = new Date(
          Date.now() + Math.max(s.retentionJob!.intervalHours, 1) * 3600_000).toISOString();
      }
      return r;
    });
    res.json({ success: true, ...result });
  }));

  app.get('/api/archive/integrity', gate, asyncRoute(async (_req, res) => {
    const state = await loadState();
    res.json({
      job: state.integrityJob,
      runs: state.integrityRuns!.slice(-20).reverse(),
    });
  }));
  app.put('/api/archive/integrity-job', gate, requireMasterAdmin, asyncRoute(async (req, res) => {
    const job = await mutateState((s) => {
      if (req.body?.enabled !== undefined) s.integrityJob!.enabled = req.body.enabled === true;
      if (req.body?.intervalHours !== undefined) {
        s.integrityJob!.intervalHours =
          Math.min(Math.max(Number(req.body.intervalHours) || 24, 1), 24 * 30);
        s.integrityJob!.nextRunAt = new Date(
          Date.now() + s.integrityJob!.intervalHours * 3600_000).toISOString();
      }
      audit(s, actorOf(req), 'archive.integrity-job.update',
        createInstanceAdd(req, req.body?.instanceId),
        `Integrity job enabled=${s.integrityJob!.enabled} interval=${s.integrityJob!.intervalHours}h.`);
      return s.integrityJob;
    });
    res.json(job);
  }));
  app.post('/api/archive/integrity/run', gate, requireMasterAdmin, asyncRoute(async (req: any, res) => {
    const run = await mutateState((s) => {
      const r = runIntegrity(s, actorOf(req), (m) => inScopeAdd(req, m),
        Number(req.body?.limit) || 1000, createInstanceAdd(req, req.body?.instanceId));
      s.integrityJob!.lastRunAt = nowIso();
      s.integrityJob!.lastResult = r;
      s.integrityJob!.nextRunAt = new Date(
        Date.now() + Math.max(s.integrityJob!.intervalHours, 1) * 3600_000).toISOString();
      return r;
    });
    res.json({ success: true, run });
  }));

  app.get('/api/archive/audit', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    const limit = Math.min(Math.max(Number(req.query.limit) || 200, 1), 1000);
    res.json(scopedAdd(req, state.audit!).slice(-limit).reverse());
  }));

  // Immutable retention: delete only after retention expiry and with no hold.
  app.delete('/api/archive/messages/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const state = await loadState();
    const m = state.messages.find((x) => x.id === req.params.id && inScopeAdd(req, x));
    if (!m) { res.status(404).json({ error: 'Message not found.' }); return; }
    const holds = holdsFor(state, m);
    if (holds.length > 0) {
      res.status(403).json({ error: `Message is under legal hold (${holds.map((h) => h.name).join(', ')}); deletion blocked.` });
      return;
    }
    if (m.retentionUntil && new Date(m.retentionUntil).getTime() > Date.now()) {
      res.status(403).json({ error: `Retention policy keeps this message until ${m.retentionUntil}; deletion blocked.` });
      return;
    }
    await mutateState((s) => {
      s.messages = s.messages.filter((x) => x.id !== m.id);
      audit(s, actorOf(req), 'archive.message.delete', recInstance(m),
        `Message ${m.id} deleted after retention expiry.`);
    });
    res.json({ success: true, deleted: m.id });
  }));

  app.post('/api/archive/purge-expired', gate, requireMasterAdmin, asyncRoute(async (req: any, res) => {
    const result = await mutateState((s) => {
      const r = runRetention(s, actorOf(req), (m) => inScopeAdd(req, m), false,
        createInstanceAdd(req, undefined));
      return { ...r, remaining: scopedAdd(req, s.messages).length };
    });
    res.json({ success: true, ...result });
  }));
}
