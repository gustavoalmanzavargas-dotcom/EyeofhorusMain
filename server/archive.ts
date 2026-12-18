import crypto from 'crypto';
import net from 'net';
import tls from 'tls';
import express, { type Express, type Request } from 'express';
import { requireFeature } from './suites';
import {
  KvStore, actorOf, asyncRoute, cleanStr, nowIso, requireAdmin,
  sha256Hex, timingSafeEqualStr, uid, type SuitesContext,
} from './suitesStore';
import { recInstance, inScopeAdd, scopedAdd, createInstanceAdd } from './additionsShared';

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

interface ArchivedMessage {
  instanceId?: string;
  id: string; hash: string; messageId: string;
  from: string; to: string; cc: string; subject: string;
  date: string; bodyText: string; sizeBytes: number;
  source: string; ingestedAt: string; ingestedBy: string;
  retentionPolicyId: string | null; retentionUntil: string | null;
  rawBase64: string;
}

interface ArchiveState {
  policies: RetentionPolicy[]; holds: LegalHold[];
  messages: ArchivedMessage[];
  webhookTokenHash: string;
  webhookInstanceId?: string;
  imap: { host: string; port: number; secure: boolean; user: string; mailbox: string };
}

const store = new KvStore<ArchiveState>('ws5.archive', () => ({
  policies: [], holds: [], messages: [], webhookTokenHash: '',
  imap: { host: '', port: 993, secure: true, user: '', mailbox: 'INBOX' },
}));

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
      const { headers: ph, body: pb } = parseHeaders(part.replace(/^\r?\n/, ''));
      if (/text\/plain/i.test(ph['content-type'] || 'text/plain')) {
        return decodeBody(ph, pb).trim();
      }
    }
    return '';
  }
  return decodeBody(headers, body).trim();
}

function decodeBody(headers: Record<string, string>, body: string): string {
  const encoding = (headers['content-transfer-encoding'] || '').toLowerCase();
  try {
    if (encoding === 'base64') return Buffer.from(body.replace(/\s/g, ''), 'base64').toString('utf8');
    if (encoding === 'quoted-printable') {
      return Buffer.from(body.replace(/=\r?\n/g, '').replace(/=([0-9A-Fa-f]{2})/g,
        (_m, h) => String.fromCharCode(parseInt(h, 16))), 'binary').toString('utf8');
    }
  } catch { /* fall through to raw */ }
  return body;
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
  const existing = state.messages.find((m) => m.hash === hash && recInstance(m) === instanceId);
  if (existing) return { status: 'duplicate' as const, id: existing.id, hash };
  const parsed = parseEml(raw);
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
  return { status: 'archived' as const, id: message.id, hash };
}

function holdsFor(state: ArchiveState, m: ArchivedMessage): LegalHold[] {
  const hay = `${m.from} ${m.to} ${m.subject} ${m.bodyText}`.toLowerCase();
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
  const after = query.after ? new Date(String(query.after)).getTime() : NaN;
  const before = query.before ? new Date(String(query.before)).getTime() : NaN;
  return state.messages.filter((m) => {
    if (req && !inScopeAdd(req, m)) return false;
    if (q && !`${m.from} ${m.to} ${m.cc} ${m.subject} ${m.bodyText}`.toLowerCase().includes(q)) return false;
    if (from && !m.from.toLowerCase().includes(from)) return false;
    if (to && !m.to.toLowerCase().includes(to)) return false;
    const t = m.date ? new Date(m.date).getTime() : NaN;
    if (!isNaN(after) && (isNaN(t) || t < after)) return false;
    if (!isNaN(before) && (isNaN(t) || t > before)) return false;
    return true;
  }).sort((a, b) => (b.date || b.ingestedAt).localeCompare(a.date || a.ingestedAt));
}

// --- Minimal IMAP client ----------------------------------------------------

async function imapFetchAll(cfg: ArchiveState['imap'], password: string, limit: number): Promise<string[]> {
  return new Promise((resolve, reject) => {
    const socket: net.Socket = cfg.secure
      ? tls.connect({ host: cfg.host, port: cfg.port, servername: cfg.host })
      : net.connect({ host: cfg.host, port: cfg.port });
    let buffer = '';
    let stage = 0;
    const messages: string[] = [];
    const timer = setTimeout(() => { socket.destroy(); reject(new Error('IMAP sync timed out.')); }, 60_000);
    const quote = (s: string) => `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
    const send = (line: string) => socket.write(line + '\r\n');

    socket.on('error', (e) => { clearTimeout(timer); reject(e); });
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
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
            if (buffer.length >= start + len) {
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
      for (const line of lines) {
        if (stage === 0 && line.startsWith('* OK')) {
          send(`A001 LOGIN ${quote(cfg.user)} ${quote(password)}`); stage = 1;
        } else if (stage === 1 && line.startsWith('A001 ')) {
          if (!line.startsWith('A001 OK')) { clearTimeout(timer); socket.destroy(); reject(new Error(`IMAP login failed: ${line}`)); return; }
          send(`A002 SELECT ${quote(cfg.mailbox || 'INBOX')}`); stage = 2;
        } else if (stage === 2 && line.startsWith('A002 ')) {
          if (!line.startsWith('A002 OK')) { clearTimeout(timer); socket.destroy(); reject(new Error(`IMAP SELECT failed: ${line}`)); return; }
          send('A003 SEARCH ALL'); stage = 25 as any;
        } else if ((stage as any) === 25 && line.startsWith('* SEARCH')) {
          const ids = line.replace('* SEARCH', '').trim().split(/\s+/).filter(Boolean).slice(-limit);
          (socket as any)._ids = ids;
        } else if ((stage as any) === 25 && line.startsWith('A003 ')) {
          const ids: string[] = (socket as any)._ids || [];
          if (ids.length === 0) { send('A005 LOGOUT'); stage = 4; }
          else { buffer = ''; send(`A004 FETCH ${ids.join(',')} (BODY.PEEK[])`); stage = 3; }
        } else if (stage === 4 && (line.startsWith('A005 ') || line.startsWith('* BYE'))) {
          clearTimeout(timer); socket.end(); resolve(messages);
        }
      }
    });
  });
}

// --- Routes -----------------------------------------------------------------

export function registerArchiveRoutes(app: Express, _ctx: SuitesContext): void {
  const gate = requireFeature('emailArchiving');

  app.get('/api/archive/status', gate, asyncRoute(async (req: any, res) => {
    const state = await store.load();
    const msgs = scopedAdd(req, state.messages);
    res.json({
      messages: msgs.length,
      totalBytes: msgs.reduce((n: number, m: any) => n + m.sizeBytes, 0),
      policies: scopedAdd(req, state.policies).length,
      activeLegalHolds: scopedAdd(req, state.holds).filter((h: any) => h.active).length,
      webhookConfigured: !!state.webhookTokenHash,
      imap: req.auth?.role === 'admin' ? { ...state.imap, passwordStored: false } : { configured: !!state.imap.host, passwordStored: false },
      storage: 'app_database_base64',
      limits: 'Raw messages are stored in the app database; very large mailboxes should move ' +
        'to object storage (needs-Gustavo storage decision). Uploads capped at 25 MB.',
    });
  }));

  // Retention policies
  app.get('/api/archive/policies', gate, asyncRoute(async (req: any, res) => {
    res.json(scopedAdd(req, (await store.load()).policies));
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
    await store.mutate((s) => { s.policies.push(policy); });
    res.status(201).json(policy);
  }));
  app.delete('/api/archive/policies/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    await store.mutate((s) => { s.policies = s.policies.filter((p) => !(p.id === req.params.id && inScopeAdd(req, p))); });
    res.json({ success: true, note: 'Existing messages keep the retention date stamped at ingest.' });
  }));

  // Legal holds
  app.get('/api/archive/legal-holds', gate, asyncRoute(async (req: any, res) => {
    res.json(scopedAdd(req, (await store.load()).holds));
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
    const affected = await store.mutate((s) => {
      s.holds.push(hold);
      return s.messages.filter((m) => holdsFor(s, m).some((h) => h.id === hold.id)).length;
    });
    res.status(201).json({ ...hold, messagesCurrentlyHeld: affected });
  }));
  app.post('/api/archive/legal-holds/:id/release', gate, requireAdmin, asyncRoute(async (req, res) => {
    const hold = await store.mutate((s) => {
      const h = s.holds.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (h) { h.active = false; h.releasedAt = nowIso(); }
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
    const results = await store.mutate((s) =>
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
      const results = await store.mutate((s) =>
        raws.slice(0, 1000).map((r) => ingestRaw(s, r, format === 'mbox' ? 'mbox_upload' : 'eml_upload', actorOf(req), createInstanceAdd(req, req.query?.instanceId))));
      res.status(201).json({
        received: raws.length,
        archived: results.filter((r) => r.status === 'archived').length,
        duplicates: results.filter((r) => r.status === 'duplicate').length,
        results,
      });
    }));

  // Journaling webhook (token auth; exempted from operator auth)
  app.post('/api/archive/webhook-token', gate, requireAdmin, asyncRoute(async (req: any, res) => {
    const token = `eoh_arc_${crypto.randomBytes(24).toString('base64url')}`;
    const instanceId = createInstanceAdd(req, req.body?.instanceId);
    await store.mutate((s) => { s.webhookTokenHash = sha256Hex(token); s.webhookInstanceId = instanceId; });
    res.status(201).json({
      token, instanceId, header: 'x-archive-token',
      endpoint: 'POST /api/archive/ingest/webhook',
      note: 'Shown once; only its hash is stored. Point mail journaling at this endpoint.',
    });
  }));

  app.post('/api/archive/ingest/webhook',
    express.text({ type: ['text/plain', 'message/rfc822'], limit: '25mb' }),
    asyncRoute(async (req, res) => {
      const state = await store.load();
      const presented = cleanStr(req.get('x-archive-token'), 200);
      if (!state.webhookTokenHash || !timingSafeEqualStr(sha256Hex(presented), state.webhookTokenHash)) {
        res.status(401).json({ error: 'Invalid archive webhook token.' }); return;
      }
      const raw = typeof req.body === 'string' && req.body
        ? req.body
        : (typeof (req.body as any)?.raw === 'string' ? (req.body as any).raw : '');
      if (!raw) { res.status(400).json({ error: 'Message body is required (raw .eml text or JSON {raw}).' }); return; }
      const result = await store.mutate((s) => ingestRaw(s, raw, 'journaling_webhook', 'webhook', s.webhookInstanceId || 'default'));
      res.status(201).json(result);
    }));

  // IMAP configuration + sync (password never stored)
  app.put('/api/archive/imap', gate, requireAdmin, asyncRoute(async (req, res) => {
    const imap = await store.mutate((s) => {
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

  app.post('/api/archive/imap/sync', gate, requireAdmin, asyncRoute(async (req, res) => {
    const state = await store.load();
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
    const results = await store.mutate((s) =>
      raws.map((r) => ingestRaw(s, r, 'imap_sync', actorOf(req), createInstanceAdd(req, req.body?.instanceId))));
    res.json({
      fetched: raws.length,
      archived: results.filter((r) => r.status === 'archived').length,
      duplicates: results.filter((r) => r.status === 'duplicate').length,
    });
  }));

  // Search / read / export
  app.get('/api/archive/messages', gate, asyncRoute(async (req, res) => {
    const state = await store.load();
    const found = searchMessages(state, req.query as Record<string, any>, req);
    const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 500);
    res.json({ total: found.length, messages: found.slice(0, limit).map((m) => publicMessage(state, m)) });
  }));

  app.get('/api/archive/messages/:id', gate, asyncRoute(async (req, res) => {
    const state = await store.load();
    const m = state.messages.find((x) => x.id === req.params.id && inScopeAdd(req, x));
    if (!m) { res.status(404).json({ error: 'Message not found.' }); return; }
    res.json(publicMessage(state, m, true));
  }));

  app.get('/api/archive/messages/:id/eml', gate, asyncRoute(async (req, res) => {
    const state = await store.load();
    const m = state.messages.find((x) => x.id === req.params.id && inScopeAdd(req, x));
    if (!m) { res.status(404).json({ error: 'Message not found.' }); return; }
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
    const state = await store.load();
    const foundAll = searchMessages(state, req.body || {}, req);
    const found = foundAll.slice(0, 500);
    const format = cleanStr(req.body?.format, 20).toLowerCase() || 'mbox';
    if (format === 'json') {
      res.json({ total: foundAll.length, exported: found.length, truncated: foundAll.length > found.length, messages: found.map((m) => publicMessage(state, m, true)) });
      return;
    }
    const mbox = found.map((m) =>
      `From archive@eyeofhorus ${new Date(m.date || m.ingestedAt).toUTCString()}\n` +
      Buffer.from(m.rawBase64, 'base64').toString('utf8')).join('\n');
    res.setHeader('Content-Type', 'application/mbox');
    res.setHeader('Content-Disposition', 'attachment; filename="eyeofhorus-archive.mbox"');
    res.send(mbox);
  }));

  // Immutable retention: delete only after retention expiry and with no hold.
  app.delete('/api/archive/messages/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const state = await store.load();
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
    await store.mutate((s) => { s.messages = s.messages.filter((x) => x.id !== m.id); });
    res.json({ success: true, deleted: m.id });
  }));

  app.post('/api/archive/purge-expired', gate, requireAdmin, asyncRoute(async (req: any, res) => {
    const result = await store.mutate((s) => {
      const before = s.messages.length;
      s.messages = s.messages.filter((m) => {
        if (!inScopeAdd(req, m)) return true;
        const expired = m.retentionUntil && new Date(m.retentionUntil).getTime() <= Date.now();
        return !expired || holdsFor(s, m).length > 0;
      });
      return { purged: before - s.messages.length, remaining: scopedAdd(req, s.messages).length };
    });
    res.json({ success: true, ...result });
  }));
}
