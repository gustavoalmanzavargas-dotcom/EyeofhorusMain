// Outbound alert senders. Every sender performs a real network delivery
// and reports the destination's actual response; unconfigured channels
// report configured:false instead of claiming success.
//
// Reliability (Phase 10C): webhook-family channels (generic webhook,
// Slack, Teams, PagerDuty -- PagerDuty carries a dedup_key) retry
// transient failures (network error, HTTP 408/429/5xx) with exponential
// backoff + jitter, honoring a capped Retry-After. Every attempt of one
// delivery carries the same Idempotency-Key so a receiver that processed
// a request whose response was lost can de-duplicate the retry. Jira
// (issue create) and email (SMTP) are deliberately NOT auto-retried: a
// retry there can file a duplicate ticket / send a duplicate mail, and
// neither destination honors an idempotency key. Alert dispatches,
// test-sends, SOAR pagerduty/jira actions, and Oracle summary
// dispatches are recorded in the persistent delivery history
// (server/alertDeliveries.ts); a final failure becomes a dead letter
// that can be re-driven against the channel's current configuration.
// Email supports real MIME attachments (Phase 11A: scheduled-report
// PDF). Phase 12: PagerDuty (Events API v2) and Jira (REST issue
// create, basic auth email/token) are also Oracle summary channels;
// destination secrets are redacted from every result/detail/error this
// module returns, so they are never echoed to API callers, persisted
// in delivery history, or mirrored onto summary records. Phase 13:
// Phase 17B: destinations resolve per tenant (instance) --
// systemConfig.deliveryByInstance overrides win field-by-field over
// the deployment-global config (server/deliveryConfig.ts), so one
// client's alerts/summaries go to that client's channels only.
// webhook-family destination URLs (Slack/Teams webhook URLs and
// token-bearing generic webhook URLs are secrets themselves) and the
// SMTP password are redacted the same way when a destination echoes
// them, email subjects are RFC 2047 encoded, plain bodies are base64
// (UTF-8 + SMTP line limits), and dead-letter redrives are serialized
// per record so concurrent redrives cannot double-send.
import net from 'net';
import tls from 'tls';
import crypto from 'crypto';
import type { Express } from 'express';
import { safeFetch, readBodyCapped } from '../security';
import {
  recordDelivery, listDeliveries, getDelivery, applyRedriveResult,
  type DeliveryAttempt,
} from '../alertDeliveries';
import { resolveDeliveryConfig } from '../deliveryConfig';
import { novaBreaker, NovaCircuitOpenError } from '../nova/engine';

export interface DeliveryResult {
  channel: string; ok: boolean; configured: boolean;
  status?: number; error?: string; detail?: string;
  /** Stable across retries of one delivery; sent as Idempotency-Key. */
  deliveryId?: string;
  attempts?: number;
  attemptHistory?: DeliveryAttempt[];
  /** Persistent delivery-history record id (recorded dispatches). */
  deliveryRecordId?: string;
  deadLetter?: boolean;
  /** Honest one-word outcome: delivered | failed | not_configured |
   *  dead_letter (configured, attempted, final failure recorded). */
  statusLabel?: 'delivered' | 'failed' | 'not_configured' | 'dead_letter';
  /** Attachment actually carried by an email delivery, if any. */
  attachment?: { filename: string; contentType: string; bytes: number };
  /** Redrive only: a concurrent redrive already delivered this record;
   *  nothing was sent by this call. Routes answer 409. */
  alreadyDelivered?: boolean;
}

export interface EmailAttachment {
  filename: string;
  contentType?: string;
  content: Buffer;
}

const statusLabelOf = (r: DeliveryResult): DeliveryResult['statusLabel'] =>
  r.ok ? 'delivered' : !r.configured ? 'not_configured'
    : r.deadLetter ? 'dead_letter' : 'failed';

function retryMaxAttempts(): number {
  return Math.min(Math.max(Number(process.env.ALERT_DELIVERY_MAX_ATTEMPTS) || 3, 1), 5);
}
function retryBaseMs(): number {
  return Math.min(Math.max(Number(process.env.ALERT_DELIVERY_RETRY_BASE_MS) || 1000, 10), 30_000);
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function retryAfterMs(res: Response): number | null {
  const raw = res.headers.get('retry-after');
  if (!raw) return null;
  const secs = Number(raw);
  const ms = Number.isFinite(secs) ? secs * 1000 : Date.parse(raw) - Date.now();
  if (!Number.isFinite(ms) || ms < 0) return null;
  return Math.min(ms, 30_000);
}

/** Replace every occurrence of each secret (and its URL-encoded form)
 *  in a string a destination or transport produced. A destination that
 *  echoes the routing key / API token / Authorization value back in an
 *  error body must not get it persisted or returned to callers. */
export function redactSecrets(text: string, secrets: Array<string | undefined>): string {
  let out = String(text ?? '');
  for (const secret of secrets) {
    if (!secret) continue;
    out = out.split(secret).join('[redacted]');
    const encoded = encodeURIComponent(secret);
    if (encoded !== secret) out = out.split(encoded).join('[redacted]');
  }
  return out;
}

/** Secret-bearing parts of a destination URL: the full URL, its path
 *  (Slack/Teams webhook tokens live there) and any query values. A
 *  destination that echoes its own URL back in an error body must not
 *  get the token persisted in delivery history or returned to callers. */
export function urlSecrets(url: string): string[] {
  const out = new Set<string>();
  if (!url) return [];
  out.add(url);
  try {
    const u = new URL(url);
    if (u.pathname.length > 1) out.add(u.pathname);
    for (const seg of u.pathname.split('/'))
      if (seg.length >= 8) out.add(seg);
    for (const v of u.searchParams.values())
      if (v.length >= 8) out.add(v);
    if (u.password) out.add(u.password);
  } catch { /* unparseable URL: full string still redacted */ }
  return [...out];
}

async function postJson(channel: string, url: string, body: any, headers: any = {},
  opts: { retryable?: boolean; redact?: string[] } = {}): Promise<DeliveryResult> {
  // Nova core resilience (phase 26): per channel+origin circuit
  // breaker. A destination that keeps failing fails fast (honest
  // error, recorded as a failed delivery/dead letter upstream)
  // instead of burning retry budget on every alert during an outage.
  // Keyed by origin only -- webhook URLs carry secrets in the path.
  let origin = 'unparseable';
  try { origin = new URL(url).origin; } catch { /* handled below */ }
  const breaker = novaBreaker(`delivery:${channel}:${origin}`, {
    failureThreshold: Math.max(1, Number(process.env.NOVA_BREAKER_FAILURES) || 10),
    cooldownMs: Math.max(1000, Number(process.env.NOVA_BREAKER_COOLDOWN_MS) || 30000),
  });
  try {
    return await breaker.run(
      () => postJsonInner(channel, url, body, headers, opts),
      (r) => !r.ok && r.configured);
  } catch (e: any) {
    if (e instanceof NovaCircuitOpenError)
      return { channel, ok: false, configured: true, error: e.message, attempts: 0, attemptHistory: [] };
    throw e;
  }
}

async function postJsonInner(channel: string, url: string, body: any, headers: any = {},
  opts: { retryable?: boolean; redact?: string[] } = {}): Promise<DeliveryResult> {
  const clean = (v: string | undefined) =>
    v === undefined ? undefined : redactSecrets(v, opts.redact || []);
  if (!url) return { channel, ok: false, configured: false, error: `${channel} destination is not configured` };
  const deliveryId = crypto.randomUUID();
  const maxAttempts = opts.retryable === false ? 1 : retryMaxAttempts();
  const attemptHistory: DeliveryAttempt[] = [];
  let last: DeliveryResult = { channel, ok: false, configured: true, error: 'Delivery failed' };
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const at = new Date().toISOString();
    let transient = false;
    let serverDelayMs: number | null = null;
    try {
      const res = await safeFetch(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Idempotency-Key': deliveryId,
          'X-Eyeofhorus-Delivery-Id': deliveryId,
          ...headers,
        },
        body: JSON.stringify(body), signal: AbortSignal.timeout(10000),
      });
      const text = clean((await readBodyCapped(res, 100_000).catch(() => '')).slice(0, 300));
      last = { channel, ok: res.ok, configured: true, status: res.status, detail: text || undefined,
        error: res.ok ? undefined : `Destination returned HTTP ${res.status}` };
      transient = res.status === 408 || res.status === 429 || res.status >= 500;
      if (!res.ok && transient) serverDelayMs = retryAfterMs(res);
    } catch (e: any) {
      last = { channel, ok: false, configured: true,
        error: clean(`Delivery failed: ${e?.message || e}`) };
      transient = true;
    }
    const entry: DeliveryAttempt = {
      attempt, at, ok: last.ok,
      ...(last.status !== undefined ? { status: last.status } : {}),
      ...(last.error ? { error: last.error } : {}),
    };
    attemptHistory.push(entry);
    if (last.ok || !transient || attempt === maxAttempts) break;
    const backoff = retryBaseMs() * 2 ** (attempt - 1);
    const delay = serverDelayMs ?? Math.round(backoff * (0.5 + Math.random() * 0.5));
    entry.retryDelayMs = delay;
    await sleep(delay);
  }
  return { ...last, deliveryId, attempts: attemptHistory.length, attemptHistory };
}

export const alertText = (a: any) =>
  `[Cyverax Horus Shield] Level ${a.level} ${a.rule || 'Alert'} — ${a.description || ''}` +
  `${a.agentName ? ` (host: ${a.agentName})` : ''}${a.technique ? ` [${a.technique}]` : ''}`;

export function sendWebhook(url: string, alert: any) {
  return postJson('webhook', url, { source: 'eyeofhorus', alert },
    {}, { redact: urlSecrets(url) });
}
export function sendSlack(url: string, alert: any) {
  return postJson('slack', url, { text: alertText(alert) },
    {}, { redact: urlSecrets(url) });
}
export function sendTeams(url: string, alert: any) {
  return postJson('teams', url, {
    '@type': 'MessageCard', '@context': 'https://schema.org/extensions',
    summary: alert.rule || 'Cyverax Horus Shield alert', themeColor: Number(alert.level) >= 12 ? 'FF0000' : 'FFA500',
    title: `Cyverax Horus Shield: ${alert.rule || 'Alert'} (level ${alert.level})`, text: alertText(alert),
  }, {}, { redact: urlSecrets(url) });
}
/** PagerDuty Events API v2 enqueue endpoint. Env override exists for
 *  the EU service region (https://events.eu.pagerduty.com/v2/enqueue)
 *  and for mock receivers in tests; it is server-environment only
 *  (never API/UI settable, so the routing key cannot be redirected by
 *  a console user) and still passes the outbound SSRF guard. */
export function pagerDutyEventsUrl(): string {
  return String(process.env.PAGERDUTY_EVENTS_URL || '').trim()
    || 'https://events.pagerduty.com/v2/enqueue';
}

export function sendPagerDuty(routingKey: string, alert: any) {
  if (!routingKey) return Promise.resolve({ channel: 'pagerduty', ok: false, configured: false, error: 'PagerDuty routing key is not configured' } as DeliveryResult);
  return postJson('pagerduty', pagerDutyEventsUrl(), {
    routing_key: routingKey, event_action: 'trigger', dedup_key: `eyeofhorus-${alert.id}`,
    payload: {
      summary: alertText(alert).slice(0, 1024), source: alert.agentName || 'eyeofhorus',
      severity: Number(alert.level) >= 12 ? 'critical' : Number(alert.level) >= 10 ? 'error' : 'warning',
      custom_details: alert,
    },
  }, {}, { redact: [routingKey] });
}

/** Missing Jira fields by name (never values), or [] when the basic
 *  auth email/token + site + project needed to file an issue exist. */
export function jiraMissingFields(cfg: any): string[] {
  const missing: string[] = [];
  if (!cfg?.siteUrl) missing.push('site URL');
  if (!cfg?.userEmail) missing.push('user email');
  if (!cfg?.apiToken) missing.push('API token');
  if (!cfg?.projectKey) missing.push('project key');
  return missing;
}

/** Atlassian Document Format description: one paragraph per line so
 *  the summary's headings/citations survive in the filed issue. */
function jiraAdf(text: string): any {
  const lines = String(text || '').split(/\r?\n/).slice(0, 500);
  return { type: 'doc', version: 1, content: lines.map((line) => ({
    type: 'paragraph',
    ...(line ? { content: [{ type: 'text', text: line.slice(0, 2000) }] } : {}),
  })) };
}

async function postJiraIssue(cfg: any, summaryLine: string,
  descriptionText: string): Promise<DeliveryResult> {
  const missing = jiraMissingFields(cfg);
  if (missing.length)
    return { channel: 'jira', ok: false, configured: false,
      error: `Jira is not configured: missing ${missing.join(', ')}` };
  const auth = Buffer.from(`${cfg.userEmail}:${cfg.apiToken}`).toString('base64');
  return postJson('jira', `${String(cfg.siteUrl).replace(/\/+$/, '')}/rest/api/3/issue`, {
    fields: {
      project: { key: cfg.projectKey }, issuetype: { name: cfg.issueType || 'Task' },
      summary: summaryLine.slice(0, 250),
      description: jiraAdf(descriptionText),
    },
  }, { Authorization: `Basic ${auth}` },
  { retryable: false, redact: [cfg.apiToken, auth, `${cfg.userEmail}:${cfg.apiToken}`] });
}

export async function sendJira(cfg: any, alert: any): Promise<DeliveryResult> {
  return postJiraIssue(cfg,
    `[Cyverax Horus Shield L${alert.level}] ${alert.rule || 'Security alert'}`,
    alertText(alert));
}

/** PagerDuty severity for an Oracle summary, derived only from its
 *  stored facts: any severity 7+ (Gustavo band) pages critical, any
 *  level-12+ critical alert is error, otherwise info -- a routine
 *  briefing the operator explicitly routed here must not page as an
 *  incident it is not. */
export function summaryPagerDutySeverity(summary: any): string {
  const f = summary?.facts || {};
  const sevenPlus = [f.severity7Plus, f.openSeverity7Plus,
    f.windowSeverity7Plus].some((n) => Number(n) > 0)
    || Number(f.maxSeverity) >= 7;
  if (sevenPlus) return 'critical';
  const critical = [f.criticalAlerts, f.windowCritical]
    .some((n) => Number(n) > 0) || Number(f.maxLevel) >= 12;
  return critical ? 'error' : 'info';
}

export function sendPagerDutySummary(routingKey: string, summary: any) {
  if (!routingKey) return Promise.resolve({ channel: 'pagerduty', ok: false, configured: false, error: 'PagerDuty routing key is not configured' } as DeliveryResult);
  const title = String(summary?.title || 'Cyverax Horus Shield Oracle summary').slice(0, 300);
  const text = String(summary?.text || '');
  const es = summary?.lang === 'es';
  const capped = text.slice(0, 10000);
  return postJson('pagerduty', pagerDutyEventsUrl(), {
    routing_key: routingKey, event_action: 'trigger',
    // Stable per summary: retries and dead-letter redrives de-duplicate
    // at PagerDuty instead of paging twice for one briefing.
    dedup_key: `eyeofhorus-oracle-${summary?.id || 'summary'}`,
    payload: {
      summary: `[Cyverax Horus Shield Oracle] ${title}`.slice(0, 1024),
      source: 'eyeofhorus-oracle',
      severity: summaryPagerDutySeverity(summary),
      custom_details: {
        type: 'oracle-summary', id: summary?.id || null,
        kind: summary?.kind || null, title,
        generatedAt: summary?.generatedAt || null, lang: summary?.lang || 'en',
        instanceId: summary?.instanceId || 'default', empty: !!summary?.empty,
        facts: summary?.facts || {}, citations: summary?.citations || [],
        text: capped + (text.length > capped.length
          ? (es ? `\n… (truncado para PagerDuty; resumen completo ${summary?.id || ''} en el historial del Oráculo)`
            : `\n… (truncated for PagerDuty; full summary ${summary?.id || ''} in Oracle history)`)
          : ''),
      },
    },
  }, {}, { redact: [routingKey] });
}

export async function sendJiraSummary(cfg: any, summary: any): Promise<DeliveryResult> {
  const title = String(summary?.title || 'Cyverax Horus Shield Oracle summary').slice(0, 300);
  const text = String(summary?.text || '');
  const es = summary?.lang === 'es';
  const capped = text.slice(0, 30000);
  return postJiraIssue(cfg, `[Cyverax Horus Shield Oracle] ${title}`,
    capped + (text.length > capped.length
      ? (es ? `\n… (truncado para Jira; resumen completo ${summary?.id || ''} en el historial del Oráculo)`
        : `\n… (truncated for Jira; full summary ${summary?.id || ''} in Oracle history)`)
      : ''));
}

/** Build the RFC 5322 message. Without attachments this is the plain
 *  text message it always was; with attachments it is multipart/mixed
 *  with a base64 text part and base64 attachment parts (76-char lines),
 *  so binary payloads (report PDFs) survive byte-for-byte. */
/** RFC 2047 encoded-word subject: ASCII words stay readable, runs of
 *  non-ASCII words (accented client names, Spanish Oracle titles, the
 *  em dash in report subjects) are UTF-8/base64 encoded in <=72-char
 *  encoded-words folded across lines. Raw 8-bit headers are mangled
 *  or rejected by strict SMTP servers, so they are never emitted. */
export function encodeSubject(subject: string): string {
  const clean = String(subject).replace(/[\r\n]+/g, ' ').slice(0, 500);
  if (!/[^\x00-\x7F]/.test(clean)) return clean;
  const encodePhrase = (phrase: string): string => {
    const words: string[] = [];
    let chunk = '';
    for (const ch of phrase) {
      if (chunk && Buffer.byteLength(chunk + ch, 'utf8') > 45) {
        words.push(chunk); chunk = ch;
      } else chunk += ch;
    }
    if (chunk) words.push(chunk);
    return words.map((w) =>
      `=?UTF-8?B?${Buffer.from(w, 'utf8').toString('base64')}?=`).join('\r\n ');
  };
  const tokens = clean.split(' ');
  const out: string[] = [];
  let phrase: string[] = [];
  const flush = () => {
    if (phrase.length) { out.push(encodePhrase(phrase.join(' '))); phrase = []; }
  };
  for (const token of tokens) {
    if (/[^\x00-\x7F]/.test(token)) phrase.push(token);
    else { flush(); out.push(token); }
  }
  flush();
  return out.join(' ');
}

function buildEmailMessage(from: string, to: string, subject: string,
  body: string, attachments: EmailAttachment[], html = ''): string {
  const base64Lines = (buf: Buffer) =>
    buf.toString('base64').replace(/(.{76})/g, '$1\r\n');
  const headers = [
    `From: ${from}`, `To: ${to}`, `Subject: ${encodeSubject(subject)}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${crypto.randomUUID()}@eyeofhorus>`,
    'MIME-Version: 1.0',
  ];
  if (!attachments.length && html) {
    // Phase 62 branded template: multipart/alternative, plain text
    // first (every client can read it), branded HTML second.
    const boundary = `eyeofhorus-alt-${crypto.randomUUID()}`;
    return [...headers,
      `Content-Type: multipart/alternative; boundary="${boundary}"`, '',
      `--${boundary}`,
      'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: base64', '',
      base64Lines(Buffer.from(body, 'utf8')),
      `--${boundary}`,
      'Content-Type: text/html; charset=utf-8',
      'Content-Transfer-Encoding: base64', '',
      base64Lines(Buffer.from(html, 'utf8')),
      `--${boundary}--`, ''].join('\r\n');
  }
  if (!attachments.length) {
    // Base64 even without attachments: the body is UTF-8 (Spanish
    // summaries, accented names) and can contain lines past the SMTP
    // 1000-octet limit; raw 8-bit/long lines are mangled or refused.
    return [...headers, 'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: base64', '',
      base64Lines(Buffer.from(body, 'utf8'))].join('\r\n');
  }
  const boundary = `eyeofhorus-${crypto.randomUUID()}`;
  const parts = [
    `--${boundary}`,
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    base64Lines(Buffer.from(body, 'utf8')),
  ];
  for (const att of attachments) {
    const filename = String(att.filename || 'attachment')
      .replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 120) || 'attachment';
    const contentType = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i
      .test(att.contentType || '') ? att.contentType : 'application/octet-stream';
    parts.push(
      `--${boundary}`,
      `Content-Type: ${contentType}; name="${filename}"`,
      'Content-Transfer-Encoding: base64',
      `Content-Disposition: attachment; filename="${filename}"`,
      '',
      base64Lines(att.content),
    );
  }
  parts.push(`--${boundary}--`, '');
  return [...headers,
    `Content-Type: multipart/mixed; boundary="${boundary}"`, '',
    ...parts].join('\r\n');
}

/** Minimal real SMTP client (plain / implicit TLS / STARTTLS + AUTH LOGIN).
 *  cfg.attachments: [{filename, contentType, content: Buffer}] are sent
 *  as real MIME attachments. */

export function sendEmail(cfg: any, alert: any): Promise<DeliveryResult> {
  const host = cfg?.host || process.env.SMTP_HOST || '';
  const to = String(cfg?.to || cfg?.adminEmail || '').replace(/[\r\n<>]/g, '');
  const from = String(cfg?.from || cfg?.username || 'eyeofhorus@localhost').replace(/[\r\n<>]/g, '');
  if (!host || !to) return Promise.resolve({ channel: 'email', ok: false, configured: false,
    error: 'SMTP host and recipient are not configured' });
  if (/^(169\.254\.|metadata\.google|100\.100\.100\.200)/i.test(String(host)))
    return Promise.resolve({ channel: 'email', ok: false, configured: true,
      error: 'SMTP host is a link-local/metadata address (SSRF guard)' });
  const port = Number(cfg?.port || process.env.SMTP_PORT || 587);
  const secure = cfg?.secure === true || port === 465;
  const username = cfg?.username || process.env.SMTP_USER || '';
  const password = cfg?.password || process.env.SMTP_PASSWORD || '';
  const subject = cfg?.subject || `[Cyverax Horus Shield L${alert.level}] ${alert.rule || 'Security alert'}`;
  const body = cfg?.body || `${alertText(alert)}\r\n\r\n${JSON.stringify(alert, null, 2)}`;
  const attachments: EmailAttachment[] = (Array.isArray(cfg?.attachments)
    ? cfg.attachments : [])
    .filter((a: any) => a && Buffer.isBuffer(a.content) && a.content.length)
    .slice(0, 5);
  const attachmentMeta = attachments.length ? {
    filename: String(attachments[0].filename || 'attachment')
      .replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 120),
    contentType: attachments[0].contentType || 'application/octet-stream',
    bytes: attachments[0].content.length,
  } : undefined;
  return new Promise((resolve) => {
    let socket: net.Socket | tls.TLSSocket;
    let buffer = ''; let step = 0; let done = false;
    const finish = (r: DeliveryResult) => { if (!done) { done = true; try { socket?.destroy(); } catch {} resolve(r); } };
    // A misbehaving/echoing SMTP server must not get the AUTH password
    // (or its base64 form) into results, history, or API responses.
    const cleanSmtp = (v: string) => redactSecrets(v,
      [password, password ? Buffer.from(password).toString('base64') : '']);
    const fail = (e: string) => finish({ channel: 'email', ok: false, configured: true, error: cleanSmtp(e), ...(attachmentMeta ? { attachment: attachmentMeta } : {}) });
    const send = (line: string) => socket.write(line + '\r\n');
    const onData = (data: Buffer) => {
      buffer += data.toString();
      // Phase 39: SMTP replies are short lines; a server streaming
      // without a final reply line must not grow memory (the socket
      // timeout is inactivity-based, so flooding keeps it alive).
      if (buffer.length > 64 * 1024) return fail('SMTP response exceeds the size cap');
      if (!/\r?\n$/.test(buffer)) return;
      const lines = buffer.trim().split(/\r?\n/); buffer = '';
      const last = lines[lines.length - 1];
      const code = Number(last.slice(0, 3));
      const multiline = /^\d{3}-/.test(last);
      if (multiline) return;
      try {
        if (step === 0) { // greeting
          if (code !== 220) return fail(`SMTP greeting was ${code}`);
          step = 1; send(`EHLO eyeofhorus`);
        } else if (step === 1) { // EHLO reply
          const advertisesTls = lines.join(' ').toUpperCase().includes('STARTTLS');
          if (!secure && advertisesTls && cfg?.starttls !== false) { step = 2; send('STARTTLS'); }
          else { step = 3; authOrMail(); }
        } else if (step === 2) { // STARTTLS accepted -> upgrade
          if (code !== 220) return fail(`STARTTLS refused (${code})`);
          const plain = socket as net.Socket;
          plain.removeAllListeners('data');
          socket = tls.connect({ socket: plain, servername: host }, () => { step = 1; send('EHLO eyeofhorus'); });
          socket.on('data', onData); socket.on('error', (e: any) => fail(`SMTP TLS error: ${e.message}`));
        } else if (step === 3) { // AUTH LOGIN username prompt / or MAIL FROM reply
          if (username && code === 334) { step = 4; send(Buffer.from(username).toString('base64')); }
          else if (code >= 200 && code < 300) { step = 6; send(`RCPT TO:<${to}>`); }
          else return fail(`SMTP step failed (${code}: ${last})`);
        } else if (step === 4) {
          if (code !== 334) return fail(`SMTP auth username rejected (${code})`);
          step = 5; send(Buffer.from(password).toString('base64'));
        } else if (step === 5) {
          if (code !== 235) return fail(`SMTP authentication failed (${code})`);
          step = 3; send(`MAIL FROM:<${from}>`);
        } else if (step === 6) {
          if (code >= 300) return fail(`SMTP RCPT rejected (${code}: ${last})`);
          step = 7; send('DATA');
        } else if (step === 7) {
          if (code !== 354) return fail(`SMTP DATA refused (${code})`);
          step = 8;
          // SMTP transparency: a line starting with '.' is dot-stuffed
          // so message content can never terminate DATA early.
          const message = buildEmailMessage(from, to, subject, body, attachments, typeof cfg?.html === 'string' ? cfg.html : '')
            .replace(/^\./gm, '..');
          socket.write(`${message}\r\n.\r\n`);
        } else if (step === 8) {
          if (code >= 200 && code < 300) { send('QUIT'); finish({ channel: 'email', ok: true, configured: true, status: code, detail: cleanSmtp(last), ...(attachmentMeta ? { attachment: attachmentMeta } : {}) }); }
          else fail(`SMTP message rejected (${code}: ${last})`);
        }
      } catch (e: any) { fail(`SMTP error: ${e.message}`); }
    };
    const authOrMail = () => {
      if (username) { step = 3; send('AUTH LOGIN'); }
      else { step = 3; send(`MAIL FROM:<${from}>`); }
    };
    socket = secure
      ? tls.connect({ host, port, servername: host })
      : net.connect({ host, port });
    socket.setTimeout(10000, () => fail('SMTP connection timed out'));
    socket.on('data', onData);
    socket.on('error', (e: any) => fail(`SMTP connection failed: ${e.message}`));
  });
}

/** Send one alert to one channel using the current configuration.
 *  Used by test-sends and dead-letter redrives (explicit admin actions,
 *  so destination presence is what matters, not auto-dispatch toggles
 *  or level thresholds). */
export function sendToChannel(channel: string, alert: any, systemConfig: any,
  integrations: any): Promise<DeliveryResult> {
  // Per-tenant destinations (Phase 17B): the alert's instance decides.
  ({ systemConfig, integrations } =
    resolveDeliveryConfig(systemConfig, integrations, alert?.instanceId));
  switch (channel) {
    case 'webhook': return sendWebhook(systemConfig?.webhookUrl || '', alert);
    case 'slack': return sendSlack(integrations?.chat?.slackWebhook || '', alert);
    case 'teams': return sendTeams(integrations?.chat?.teamsWebhook || '', alert);
    case 'pagerduty': return sendPagerDuty(integrations?.chat?.pagerdutyKey || '', alert);
    case 'jira': return sendJira(integrations?.jira || {}, alert);
    case 'email': return sendEmail(
      { ...(integrations?.email || {}), adminEmail: systemConfig?.adminEmail }, alert);
    default: return Promise.resolve(
      { channel, ok: false, configured: false, error: `Unknown channel "${channel}"` });
  }
}

/** Record configured dispatches in the persistent delivery history.
 *  A recording failure never masks the real delivery result. Exported
 *  for explicit SOAR pagerduty/jira actions, which record under the
 *  same kind 'alert' history/dead-letter/redrive as alert dispatches. */
export async function recordResults(kind: 'alert' | 'test', alert: any,
  results: DeliveryResult[]): Promise<DeliveryResult[]> {
  for (const result of results) {
    if (!result.configured) { result.statusLabel = 'not_configured'; continue; }
    try {
      const record = await recordDelivery({
        channel: result.channel, kind, alert, ok: result.ok,
        configured: result.configured, status: result.status,
        error: result.error, attempts: result.attemptHistory,
      });
      if (record) {
        result.deliveryRecordId = record.id;
        result.deadLetter = record.status === 'dead_letter';
      }
    } catch (e: any) {
      console.error('[Cyverax Horus Shield] delivery history record failed:', e?.message || e);
    }
    result.statusLabel = statusLabelOf(result);
  }
  return results;
}

/** Dispatch to every configured+enabled channel whose threshold is met. */
export async function dispatchAlert(alert: any, systemConfig: any, integrations: any): Promise<DeliveryResult[]> {
  ({ systemConfig, integrations } =
    resolveDeliveryConfig(systemConfig, integrations, alert?.instanceId));
  const jobs: Promise<DeliveryResult>[] = [];
  const level = Number(alert.level) || 0;
  if (systemConfig?.webhookEnabled && systemConfig?.webhookUrl && level >= Number(systemConfig.alertThresholdLevel ?? 7))
    jobs.push(sendWebhook(systemConfig.webhookUrl, alert));
  const chat = integrations?.chat || {};
  if (chat.enabled && level >= Number(chat.minAlertLevel || 10)) {
    if (chat.slackWebhook) jobs.push(sendSlack(chat.slackWebhook, alert));
    if (chat.teamsWebhook) jobs.push(sendTeams(chat.teamsWebhook, alert));
    if (chat.pagerdutyKey) jobs.push(sendPagerDuty(chat.pagerdutyKey, alert));
  }
  const jira = integrations?.jira || {};
  if (jira.autoTicket && level >= Number(jira.minAlertLevel || 12)) jobs.push(sendJira(jira, alert));
  if (systemConfig?.emailNotifications)
    jobs.push(sendEmail({ ...(integrations?.email || {}), adminEmail: systemConfig.adminEmail }, alert));
  return recordResults('alert', alert, await Promise.all(jobs));
}

export async function testChannel(channel: string, systemConfig: any, integrations: any,
  instanceId?: string): Promise<DeliveryResult> {
  const alert = { id: 'test', level: 12, rule: 'Cyverax Horus Shield test alert',
    description: 'Test delivery requested from the console. This is a test, not a real incident.',
    agentName: '', technique: '', timestamp: new Date().toISOString(),
    instanceId: instanceId || 'default' };
  const [result] = await recordResults(
    'test', alert, [await sendToChannel(channel, alert, systemConfig, integrations)]);
  return result;
}

/** Admin delivery-history + dead-letter redrive routes. History can
 *  span tenants, so every route is admin-only (enforced here, not just
 *  by the server.ts RBAC table). A redrive always uses the channel's
 *  current configuration -- destination secrets are never stored. */
export function registerAlertDeliveryRoutes(app: Express, ctx: {
  getSystemConfig: () => any;
  getIntegrations: () => any;
  audit?: (req: any, action: string, detail?: string) => void;
  /** Lets server.ts mirror an Oracle redrive onto the summary record. */
  onRedrive?: (record: any, result: DeliveryResult, updated: any) => void;
}): void {
  const adminOnly = (req: any, res: any): boolean => {
    if (req.auth?.role === 'admin') return true;
    res.status(403).json({ error: 'Forbidden: administrator role required' });
    return false;
  };
  app.get('/api/alerting/deliveries', async (req: any, res: any) => {
    if (!adminOnly(req, res)) return;
    const { deliveries, summary } = await listDeliveries({
      status: typeof req.query.status === 'string' ? req.query.status : undefined,
      channel: typeof req.query.channel === 'string' ? req.query.channel : undefined,
      kind: typeof req.query.kind === 'string' ? req.query.kind : undefined,
      limit: Number(req.query.limit) || undefined,
    });
    res.json({ deliveries, summary });
  });
  app.get('/api/alerting/deliveries/:id', async (req: any, res: any) => {
    if (!adminOnly(req, res)) return;
    const record = await getDelivery(String(req.params.id));
    if (!record) { res.status(404).json({ error: 'Delivery record not found.' }); return; }
    res.json(record);
  });
  app.post('/api/alerting/deliveries/:id/redrive', async (req: any, res: any) => {
    if (!adminOnly(req, res)) return;
    const record = await getDelivery(String(req.params.id));
    if (!record) { res.status(404).json({ error: 'Delivery record not found.' }); return; }
    if (record.status === 'delivered') {
      res.status(409).json({
        error: 'Delivery already succeeded; refusing to send a duplicate. ' +
          'Use a test-send if you only want to verify the channel.',
        delivery: record,
      });
      return;
    }
    const { result, delivery: updated } = await redriveDelivery(
      record, ctx.getSystemConfig(), ctx.getIntegrations());
    if (result.alreadyDelivered) {
      res.status(409).json({
        error: 'Delivery already succeeded; refusing to send a duplicate. ' +
          'Use a test-send if you only want to verify the channel.',
        delivery: updated,
      });
      return;
    }
    ctx.onRedrive?.(record, result, updated);
    ctx.audit?.(req, 'alerting.delivery.redrive',
      `${record.channel} ${record.id}: ${result.ok ? 'delivered'
        : result.configured ? `failed (${result.error || result.status})`
        : 'not configured, nothing sent'}`);
    if (!result.configured) {
      res.status(501).json({
        error: result.error || `${record.channel} is not configured; nothing was sent.`,
        status: 'not_configured', delivery: updated,
      });
      return;
    }
    res.status(result.ok ? 200 : 502).json({
      ok: result.ok, channel: record.channel, attempts: result.attempts,
      httpStatus: result.status ?? null, error: result.error,
      statusLabel: result.statusLabel, delivery: updated,
    });
  });
}

/** Oracle summary delivery (Phase 8B; PagerDuty/Jira Phase 12):
 *  scheduled/on-demand briefings and handovers go out through the same
 *  configured alerting channels as alerts -- webhook, email (SMTP),
 *  Slack, Teams, PagerDuty (Events API v2 trigger; severity derived
 *  from the summary facts, routine briefings are info, not a page),
 *  Jira (REST issue create). A channel only ever sends when the
 *  operator explicitly selected it on a schedule/deliver request.
 *  Every requested channel reports its real result; a channel that is
 *  not configured/enabled reports configured:false instead of
 *  claiming delivery. Alert level thresholds do not apply to
 *  summaries, and Jira's autoTicket/minAlertLevel govern automatic
 *  alert tickets only -- explicitly selecting the jira summary
 *  channel needs the Jira credentials, not autoTicket, so briefings
 *  never force alert ticketing on. Configured dispatches are
 *  recorded in the delivery history (Phase 11A) with dead-letter +
 *  redrive for every channel, PagerDuty/Jira included. */
export const SUMMARY_CHANNELS =
  ['webhook', 'email', 'slack', 'teams', 'pagerduty', 'jira'] as const;

export function summaryChannelStatus(systemConfig: any, integrations: any,
  instanceId?: string) {
  const resolved = resolveDeliveryConfig(systemConfig, integrations, instanceId);
  systemConfig = resolved.systemConfig;
  integrations = resolved.integrations;
  const chat = integrations?.chat || {};
  const email = integrations?.email || {};
  const jiraMissing = jiraMissingFields(integrations?.jira || {});
  return {
    webhook: { configured: !!(systemConfig?.webhookEnabled && systemConfig?.webhookUrl),
      detail: systemConfig?.webhookUrl
        ? (systemConfig?.webhookEnabled ? 'webhook URL set and enabled' : 'webhook URL set but webhookEnabled is off')
        : 'webhook URL is not configured' },
    email: { configured: !!(systemConfig?.emailNotifications &&
        (email.host || process.env.SMTP_HOST) && (email.to || systemConfig?.adminEmail)),
      detail: !systemConfig?.emailNotifications ? 'emailNotifications is off'
        : !(email.host || process.env.SMTP_HOST) ? 'SMTP host is not configured'
        : !(email.to || systemConfig?.adminEmail) ? 'email recipient (integrations email.to or adminEmail) is not configured'
        : 'SMTP host and recipient configured' },
    slack: { configured: !!(chat.enabled && chat.slackWebhook),
      detail: chat.slackWebhook
        ? (chat.enabled ? 'Slack webhook set and chat integrations enabled' : 'Slack webhook set but chat integrations are disabled')
        : 'Slack webhook is not configured' },
    teams: { configured: !!(chat.enabled && chat.teamsWebhook),
      detail: chat.teamsWebhook
        ? (chat.enabled ? 'Teams webhook set and chat integrations enabled' : 'Teams webhook set but chat integrations are disabled')
        : 'Teams webhook is not configured' },
    pagerduty: { configured: !!(chat.enabled && chat.pagerdutyKey),
      detail: chat.pagerdutyKey
        ? (chat.enabled ? 'PagerDuty routing key set and chat integrations enabled' : 'PagerDuty routing key set but chat integrations are disabled')
        : 'PagerDuty routing key is not configured' },
    jira: { configured: jiraMissing.length === 0,
      detail: jiraMissing.length === 0
        ? 'Jira site URL, user email, API token and project key set'
        : `Jira is not configured: missing ${jiraMissing.join(', ')}` },
  };
}

/** Send one Oracle summary to one channel. Honest not-configured when
 *  the channel is unknown or not configured/enabled; nothing is sent
 *  in that case. Used by dispatchSummary and dead-letter redrive. */
export async function sendSummaryToChannel(channel: string, summary: any,
  systemConfig: any, integrations: any): Promise<DeliveryResult> {
  ({ systemConfig, integrations } =
    resolveDeliveryConfig(systemConfig, integrations, summary?.instanceId));
  if (!(SUMMARY_CHANNELS as readonly string[]).includes(channel))
    return { channel, ok: false, configured: false, statusLabel: 'not_configured',
      error: `Unknown summary channel "${channel}" (supported: ${SUMMARY_CHANNELS.join(', ')})` };
  const st = (summaryChannelStatus(systemConfig, integrations) as any)[channel];
  if (!st.configured)
    return { channel, ok: false, configured: false, statusLabel: 'not_configured',
      error: `Not delivered: ${st.detail}` };
  const title = String(summary?.title || 'Cyverax Horus Shield Oracle summary').slice(0, 300);
  // A redrive re-sends the stored snapshot; if that snapshot was capped
  // when recorded, say so in the delivered text instead of silently
  // sending a truncated briefing as if it were whole.
  const text = String(summary?.text || '') + (summary?.textTruncated
    ? (summary?.lang === 'es'
      ? `\n… (texto truncado en el registro de entrega; resumen completo ${summary?.id || ''} en el historial del Oráculo)`
      : `\n… (text truncated in the delivery record; full summary ${summary?.id || ''} in Oracle history)`)
    : '');
  if (channel === 'webhook') return postJson('webhook', systemConfig.webhookUrl, {
    source: 'eyeofhorus', type: 'oracle-summary',
    summary: { id: summary.id || null, kind: summary.kind, title,
      generatedAt: summary.generatedAt, lang: summary.lang,
      instanceId: summary.instanceId || 'default', empty: !!summary.empty,
      facts: summary.facts || {}, citations: summary.citations || [], text },
  }, {}, { redact: urlSecrets(systemConfig.webhookUrl) });
  if (channel === 'email') return sendEmail({
    ...(integrations?.email || {}), adminEmail: systemConfig.adminEmail,
    subject: `[Cyverax Horus Shield Oracle] ${title}`, body: text,
  }, { level: 0, rule: title });
  if (channel === 'slack') return postJson('slack', integrations.chat.slackWebhook, {
    text: `*${title}*\n${text.slice(0, 3500)}` +
      (text.length > 3500 ? `\n\u2026 (truncated for Slack; full summary ${summary.id || ''} in Oracle history)` : ''),
  }, {}, { redact: urlSecrets(integrations.chat.slackWebhook) });
  if (channel === 'pagerduty')
    return sendPagerDutySummary(integrations.chat.pagerdutyKey, summary);
  if (channel === 'jira') return sendJiraSummary(integrations.jira || {}, summary);
  return postJson('teams', integrations.chat.teamsWebhook, {
    '@type': 'MessageCard', '@context': 'https://schema.org/extensions',
    summary: title, themeColor: '4F46E5', title: `Cyverax Horus Shield Oracle: ${title}`,
    text: text.slice(0, 3500) +
      (text.length > 3500 ? `\n\u2026 (truncated for Teams; full summary ${summary.id || ''} in Oracle history)` : ''),
  }, {}, { redact: urlSecrets(integrations.chat.teamsWebhook) });
}

export async function dispatchSummary(summary: any, channels: string[],
  systemConfig: any, integrations: any): Promise<DeliveryResult[]> {
  const results = await Promise.all([...new Set(channels || [])].map((channel) =>
    sendSummaryToChannel(channel, summary, systemConfig, integrations)));
  // Phase 11A: configured Oracle dispatches join the persistent
  // delivery history (kind oracle-summary); a final failure is a dead
  // letter an operator/admin can redrive. Unconfigured channels were
  // never attempted and are not recorded (same rule as alerts).
  for (const result of results) {
    if (!result.configured) { result.statusLabel = 'not_configured'; continue; }
    try {
      const record = await recordDelivery({
        channel: result.channel, kind: 'oracle-summary', summary,
        ok: result.ok, configured: result.configured, status: result.status,
        error: result.error, attempts: result.attemptHistory,
      });
      if (record) {
        result.deliveryRecordId = record.id;
        result.deadLetter = record.status === 'dead_letter';
      }
    } catch (e: any) {
      console.error('[Cyverax Horus Shield] Oracle delivery history record failed:', e?.message || e);
    }
    result.statusLabel = statusLabelOf(result);
  }
  return results;
}

/** Re-drive one dead letter against the channel's current
 *  configuration. Oracle summaries re-send the stored summary snapshot
 *  through the summary channel rules (enabled/configured toggles
 *  honored); alerts re-send the stored alert snapshot. The outcome is
 *  appended to the same history record. */
// One in-flight redrive per record: two operators (or a double-click)
// redriving the same dead letter concurrently must not double-send --
// for Jira/email there is no destination-side dedupe to save us. The
// second caller waits, re-reads the record, and is refused as
// already-delivered if the first one succeeded.
const redrivesInFlight = new Map<string, Promise<any>>();
export async function redriveDelivery(record: any, systemConfig: any,
  integrations: any): Promise<{ result: DeliveryResult; delivery: any }> {
  // Loop, not a single wait: several queued callers wake together when
  // one redrive finishes, and each must re-check for the next holder.
  while (redrivesInFlight.has(record.id))
    await redrivesInFlight.get(record.id)!.catch(() => {});
  const run = (async () => {
    const fresh = await getDelivery(record.id);
    const current = fresh || record;
    if (current.status === 'delivered') {
      const result: DeliveryResult = {
        channel: current.channel, ok: true, configured: true,
        alreadyDelivered: true, deliveryRecordId: current.id,
        deadLetter: false, statusLabel: 'delivered', attempts: 0,
        error: 'Delivery already succeeded; nothing was sent again.',
      };
      return { result, delivery: current };
    }
    // Redrive uses the record's tenant's current config (Phase 17B),
    // never another tenant's destinations.
    const tenant = resolveDeliveryConfig(
      systemConfig, integrations, current.instanceId);
    const result = current.kind === 'oracle-summary'
      ? await sendSummaryToChannel(current.channel,
          { ...(current.summary || {}), instanceId: current.instanceId },
          tenant.systemConfig, tenant.integrations)
      : await sendToChannel(current.channel,
          { ...(current.alert || {}), instanceId: current.instanceId },
          tenant.systemConfig, tenant.integrations);
    const delivery = await applyRedriveResult(current.id, {
      ok: result.ok, configured: result.configured, status: result.status,
      error: result.error, attempts: result.attemptHistory,
    });
    result.deliveryRecordId = current.id;
    result.deadLetter = delivery?.status === 'dead_letter';
    result.statusLabel = statusLabelOf(result);
    return { result, delivery };
  })();
  redrivesInFlight.set(record.id, run);
  try { return await run; }
  finally {
    if (redrivesInFlight.get(record.id) === run)
      redrivesInFlight.delete(record.id);
  }
}
