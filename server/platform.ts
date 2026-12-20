import crypto from 'crypto';
import dgram from 'dgram';
import net from 'net';
import os from 'os';
import type { Express } from 'express';
import { computeUsage, getLicense } from './suites';
import { mdmDeviceCount } from './mdm';
import { getComplianceState } from './compliance';
import { getDbConfig } from './db/index';
import {
  KvStore, actorOf, asyncRoute, cleanStr, nowIso, requireAdmin,
  sha256Hex, timingSafeEqualStr, uid, type SuitesContext,
} from './suitesStore';

// ---------------------------------------------------------------------------
// Phase 6 platform depth: billing/payment abstraction (Stripe), multi-
// instance federation (master -> child), audit-log export/forwarding
// (CEF / RFC 5424 syslog), and HA / read-replica status.
//
// Honesty rules:
//  - No payment keys -> paymentProcessing stays "not_configured"; invoices
//    are real local records (draft/open/paid/past_due/void) generated from
//    measured suite usage, with a real PDF. Stripe sync/webhooks only run
//    when STRIPE_SECRET_KEY / STRIPE_WEBHOOK_SECRET are configured.
//  - Federation aggregates only what child instances actually report over
//    an HMAC-signed channel; unreachable children are reported as such and
//    totals are flagged partial. No child data is invented.
//  - Dunning records reminders/escalation and can POST to an operator
//    webhook; it never auto-suspends a tenant (operator decision).
// ---------------------------------------------------------------------------

export interface PlatformContext {
  getAgents: () => any[];
  getAlerts: () => any[];
  getCases: () => any[];
  getInstances: () => any[];
  getAuditLog: () => any[];
}

// --- Billing ----------------------------------------------------------------

type InvoiceStatus = 'draft' | 'open' | 'paid' | 'past_due' | 'void' | 'uncollectible';
interface InvoiceLine { description: string; quantity: number; unitPriceUsd: number; amountUsd: number }
interface Invoice {
  id: string; number: string; period: string; tenantName: string;
  instanceId: string; suiteId: string | null; customerName: string;
  customerEmail: string; lines: InvoiceLine[]; totalUsd: number;
  currency: 'USD'; status: InvoiceStatus; createdAt: string; createdBy: string;
  issuedAt: string | null; dueAt: string | null; paidAt: string | null;
  paymentMethod: string; paymentReference: string;
  endpoints: any; dunning: Array<{ at: string; stage: string; detail: string; delivered: string }>;
  stripe: { customerId: string; invoiceId: string; hostedInvoiceUrl: string; status: string } | null;
  history: Array<{ at: string; by: string; action: string; detail: string }>;
}
interface BillingState {
  invoices: Invoice[]; seq: number; stripeCustomerId: string;
  processedStripeEvents: string[];
}
const billingStore = new KvStore<BillingState>('p6.billing', () => ({
  invoices: [], seq: 0, stripeCustomerId: '', processedStripeEvents: [],
}));

const stripeKey = () => (process.env.STRIPE_SECRET_KEY || '').trim();
const stripeBase = () =>
  (process.env.STRIPE_API_BASE || 'https://api.stripe.com').replace(/\/+$/, '');

export function billingStatus() {
  const configured = !!stripeKey();
  return {
    paymentProcessing: configured ? 'stripe_configured' : 'not_configured',
    provider: configured ? 'stripe' : null,
    // Never echo key material; only whether it looks like a test key.
    stripeMode: configured ? (stripeKey().startsWith('sk_test_') ? 'test' : 'live') : null,
    webhookConfigured: !!(process.env.STRIPE_WEBHOOK_SECRET || '').trim(),
    dunningWebhookConfigured: !!(process.env.BILLING_DUNNING_WEBHOOK_URL || '').trim(),
    note: configured
      ? 'Stripe is configured: invoices can be synced to Stripe and paid via the hosted invoice page; webhooks reconcile payment state.'
      : 'No payment keys are configured (STRIPE_SECRET_KEY unset). Invoices, PDFs and dunning work locally; collect payment externally and mark invoices paid, or set STRIPE_SECRET_KEY + STRIPE_WEBHOOK_SECRET to enable Stripe.',
  };
}

function refreshInvoiceStatus(inv: Invoice): void {
  if (inv.status === 'open' && inv.dueAt && Date.parse(inv.dueAt) < Date.now())
    inv.status = 'past_due';
}
function invoiceView(inv: Invoice) {
  refreshInvoiceStatus(inv);
  const overdueDays = inv.dueAt && ['open', 'past_due'].includes(inv.status)
    ? Math.max(0, Math.floor((Date.now() - Date.parse(inv.dueAt)) / 86400000)) : 0;
  return { ...inv, overdueDays,
    graceUntil: inv.dueAt ? new Date(Date.parse(inv.dueAt) + 14 * 86400000).toISOString() : null,
    suspensionRecommended: inv.status === 'past_due' && overdueDays >= 30 };
}

// Minimal, valid single-page PDF (uncompressed text) for an invoice.
export function invoicePdf(inv: Invoice): Buffer {
  const esc = (s: string) => String(s).replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(').replace(/\)/g, '\\)')
    .replace(/[^\x20-\x7e]/g, '?').slice(0, 110);
  const lines: Array<[number, string]> = [
    [18, `Cyverax invoice ${inv.number}`],
    [11, `Tenant: ${inv.tenantName || inv.customerName || '(unnamed)'}`],
    [11, `Period: ${inv.period}   Status: ${inv.status}   Currency: USD`],
    [11, `Issued: ${inv.issuedAt || inv.createdAt}   Due: ${inv.dueAt || 'on receipt'}`],
    [11, ''],
    ...inv.lines.map((l): [number, string] =>
      [11, `${l.description}  x${l.quantity}  @ $${l.unitPriceUsd.toFixed(2)}  =  $${l.amountUsd.toFixed(2)}`]),
    [11, ''],
    [14, `Total due: $${inv.totalUsd.toFixed(2)} USD`],
    [10, inv.stripe?.hostedInvoiceUrl
      ? `Pay online: ${inv.stripe.hostedInvoiceUrl}`
      : 'Payment: as agreed with Cyverax (no online payment link on this invoice).'],
    [9, `Invoice id ${inv.id} - generated by Eyeofhorus from measured suite usage.`],
  ];
  let y = 760; const ops: string[] = [];
  for (const [size, text] of lines) {
    if (text) ops.push(`BT /F1 ${size} Tf 56 ${y} Td (${esc(text)}) Tj ET`);
    y -= size + 10;
  }
  const stream = ops.join('\n');
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] ' +
      '/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    `<< /Length ${Buffer.byteLength(stream)} >>\nstream\n${stream}\nendstream`,
  ];
  let pdf = '%PDF-1.4\n'; const offsets: number[] = [];
  objects.forEach((body, i) => {
    offsets.push(Buffer.byteLength(pdf));
    pdf += `${i + 1} 0 obj\n${body}\nendobj\n`;
  });
  const xrefAt = Buffer.byteLength(pdf);
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n` +
    offsets.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`).join('') +
    `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefAt}\n%%EOF\n`;
  return Buffer.from(pdf, 'utf8');
}

async function stripeCall(path: string, form: Record<string, string>,
  idempotencyKey: string): Promise<any> {
  const res = await fetch(`${stripeBase()}${path}`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${stripeKey()}`,
      'Content-Type': 'application/x-www-form-urlencoded',
      'Idempotency-Key': idempotencyKey,
    },
    body: new URLSearchParams(form).toString(),
    signal: AbortSignal.timeout(15000),
  });
  const data: any = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(
    new Error(`Stripe ${path} failed (${res.status}): ${data?.error?.message || 'unknown error'}`),
    { status: 502 });
  return data;
}

const DUNNING_STAGES: Array<[number, string]> = [
  [0, 'due'], [3, 'reminder-3d'], [7, 'reminder-7d'],
  [14, 'grace-ended-14d'], [30, 'suspension-recommended-30d'],
];
export async function runDunning(actor = 'system'): Promise<any> {
  const state = await billingStore.load();
  const actions: any[] = [];
  for (const inv of state.invoices) {
    refreshInvoiceStatus(inv);
    if (!['open', 'past_due'].includes(inv.status) || !inv.dueAt) continue;
    const overdueDays = Math.floor((Date.now() - Date.parse(inv.dueAt)) / 86400000);
    for (const [day, stage] of DUNNING_STAGES) {
      if (overdueDays < day || inv.dunning.some((d) => d.stage === stage)) continue;
      let delivered = 'recorded-only (no BILLING_DUNNING_WEBHOOK_URL configured)';
      const hook = (process.env.BILLING_DUNNING_WEBHOOK_URL || '').trim();
      if (hook) {
        try {
          const r = await fetch(hook, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ type: 'billing.dunning', stage, invoice: invoiceView(inv) }),
            signal: AbortSignal.timeout(8000),
          });
          delivered = r.ok ? `webhook delivered (${r.status})` : `webhook failed (${r.status})`;
        } catch (e: any) { delivered = `webhook failed: ${e?.message || e}`; }
      }
      const entry = { at: nowIso(), stage,
        detail: `Invoice ${inv.number} is ${Math.max(0, overdueDays)} day(s) past due; ` +
          (stage === 'suspension-recommended-30d'
            ? 'suspension is recommended but NOT automatic - an operator must decide.'
            : 'payment reminder stage reached.'),
        delivered };
      inv.dunning.push(entry);
      inv.history.push({ at: nowIso(), by: actor, action: 'dunning', detail: `${stage}: ${delivered}` });
      actions.push({ invoiceId: inv.id, number: inv.number, ...entry });
    }
  }
  await billingStore.save();
  return { ranAt: nowIso(), actions,
    note: 'Dunning records stages and optionally posts to BILLING_DUNNING_WEBHOOK_URL. It never suspends a tenant automatically.' };
}

// --- Federation (master -> child instances) ---------------------------------

interface ChildInstance {
  id: string; name: string; childId: string; baseUrl: string;
  secretEnc: string; enabled: boolean; createdAt: string; createdBy: string;
  lastPollAt: string | null; lastOkAt: string | null; lastError: string;
  lastSummary: any | null;
}
interface FederationState {
  children: ChildInstance[];
  identity: { childId: string; secretHash: string; setAt: string; setBy: string } | null;
}
const federationStore = new KvStore<FederationState>('p6.federation', () => ({
  children: [], identity: null,
}));

function federationKeyMaterial(): string {
  return (process.env.FEDERATION_ENCRYPTION_KEY || process.env.JWT_SECRET ||
    process.env.AGENT_ENROLLMENT_KEY || '').trim();
}
function encryptSecret(plain: string): string {
  const material = federationKeyMaterial();
  if (!material) throw Object.assign(new Error(
    'No key material to encrypt the child secret at rest: set FEDERATION_ENCRYPTION_KEY (or JWT_SECRET) on the master instance.'),
    { status: 501 });
  const key = crypto.createHash('sha256').update(material).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return ['v1', iv.toString('base64url'), cipher.getAuthTag().toString('base64url'),
    data.toString('base64url')].join('.');
}
function decryptSecret(enc: string): string {
  const [, iv, tag, data] = enc.split('.');
  const key = crypto.createHash('sha256').update(federationKeyMaterial()).digest();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'));
  decipher.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(data, 'base64url')), decipher.final()]).toString('utf8');
}
// The HMAC key is sha256(secret) hex, so a child only ever stores the hash
// of its secret and can still verify master requests.
export function federationSignature(secretOrHash: string, childId: string,
  timestamp: string, nonce: string, isHash = false): string {
  const key = isHash ? secretOrHash : sha256Hex(secretOrHash);
  return crypto.createHmac('sha256', key)
    .update(`${childId}.${timestamp}.${nonce}.GET./api/federation/summary`).digest('hex');
}
const seenNonces = new Map<string, number>();

async function localSummary(ctx: PlatformContext): Promise<any> {
  const agents = ctx.getAgents() || [];
  const alerts = ctx.getAlerts() || [];
  const cases = ctx.getCases() || [];
  const now = Date.now();
  const active = agents.filter((a) => a.lastSeen && now - Date.parse(a.lastSeen) < 15 * 60000).length;
  const openAlerts = alerts.filter((a) => !/resolved|closed/i.test(String(a.status || 'open')));
  const compliance = getComplianceState();
  const latestScan = compliance.scans[0] || null;
  const usage = await computeUsage(
    { getAgents: ctx.getAgents, getMdmDeviceCount: mdmDeviceCount } as SuitesContext, null);
  const license = await getLicense();
  return {
    version: process.env.npm_package_version || '0.17.0',
    generatedAt: nowIso(),
    instances: (ctx.getInstances() || []).length,
    agents: { total: agents.length, active, stale: agents.length - active },
    alerts: { total: alerts.length, open: openAlerts.length,
      criticalOpen: openAlerts.filter((a) => Number(a.level) >= 12).length },
    cases: { total: cases.length,
      open: cases.filter((c) => !/resolved|closed/i.test(String(c.status || 'open'))).length },
    compliance: latestScan ? { scanId: latestScan.id, finishedAt: latestScan.finishedAt,
      readiness: Object.fromEntries(Object.entries(latestScan.summary || {})
        .map(([k, v]: any) => [k, v?.readinessPercent ?? null])) }
      : { scanId: null, note: 'No compliance scan has run on this instance.' },
    suite: { suiteId: license.suiteId, status: usage.licenseStatus,
      billableEndpoints: usage.endpoints.billable, monthlyTotalUsd: usage.monthly.totalUsd },
  };
}

async function pollChild(child: ChildInstance): Promise<any> {
  child.lastPollAt = nowIso();
  try {
    const secret = decryptSecret(child.secretEnc);
    const timestamp = String(Math.floor(Date.now() / 1000));
    const nonce = crypto.randomBytes(12).toString('base64url');
    const res = await fetch(`${child.baseUrl}/api/federation/summary`, {
      headers: {
        'x-eoh-federation-child': child.childId,
        'x-eoh-federation-timestamp': timestamp,
        'x-eoh-federation-nonce': nonce,
        'x-eoh-federation-signature':
          federationSignature(secret, child.childId, timestamp, nonce),
      },
      redirect: 'manual', signal: AbortSignal.timeout(6000),
    });
    const data: any = await res.json().catch(() => null);
    if (!res.ok || !data?.summary)
      throw new Error(`child returned ${res.status}${data?.error ? `: ${data.error}` : ''}`);
    child.lastOkAt = nowIso(); child.lastError = ''; child.lastSummary = data.summary;
    return { ok: true, summary: data.summary };
  } catch (e: any) {
    child.lastError = String(e?.message || e).slice(0, 300);
    return { ok: false, error: child.lastError };
  }
}
function childView(c: ChildInstance) {
  const { secretEnc: _drop, ...rest } = c;
  return { ...rest, secretStored: 'aes-256-gcm-encrypted' };
}

// --- Audit export / forwarding (CEF + RFC 5424 syslog) -----------------------

interface AuditForwardState {
  enabled: boolean; host: string; port: number; protocol: 'udp' | 'tcp';
  format: 'cef' | 'syslog'; facility: number;
  sent: number; failed: number; lastSentAt: string | null; lastError: string;
}
const auditForwardStore = new KvStore<AuditForwardState>('p6.auditForward', () => ({
  enabled: false, host: '', port: 514, protocol: 'udp', format: 'cef',
  facility: 13, sent: 0, failed: 0, lastSentAt: null, lastError: '',
}));

const cefEsc = (s: any) => String(s ?? '').replace(/\\/g, '\\\\')
  .replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const cefExtEsc = (s: any) => String(s ?? '').replace(/\\/g, '\\\\')
  .replace(/=/g, '\\=').replace(/\r?\n/g, ' ');
export function auditToCef(entry: any): string {
  const sev = /delete|revoke|reset|void|suspend/i.test(String(entry.action || '')) ? 7 : 3;
  return `CEF:0|Cyverax|Eyeofhorus|0.17.0|${cefEsc(entry.action || 'audit')}|` +
    `${cefEsc(entry.action || 'audit')}|${sev}|` +
    `rt=${Date.parse(entry.timestamp || '') || Date.now()} ` +
    `suser=${cefExtEsc(entry.actor || '')} src=${cefExtEsc(entry.ip || '')} ` +
    `cs1Label=instance cs1=${cefExtEsc(entry.instanceId || 'default')} ` +
    `msg=${cefExtEsc(entry.detail || '')} externalId=${cefExtEsc(entry.id || '')}` +
    (entry.hash ? ` cn1Label=auditSeq cn1=${Number(entry.seq) || 0} cs2Label=auditHash cs2=${cefExtEsc(entry.hash)} cs3Label=auditPrevHash cs3=${cefExtEsc(entry.prevHash || '')}` : '');
}
export function auditToSyslog(entry: any, facility = 13): string {
  const pri = facility * 8 + 6; // informational
  const ts = entry.timestamp || nowIso();
  const sd = `[eyeofhorus@0 instance="${String(entry.instanceId || 'default').replace(/["\\\]]/g, '')}" ` +
    `actor="${String(entry.actor || '').replace(/["\\\]]/g, '')}" ` +
    `action="${String(entry.action || '').replace(/["\\\]]/g, '')}"` +
    (entry.hash ? ` seq="${Number(entry.seq) || 0}" hash="${String(entry.hash).replace(/["\\\]]/g, '')}" prevHash="${String(entry.prevHash || '').replace(/["\\\]]/g, '')}"` : '') + `]`;
  return `<${pri}>1 ${ts} ${os.hostname()} eyeofhorus - ${entry.id || '-'} ${sd} ` +
    `${entry.action || 'audit'} ${entry.detail || ''}`.trim();
}
async function sendSyslogLine(cfg: AuditForwardState, line: string): Promise<void> {
  if (cfg.protocol === 'udp') {
    await new Promise<void>((resolve, reject) => {
      const sock = dgram.createSocket('udp4');
      sock.send(Buffer.from(line), cfg.port, cfg.host, (err) => {
        sock.close(); err ? reject(err) : resolve();
      });
    });
  } else {
    await new Promise<void>((resolve, reject) => {
      const sock = net.connect({ host: cfg.host, port: cfg.port });
      sock.setTimeout(5000);
      sock.once('connect', () => sock.end(`${line}\n`, () => resolve()));
      sock.once('timeout', () => { sock.destroy(); reject(new Error('TCP syslog connect timed out')); });
      sock.once('error', reject);
    });
  }
}
/** Fire-and-forget forwarding hook called from server.ts audit(). */
export function forwardAuditEntry(entry: any): void {
  const cfg = auditForwardStore.peek();
  if (!cfg?.enabled || !cfg.host) return;
  const line = cfg.format === 'cef' ? auditToCef(entry) : auditToSyslog(entry, cfg.facility);
  sendSyslogLine(cfg, line).then(async () => {
    cfg.sent += 1; cfg.lastSentAt = nowIso(); cfg.lastError = '';
    await auditForwardStore.save().catch(() => {});
  }).catch(async (e) => {
    cfg.failed += 1; cfg.lastError = String(e?.message || e).slice(0, 300);
    await auditForwardStore.save().catch(() => {});
  });
}

// --- Routes ------------------------------------------------------------------

export function registerPlatformRoutes(app: Express, ctx: PlatformContext): void {
  const suitesCtx = { getAgents: ctx.getAgents, getMdmDeviceCount: mdmDeviceCount } as SuitesContext;

  // Billing status / invoices (operator read; mutations admin-only).
  app.get('/api/billing/status', asyncRoute(async (_req, res) => {
    const state = await billingStore.load();
    const invoices = state.invoices.map(invoiceView);
    res.json({ ...billingStatus(),
      invoices: invoices.length,
      outstandingUsd: invoices.filter((i) => ['open', 'past_due'].includes(i.status))
        .reduce((a, i) => a + i.totalUsd, 0),
      pastDue: invoices.filter((i) => i.status === 'past_due').length });
  }));
  app.get('/api/billing/invoices', asyncRoute(async (_req, res) => {
    const state = await billingStore.load();
    res.json(state.invoices.map(invoiceView));
  }));
  app.post('/api/billing/invoices', requireAdmin, asyncRoute(async (req, res) => {
    const license = await getLicense();
    const usage = await computeUsage(suitesCtx, null);
    if (!usage.suite) {
      res.status(409).json({ error: 'No Cyverax suite is assigned to this deployment; assign a suite before generating an invoice. No invoice was created.' });
      return;
    }
    const period = cleanStr(req.body?.period, 20) || nowIso().slice(0, 7);
    if (!/^\d{4}-\d{2}$/.test(period)) {
      res.status(400).json({ error: 'period must be YYYY-MM.' }); return;
    }
    const state = await billingStore.load();
    const existing = state.invoices.find((i) => i.period === period &&
      i.instanceId === license.instanceId && i.status !== 'void');
    if (existing && req.body?.allowDuplicate !== true) {
      res.status(409).json({ error: `An invoice for ${period} already exists (${existing.number}). Pass allowDuplicate:true to create another.`,
        invoice: invoiceView(existing) });
      return;
    }
    const lines: InvoiceLine[] = [{
      description: `${usage.suite.name} suite (${usage.suite.includedEndpoints} endpoints included)`,
      quantity: 1, unitPriceUsd: usage.suite.monthlyPriceUsd, amountUsd: usage.monthly.baseUsd,
    }, ...(usage.endpoints.overage > 0 ? [{
      description: `Extra endpoints over ${usage.suite.includedEndpoints} included`,
      quantity: usage.endpoints.overage, unitPriceUsd: usage.suite.overagePerEndpointUsd,
      amountUsd: usage.monthly.overageUsd,
    }] : [])];
    const inv: Invoice = {
      id: uid('inv'), number: '', period,
      tenantName: license.tenantName, instanceId: license.instanceId,
      suiteId: license.suiteId,
      customerName: cleanStr(req.body?.customerName, 200) || license.tenantName,
      customerEmail: cleanStr(req.body?.customerEmail, 200),
      lines, totalUsd: usage.monthly.totalUsd, currency: 'USD', status: 'draft',
      createdAt: nowIso(), createdBy: actorOf(req), issuedAt: null, dueAt: null,
      paidAt: null, paymentMethod: '', paymentReference: '',
      endpoints: usage.endpoints, dunning: [], stripe: null,
      history: [{ at: nowIso(), by: actorOf(req), action: 'created',
        detail: `Generated from measured usage: ${usage.endpoints.billable} billable endpoints.` }],
    };
    if (req.body?.dueAt) {
      const due = Date.parse(String(req.body.dueAt));
      if (!Number.isFinite(due)) { res.status(400).json({ error: 'dueAt must be a valid date.' }); return; }
      inv.dueAt = new Date(due).toISOString();
    }
    await billingStore.mutate((s) => {
      s.seq += 1;
      inv.number = `CYV-${period.replace('-', '')}-${String(s.seq).padStart(4, '0')}`;
      s.invoices.unshift(inv);
    });
    res.status(201).json(invoiceView(inv));
  }));
  const findInvoice = async (id: string) =>
    (await billingStore.load()).invoices.find((i) => i.id === id || i.number === id);
  app.post('/api/billing/invoices/:id/finalize', requireAdmin, asyncRoute(async (req, res) => {
    const inv = await findInvoice(String(req.params.id));
    if (!inv) { res.status(404).json({ error: 'Invoice not found.' }); return; }
    if (inv.status !== 'draft') {
      res.status(409).json({ error: `Invoice is ${inv.status}; only a draft can be finalized.` }); return;
    }
    const dueDays = Number.isFinite(Number(req.body?.dueDays))
      ? Math.max(0, Math.min(120, Number(req.body.dueDays))) : 14;
    inv.status = 'open'; inv.issuedAt = nowIso();
    if (!inv.dueAt) inv.dueAt = new Date(Date.now() + dueDays * 86400000).toISOString();
    inv.history.push({ at: nowIso(), by: actorOf(req), action: 'finalized',
      detail: `Issued, due ${inv.dueAt}.` });
    refreshInvoiceStatus(inv);
    await billingStore.save();
    res.json(invoiceView(inv));
  }));
  app.post('/api/billing/invoices/:id/mark-paid', requireAdmin, asyncRoute(async (req, res) => {
    const inv = await findInvoice(String(req.params.id));
    if (!inv) { res.status(404).json({ error: 'Invoice not found.' }); return; }
    if (['paid', 'void'].includes(inv.status)) {
      res.status(409).json({ error: `Invoice is already ${inv.status}.` }); return;
    }
    inv.status = 'paid'; inv.paidAt = nowIso();
    inv.paymentMethod = cleanStr(req.body?.method, 60) || 'manual';
    inv.paymentReference = cleanStr(req.body?.reference, 200);
    inv.history.push({ at: nowIso(), by: actorOf(req), action: 'marked-paid',
      detail: `${inv.paymentMethod} ${inv.paymentReference}`.trim() });
    await billingStore.save();
    res.json(invoiceView(inv));
  }));
  app.post('/api/billing/invoices/:id/void', requireAdmin, asyncRoute(async (req, res) => {
    const inv = await findInvoice(String(req.params.id));
    if (!inv) { res.status(404).json({ error: 'Invoice not found.' }); return; }
    if (inv.status === 'paid') {
      res.status(409).json({ error: 'A paid invoice cannot be voided; issue a credit/refund in your payment system instead.' }); return;
    }
    inv.status = 'void';
    inv.history.push({ at: nowIso(), by: actorOf(req), action: 'voided',
      detail: cleanStr(req.body?.reason, 300) });
    await billingStore.save();
    res.json(invoiceView(inv));
  }));
  app.get('/api/billing/invoices/:id/pdf', asyncRoute(async (req, res) => {
    const inv = await findInvoice(String(req.params.id));
    if (!inv) { res.status(404).json({ error: 'Invoice not found.' }); return; }
    refreshInvoiceStatus(inv);
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${inv.number}.pdf"`);
    res.send(invoicePdf(inv));
  }));
  app.post('/api/billing/invoices/:id/stripe-sync', requireAdmin, asyncRoute(async (req, res) => {
    if (!stripeKey()) {
      res.status(501).json({ error: 'Stripe is not configured: set STRIPE_SECRET_KEY (and STRIPE_WEBHOOK_SECRET for payment reconciliation) on the server. The local invoice and PDF remain valid for external collection.',
        paymentProcessing: 'not_configured' });
      return;
    }
    const inv = await findInvoice(String(req.params.id));
    if (!inv) { res.status(404).json({ error: 'Invoice not found.' }); return; }
    if (inv.status === 'paid' || inv.status === 'void') {
      res.status(409).json({ error: `Invoice is ${inv.status}; nothing to sync.` }); return;
    }
    try {
      const state = await billingStore.load();
      let customerId = inv.stripe?.customerId || state.stripeCustomerId;
      if (!customerId) {
        const customer = await stripeCall('/v1/customers', {
          name: inv.customerName || inv.tenantName || 'Cyverax customer',
          ...(inv.customerEmail ? { email: inv.customerEmail } : {}),
          'metadata[eyeofhorus_instance_id]': inv.instanceId,
        }, `eoh-customer-${inv.instanceId}`);
        customerId = customer.id; state.stripeCustomerId = customerId;
      }
      let stripeInvoiceId = inv.stripe?.invoiceId || '';
      if (!stripeInvoiceId) {
        for (const [idx, line] of inv.lines.entries()) {
          await stripeCall('/v1/invoiceitems', {
            customer: customerId, currency: 'usd',
            amount: String(Math.round(line.amountUsd * 100)),
            description: line.description,
          }, `eoh-${inv.id}-item-${idx}`);
        }
        const created = await stripeCall('/v1/invoices', {
          customer: customerId, collection_method: 'send_invoice',
          days_until_due: '14', auto_advance: 'false',
          description: `Cyverax invoice ${inv.number} (${inv.period})`,
          'metadata[eyeofhorus_invoice_id]': inv.id,
          'metadata[eyeofhorus_invoice_number]': inv.number,
        }, `eoh-${inv.id}-invoice`);
        stripeInvoiceId = created.id;
      }
      const finalized = await stripeCall(`/v1/invoices/${stripeInvoiceId}/finalize`, {},
        `eoh-${inv.id}-finalize`);
      let hosted = finalized.hosted_invoice_url || '';
      if (inv.customerEmail) {
        const sent = await stripeCall(`/v1/invoices/${stripeInvoiceId}/send`, {},
          `eoh-${inv.id}-send`);
        hosted = sent.hosted_invoice_url || hosted;
      }
      inv.stripe = { customerId, invoiceId: stripeInvoiceId,
        hostedInvoiceUrl: hosted, status: finalized.status || 'open' };
      if (inv.status === 'draft') {
        inv.status = 'open'; inv.issuedAt = nowIso();
        if (!inv.dueAt) inv.dueAt = new Date(Date.now() + 14 * 86400000).toISOString();
      }
      inv.history.push({ at: nowIso(), by: actorOf(req), action: 'stripe-synced',
        detail: `Stripe invoice ${stripeInvoiceId} (${inv.stripe.status}).` });
      await billingStore.save();
      res.json(invoiceView(inv));
    } catch (e: any) {
      res.status(e?.status || 502).json({ error: e?.message || 'Stripe sync failed.' });
    }
  }));
  // Stripe webhook: own signature auth (exempted in server.ts middleware).
  app.post('/api/billing/stripe/webhook', asyncRoute(async (req: any, res) => {
    const secret = (process.env.STRIPE_WEBHOOK_SECRET || '').trim();
    if (!secret) {
      res.status(501).json({ error: 'STRIPE_WEBHOOK_SECRET is not configured; webhook events are not accepted.' });
      return;
    }
    const raw: Buffer = req.rawBody || Buffer.from(JSON.stringify(req.body || {}));
    const header = String(req.get('stripe-signature') || '');
    const parts = Object.fromEntries(header.split(',').map((p) => {
      const [k, ...v] = p.split('='); return [k.trim(), v.join('=')];
    }));
    const timestamp = Number(parts.t);
    if (!timestamp || Math.abs(Date.now() / 1000 - timestamp) > 300 || !parts.v1) {
      res.status(400).json({ error: 'Invalid or stale Stripe-Signature timestamp.' }); return;
    }
    const expected = crypto.createHmac('sha256', secret)
      .update(`${timestamp}.${raw.toString('utf8')}`).digest('hex');
    if (!timingSafeEqualStr(expected, parts.v1)) {
      res.status(400).json({ error: 'Stripe-Signature verification failed.' }); return;
    }
    const event = req.body || {};
    const state = await billingStore.load();
    if (event.id && state.processedStripeEvents.includes(event.id)) {
      res.json({ received: true, duplicate: true }); return;
    }
    const obj = event.data?.object || {};
    const inv = state.invoices.find((i) =>
      i.id === obj.metadata?.eyeofhorus_invoice_id || i.stripe?.invoiceId === obj.id);
    if (inv) {
      if (event.type === 'invoice.paid' || event.type === 'invoice.payment_succeeded') {
        inv.status = 'paid'; inv.paidAt = nowIso(); inv.paymentMethod = 'stripe';
        inv.paymentReference = obj.id || '';
      } else if (event.type === 'invoice.payment_failed') {
        inv.status = 'past_due';
      } else if (event.type === 'invoice.voided') inv.status = 'void';
      else if (event.type === 'invoice.marked_uncollectible') inv.status = 'uncollectible';
      else if (event.type === 'invoice.finalized' && inv.status === 'draft') inv.status = 'open';
      if (inv.stripe) inv.stripe.status = obj.status || inv.stripe.status;
      inv.history.push({ at: nowIso(), by: 'stripe-webhook', action: event.type,
        detail: `Stripe invoice ${obj.id || ''} status ${obj.status || ''}` });
    }
    if (event.id) {
      state.processedStripeEvents.push(event.id);
      state.processedStripeEvents = state.processedStripeEvents.slice(-500);
    }
    await billingStore.save();
    res.json({ received: true, matched: !!inv });
  }));
  app.post('/api/billing/dunning/run', requireAdmin, asyncRoute(async (req, res) => {
    res.json(await runDunning(actorOf(req)));
  }));
  // Periodic dunning evaluation (records stages only; see runDunning note).
  const dunningTimer = setInterval(() => { runDunning().catch(() => {}); }, 6 * 3600000);
  dunningTimer.unref?.();

  // Federation: child identity + signed summary (own auth, exempted).
  app.get('/api/federation/identity', requireAdmin, asyncRoute(async (_req, res) => {
    const state = await federationStore.load();
    res.json({ identity: state.identity
      ? { childId: state.identity.childId, setAt: state.identity.setAt, setBy: state.identity.setBy }
      : null,
      note: 'Set an identity + shared secret here, then register this instance as a child on the master instance with the same childId and secret. Only the secret hash is stored here.' });
  }));
  app.put('/api/federation/identity', requireAdmin, asyncRoute(async (req, res) => {
    const childId = cleanStr(req.body?.childId, 100);
    const secret = typeof req.body?.secret === 'string' ? req.body.secret : '';
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{1,99}$/.test(childId)) {
      res.status(400).json({ error: 'childId must be alphanumeric/-/_/. (2-100 chars).' }); return;
    }
    if (secret.length < 24) {
      res.status(400).json({ error: 'Federation secret must be at least 24 characters.' }); return;
    }
    await federationStore.mutate((s) => {
      s.identity = { childId, secretHash: sha256Hex(secret), setAt: nowIso(), setBy: actorOf(req) };
    });
    res.json({ childId, note: 'Identity set. Register this childId + secret on the master instance; the secret itself is not stored here (hash only).' });
  }));
  app.get('/api/federation/summary', asyncRoute(async (req, res) => {
    const state = await federationStore.load();
    const identity = state.identity;
    const envSecret = (process.env.FEDERATION_CHILD_SECRET || '').trim();
    const envChildId = (process.env.FEDERATION_CHILD_ID || '').trim();
    const childId = String(req.get('x-eoh-federation-child') || '');
    const timestamp = String(req.get('x-eoh-federation-timestamp') || '');
    const nonce = String(req.get('x-eoh-federation-nonce') || '');
    const signature = String(req.get('x-eoh-federation-signature') || '');
    const secretHash = identity && identity.childId === childId ? identity.secretHash
      : envSecret && envChildId === childId ? sha256Hex(envSecret) : '';
    if (!secretHash) {
      res.status(401).json({ error: 'Unknown federation child identity on this instance.' }); return;
    }
    if (!timestamp || Math.abs(Date.now() / 1000 - Number(timestamp)) > 300 || !nonce) {
      res.status(401).json({ error: 'Stale or missing federation timestamp/nonce.' }); return;
    }
    const expected = federationSignature(secretHash, childId, timestamp, nonce, true);
    if (!timingSafeEqualStr(expected, signature)) {
      res.status(401).json({ error: 'Federation signature verification failed.' }); return;
    }
    const nonceKey = `${childId}:${nonce}`;
    if (seenNonces.has(nonceKey)) {
      res.status(401).json({ error: 'Federation nonce replay rejected.' }); return;
    }
    seenNonces.set(nonceKey, Date.now());
    for (const [k, at] of seenNonces) if (Date.now() - at > 600000) seenNonces.delete(k);
    res.json({ childId, summary: await localSummary(ctx) });
  }));

  // Federation: master-side child registry + aggregated dashboard.
  app.get('/api/federation/children', requireAdmin, asyncRoute(async (_req, res) => {
    const state = await federationStore.load();
    res.json(state.children.map(childView));
  }));
  app.post('/api/federation/children', requireAdmin, asyncRoute(async (req, res) => {
    const name = cleanStr(req.body?.name, 200);
    const childId = cleanStr(req.body?.childId, 100);
    const secret = typeof req.body?.secret === 'string' ? req.body.secret : '';
    let url: URL;
    try { url = new URL(String(req.body?.baseUrl || '')); } catch {
      res.status(400).json({ error: 'baseUrl must be a valid URL.' }); return;
    }
    if (!name || !childId) { res.status(400).json({ error: 'name and childId are required.' }); return; }
    if (secret.length < 24) {
      res.status(400).json({ error: 'Federation secret must be at least 24 characters (same secret set on the child).' }); return;
    }
    if (url.username || url.password) {
      res.status(400).json({ error: 'baseUrl must not contain credentials.' }); return;
    }
    if (url.hostname === '169.254.169.254' || url.hostname === 'metadata.google.internal') {
      res.status(400).json({ error: 'baseUrl points at a cloud metadata endpoint; refused.' }); return;
    }
    if (url.protocol !== 'https:' && req.body?.allowInsecureHttp !== true) {
      res.status(400).json({ error: 'Child baseUrl must be https. For a LAN-only child, pass allowInsecureHttp:true explicitly (summaries are HMAC-signed but not confidential over http).' }); return;
    }
    const state = await federationStore.load();
    if (state.children.some((c) => c.childId === childId)) {
      res.status(409).json({ error: `A child with childId "${childId}" is already registered.` }); return;
    }
    let secretEnc: string;
    try { secretEnc = encryptSecret(secret); } catch (e: any) {
      res.status(e?.status || 500).json({ error: e.message }); return;
    }
    const child: ChildInstance = {
      id: uid('child'), name, childId,
      baseUrl: `${url.origin}${url.pathname.replace(/\/+$/, '')}`,
      secretEnc, enabled: true, createdAt: nowIso(), createdBy: actorOf(req),
      lastPollAt: null, lastOkAt: null, lastError: '', lastSummary: null,
    };
    await federationStore.mutate((s) => { s.children.push(child); });
    const poll = await pollChild(child);
    await federationStore.save();
    res.status(201).json({ child: childView(child), poll });
  }));
  app.post('/api/federation/children/:id/poll', requireAdmin, asyncRoute(async (req, res) => {
    const state = await federationStore.load();
    const child = state.children.find((c) => c.id === String(req.params.id));
    if (!child) { res.status(404).json({ error: 'Child instance not found.' }); return; }
    const poll = await pollChild(child);
    await federationStore.save();
    res.json({ child: childView(child), poll });
  }));
  app.delete('/api/federation/children/:id', requireAdmin, asyncRoute(async (req, res) => {
    const state = await federationStore.load();
    const before = state.children.length;
    state.children = state.children.filter((c) => c.id !== String(req.params.id));
    if (state.children.length === before) {
      res.status(404).json({ error: 'Child instance not found.' }); return;
    }
    await federationStore.save();
    res.json({ success: true });
  }));
  app.get('/api/federation/dashboard', requireAdmin, asyncRoute(async (req, res) => {
    const state = await federationStore.load();
    const cached = String(req.query.cached || '') === '1';
    const children: any[] = [];
    for (const child of state.children.filter((c) => c.enabled)) {
      const poll = cached
        ? { ok: !!child.lastSummary, summary: child.lastSummary, error: child.lastError }
        : await pollChild(child);
      children.push({ id: child.id, name: child.name, childId: child.childId,
        baseUrl: child.baseUrl, reachable: poll.ok, error: poll.ok ? '' : (poll as any).error,
        lastOkAt: child.lastOkAt, summary: poll.ok ? (poll as any).summary : child.lastSummary,
        stale: !poll.ok && !!child.lastSummary });
    }
    if (!cached) await federationStore.save();
    const local = await localSummary(ctx);
    const reporting = children.filter((c) => c.reachable && c.summary);
    const sum = (fn: (s: any) => number) =>
      fn(local) + reporting.reduce((a, c) => a + fn(c.summary), 0);
    res.json({
      generatedAt: nowIso(), local, children,
      totals: {
        instancesReporting: 1 + reporting.length,
        childrenRegistered: children.length,
        childrenUnreachable: children.length - reporting.length,
        partial: reporting.length < children.length,
        agentsTotal: sum((s) => s.agents?.total || 0),
        agentsActive: sum((s) => s.agents?.active || 0),
        alertsOpen: sum((s) => s.alerts?.open || 0),
        alertsCriticalOpen: sum((s) => s.alerts?.criticalOpen || 0),
        casesOpen: sum((s) => s.cases?.open || 0),
        billableEndpoints: sum((s) => s.suite?.billableEndpoints || 0),
        monthlyTotalUsd: sum((s) => s.suite?.monthlyTotalUsd || 0),
      },
      note: reporting.length < children.length
        ? 'Totals are PARTIAL: unreachable children are excluded (their last summary, if any, is shown per-child and marked stale).'
        : 'Totals include this instance plus every registered child that reported just now.',
    });
  }));

  // Audit-log export + forwarding config (admin-only via RBAC prefix too).
  app.get('/api/audit-log/export', requireAdmin, asyncRoute(async (req, res) => {
    const format = String(req.query.format || 'jsonl').toLowerCase();
    const limit = Math.min(2000, Math.max(1, Number(req.query.limit) || 500));
    const entries = (ctx.getAuditLog() || []).slice(0, limit);
    if (format === 'cef') {
      res.setHeader('Content-Type', 'text/plain');
      res.setHeader('Content-Disposition', 'attachment; filename="eyeofhorus-audit.cef"');
      res.send(entries.map(auditToCef).join('\n') + (entries.length ? '\n' : ''));
    } else if (format === 'syslog') {
      res.setHeader('Content-Type', 'text/plain');
      res.setHeader('Content-Disposition', 'attachment; filename="eyeofhorus-audit.syslog"');
      res.send(entries.map((e) => auditToSyslog(e)).join('\n') + (entries.length ? '\n' : ''));
    } else if (format === 'jsonl') {
      res.setHeader('Content-Type', 'application/x-ndjson');
      res.setHeader('Content-Disposition', 'attachment; filename="eyeofhorus-audit.jsonl"');
      res.send(entries.map((e) => JSON.stringify(e)).join('\n') + (entries.length ? '\n' : ''));
    } else {
      res.status(400).json({ error: 'format must be cef, syslog, or jsonl.' });
    }
  }));
  app.get('/api/audit-log/forwarding', requireAdmin, asyncRoute(async (_req, res) => {
    res.json(await auditForwardStore.load());
  }));
  app.put('/api/audit-log/forwarding', requireAdmin, asyncRoute(async (req, res) => {
    const cfg = await auditForwardStore.load();
    if (req.body?.host !== undefined) cfg.host = cleanStr(req.body.host, 255);
    if (req.body?.port !== undefined) {
      const port = Number(req.body.port);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        res.status(400).json({ error: 'port must be 1-65535.' }); return;
      }
      cfg.port = port;
    }
    if (req.body?.protocol !== undefined) {
      if (!['udp', 'tcp'].includes(req.body.protocol)) {
        res.status(400).json({ error: 'protocol must be udp or tcp.' }); return;
      }
      cfg.protocol = req.body.protocol;
    }
    if (req.body?.format !== undefined) {
      if (!['cef', 'syslog'].includes(req.body.format)) {
        res.status(400).json({ error: 'format must be cef or syslog.' }); return;
      }
      cfg.format = req.body.format;
    }
    if (req.body?.facility !== undefined) {
      const f = Number(req.body.facility);
      if (!Number.isInteger(f) || f < 0 || f > 23) {
        res.status(400).json({ error: 'facility must be 0-23.' }); return;
      }
      cfg.facility = f;
    }
    if (req.body?.enabled !== undefined) cfg.enabled = req.body.enabled === true;
    if (cfg.enabled && !cfg.host) {
      res.status(400).json({ error: 'A collector host is required before enabling forwarding.' }); return;
    }
    await auditForwardStore.save();
    res.json(cfg);
  }));
  app.post('/api/audit-log/forwarding/test', requireAdmin, asyncRoute(async (req, res) => {
    const cfg = await auditForwardStore.load();
    if (!cfg.host) {
      res.status(409).json({ error: 'No syslog collector host is configured; set one via PUT /api/audit-log/forwarding first.' }); return;
    }
    const entry = { id: `audit-test-${crypto.randomUUID()}`, timestamp: nowIso(),
      actor: actorOf(req), action: 'audit.forwarding.test',
      detail: 'Eyeofhorus audit forwarding test message', instanceId: 'default', ip: '' };
    const line = cfg.format === 'cef' ? auditToCef(entry) : auditToSyslog(entry, cfg.facility);
    try {
      await sendSyslogLine(cfg, line);
      cfg.sent += 1; cfg.lastSentAt = nowIso(); cfg.lastError = '';
      await auditForwardStore.save();
      res.json({ success: true, sentTo: `${cfg.host}:${cfg.port}/${cfg.protocol}`,
        format: cfg.format, line,
        note: cfg.protocol === 'udp'
          ? 'UDP has no delivery acknowledgment; confirm receipt on the collector.'
          : 'TCP connection accepted and line written.' });
    } catch (e: any) {
      cfg.failed += 1; cfg.lastError = String(e?.message || e).slice(0, 300);
      await auditForwardStore.save();
      res.status(502).json({ error: `Syslog send failed: ${cfg.lastError}` });
    }
  }));

  // HA / read-replica status: reports configuration truthfully; a live
  // replica probe only runs on explicit ?probe=1 against a configured
  // PostgreSQL replica URL (never guessed).
  app.get('/api/platform/ha-status', requireAdmin, asyncRoute(async (req, res) => {
    const cfg = getDbConfig();
    const replicaUrl = (process.env.DATABASE_REPLICA_URL || '').trim();
    const replicaConfigured = !!replicaUrl;
    let probe: any = null;
    if (String(req.query.probe || '') === '1') {
      if (!replicaConfigured) {
        probe = { ok: false, error: 'DATABASE_REPLICA_URL is not set; nothing to probe.' };
      } else if (!/^postgres(ql)?:\/\//.test(replicaUrl)) {
        probe = { ok: false, error: 'Replica probe supports PostgreSQL URLs only.' };
      } else {
        try {
          const pg: any = await import('pg');
          const client = new pg.Client({ connectionString: replicaUrl,
            connectionTimeoutMillis: 3000, statement_timeout: 3000 });
          await client.connect();
          const r = await client.query(
            `select pg_is_in_recovery() as in_recovery,
                    extract(epoch from (now() - pg_last_xact_replay_timestamp())) as replay_lag_seconds`);
          await client.end();
          probe = { ok: true, inRecovery: r.rows[0]?.in_recovery === true,
            replayLagSeconds: r.rows[0]?.replay_lag_seconds === null
              ? null : Number(r.rows[0].replay_lag_seconds),
            note: 'inRecovery=true confirms a streaming replica; lag is seconds since last replayed transaction.' };
        } catch (e: any) {
          probe = { ok: false, error: String(e?.message || e).slice(0, 300) };
        }
      }
    }
    res.json({
      primary: { client: cfg.client, description: cfg.description },
      replica: { configured: replicaConfigured,
        env: 'DATABASE_REPLICA_URL',
        note: replicaConfigured
          ? 'A replica URL is configured. Eyeofhorus writes always go to the primary; use the replica for reporting/backup reads. Probe with ?probe=1.'
          : 'No read replica configured. Single-primary deployment: HA requires external PostgreSQL streaming replication + a load balancer / failover manager (see docs/HA.md).' },
      probe,
      guidance: [
        'Run PostgreSQL (not SQLite) for any HA deployment; SQLite is single-host only.',
        'Streaming replication: primary wal_level=replica, replica pg_basebackup + standby.signal; monitor replay lag.',
        'Failover is external (Patroni/repmgr or cloud managed HA); Eyeofhorus itself is stateless apart from the DB and data/ backups.',
        'Run 2+ console replicas behind a TLS load balancer sharing one primary DB; agent enrollment keys and JWT_SECRET must match across replicas.',
        'Backups (Tier 3) + restore tests remain required even with replication - replication copies mistakes too.',
      ],
      docs: 'docs/HA.md',
    });
  }));
}
