import crypto from 'crypto';
import dgram from 'dgram';
import fs from 'fs';
import path from 'path';
import net from 'net';
import os from 'os';
import type { Express } from 'express';
import { computeUsage, getLicense } from './suites';
import { mdmDeviceCount } from './mdm';
import { getComplianceState } from './compliance';
import { getDbConfig } from './db/index';
import { getStateValue, setStateValue } from './db/stateStore';
import {
  KvStore, actorOf, asyncRoute, cleanStr, nowIso, requireMasterAdmin,
  sha256Hex, timingSafeEqualStr, uid, type SuitesContext,
} from './suitesStore';
import { singleLine, readJsonCapped, readFileCappedSync } from './security';
import { createSchedulerGuard } from './schedulerGuard';

// Real product version (phase 37): federation summaries and CEF export
// reported a stale hardcoded 0.27.0. Read package.json from the install
// layout (cwd = repo or bundle app/, or beside dist/server.cjs).
let cachedVersion = '';
export function appVersion(): string {
  if (cachedVersion) return cachedVersion;
  const candidates = [
    path.join(process.cwd(), 'package.json'),
    path.join(process.cwd(), 'app', 'package.json'),
    path.join(path.dirname(process.argv[1] || ''), '..', 'package.json'),
  ];
  for (const c of candidates) {
    try {
      const v = JSON.parse(readFileCappedSync(c, 1024 * 1024).toString('utf8')).version;
      if (typeof v === 'string' && /^\d+\.\d+\.\d+/.test(v)) {
        cachedVersion = v; return v;
      }
    } catch { /* try next layout */ }
  }
  cachedVersion = process.env.npm_package_version || '0.0.0';
  return cachedVersion;
}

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
  // Phase 47: bounded retained billing history per invoice.
  inv.history = (inv.history || []).slice(-200);
  inv.dunning = (inv.dunning || []).slice(-200);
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
    [9, `Invoice id ${inv.id} - generated by Cyverax Horus Shield from measured suite usage.`],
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
  const data: any = await readJsonCapped(res, 1_000_000).catch(() => ({}));
  if (!res.ok) throw Object.assign(
    new Error(`Stripe ${path} failed (${res.status}): ${data?.error?.message || 'unknown error'}`),
    { status: 502 });
  return data;
}

const DUNNING_STAGES: Array<[number, string]> = [
  [0, 'due'], [3, 'reminder-3d'], [7, 'reminder-7d'],
  [14, 'grace-ended-14d'], [30, 'suspension-recommended-30d'],
];
const dunningGuard = createSchedulerGuard();
export async function runDunning(
  actor = 'system', opts?: { skipIfBusy?: boolean },
): Promise<any> {
  // Phase 43: timer + manual runs are serialized; without this both could
  // pass the stage check before either records it and double-post the
  // dunning webhook for the same invoice/stage.
  return dunningGuard.run(() => runDunningOnce(actor),
    { skipIfBusy: !!opts?.skipIfBusy });
}
async function runDunningOnce(actor = 'system'): Promise<any> {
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
          // Phase 38: never buffer the webhook response body.
          try { await r.body?.cancel(); } catch { /* already closed */ }
          delivered = r.ok ? `webhook delivered (${r.status})` : `webhook failed (${r.status})`;
        } catch (e: any) { delivered = `webhook failed: ${e?.message || e}`; }
      }
      const entry = { at: nowIso(), stage,
        detail: `Invoice ${inv.number} is ${Math.max(0, overdueDays)} day(s) past due; ` +
          (stage === 'suspension-recommended-30d'
            ? 'suspension is recommended but NOT automatic - an operator must decide.'
            : 'payment reminder stage reached.'),
        delivered };
      inv.dunning.push(entry); inv.dunning = inv.dunning.slice(-200);
      inv.history.push({ at: nowIso(), by: actor, action: 'dunning', detail: `${stage}: ${delivered}` });
      actions.push({ invoiceId: inv.id, number: inv.number, ...entry });
    }
  }
  await billingStore.save();
  return { ranAt: nowIso(), actions,
    note: 'Dunning records stages and optionally posts to BILLING_DUNNING_WEBHOOK_URL. It never suspends a tenant automatically.' };
}

// --- Federation (master -> child instances) ---------------------------------

// Phase 16C: child health state machine + federation sync conflicts.
// States are earned only from real polls: unknown (never polled / tracking
// just started), healthy (clean accepted summary), degraded (reachable but
// slow / erroring / conflicting, or first success after an outage), and
// unreachable (repeated transport failures only — a peer that answers with
// an HTTP error is degraded, never "unreachable"). Recovery from
// unreachable requires two consecutive clean polls (hysteresis), so a
// flapping peer is not reported healthy on a single lucky response.
export type ChildHealthState =
  'unknown' | 'healthy' | 'degraded' | 'unreachable' | 'disabled';
interface ChildHealth {
  state: ChildHealthState;
  consecutiveFailures: number; consecutiveSuccesses: number;
  totalPolls: number; totalFailures: number; totalConflicts: number;
  lastLatencyMs: number | null;
  lastTransitionAt: string | null; lastTransitionReason: string;
  history: Array<{ at: string; from: ChildHealthState;
    to: ChildHealthState; reason: string }>;
}
interface SyncConflict {
  id: string; type: string; detail: string; at: string; occurrences: number;
  acknowledgedAt: string | null; acknowledgedBy: string;
}
interface ChildInstance {
  id: string; name: string; childId: string; baseUrl: string;
  secretEnc: string; enabled: boolean; createdAt: string; createdBy: string;
  updatedAt?: string; updatedBy?: string;
  lastPollAt: string | null; lastOkAt: string | null; lastError: string;
  lastSummary: any | null;
  // Phase 16C fields (optional so pre-16C stored records load unchanged;
  // ensureChild() backfills them honestly as unknown/empty).
  health?: ChildHealth; conflicts?: SyncConflict[];
  lastPollOk?: boolean; lastReachable?: boolean;
  lastReachableAt?: string | null; lastAcceptedAt?: string | null;
  lastSummaryId?: string; lastSummaryGeneratedAt?: string | null;
  knownInstanceId?: string;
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
// Phase 19: federation nonce replay cache persisted in app_state
// (loaded fresh per request, so a restart inside the 300s timestamp
// window -- or a second replica -- still rejects a replayed signed
// summary request; previously per-process memory). Entries expire
// after 10 minutes (2x the accepted timestamp skew) and are pruned on
// every use. Check-and-record is serialized in process; replicas
// racing the same nonce could both pass, which only re-serves the
// same read-only summary. A database failure fails closed (503):
// replay protection that cannot be checked is not claimed.
const FEDERATION_NONCES_KEY = 'p19.federationNonces';
const FEDERATION_NONCES_CAP = 5000;
let federationNonceQueue: Promise<unknown> = Promise.resolve();
function consumeFederationNonce(nonceKey: string): Promise<boolean> {
  const run = async (): Promise<boolean> => {
    const now = Date.now();
    const stored = await getStateValue<any>(FEDERATION_NONCES_KEY);
    const entries: Array<[string, number]> = (Array.isArray(stored) ? stored : [])
      .filter((e: any) => Array.isArray(e) && typeof e[0] === 'string' &&
        typeof e[1] === 'number' && now - e[1] <= 600000);
    if (entries.some(([k]) => k === nonceKey)) return false;
    entries.push([nonceKey, now]);
    await setStateValue(FEDERATION_NONCES_KEY,
      entries.slice(-FEDERATION_NONCES_CAP));
    return true;
  };
  const p = federationNonceQueue.catch(() => undefined).then(run);
  federationNonceQueue = p;
  return p;
}

const envInt = (name: string, fallback: number, min: number, max: number) => {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n > 0
    ? Math.max(min, Math.min(max, Math.floor(n))) : fallback;
};
// Transport failures in a row before a child is called unreachable.
const unreachableAfter = () => envInt('FEDERATION_UNREACHABLE_AFTER', 3, 1, 10);
// Accepted-but-slow polls degrade health instead of claiming healthy.
const slowPollMs = () => envInt('FEDERATION_SLOW_POLL_MS', 3000, 50, 30000);
// A healthy verdict older than this is stale and reads as degraded.
const staleAfterMs = () => envInt('FEDERATION_STALE_AFTER_MS', 15 * 60000, 1000, 86400000);

function ensureChild(child: ChildInstance): ChildInstance {
  if (!child.health) {
    child.health = {
      state: child.enabled === false ? 'disabled' : 'unknown',
      consecutiveFailures: 0, consecutiveSuccesses: 0,
      totalPolls: 0, totalFailures: 0, totalConflicts: 0,
      lastLatencyMs: null, lastTransitionAt: null,
      lastTransitionReason: 'Health tracking started; no poll recorded yet.',
      history: [],
    };
  }
  if (!Array.isArray(child.conflicts)) child.conflicts = [];
  if (child.lastPollOk === undefined) child.lastPollOk = false;
  if (child.lastReachable === undefined) child.lastReachable = false;
  if (child.lastReachableAt === undefined) child.lastReachableAt = null;
  if (child.lastAcceptedAt === undefined) child.lastAcceptedAt = child.lastOkAt;
  if (child.lastSummaryId === undefined)
    child.lastSummaryId = String(child.lastSummary?.summaryId || '');
  if (child.lastSummaryGeneratedAt === undefined)
    child.lastSummaryGeneratedAt = child.lastSummary?.generatedAt || null;
  if (child.knownInstanceId === undefined)
    child.knownInstanceId = String(child.lastSummary?.instanceId || '');
  return child;
}

function transition(child: ChildInstance, to: ChildHealthState, reason: string): void {
  const health = ensureChild(child).health!;
  if (health.state === to) { health.lastTransitionReason = reason; return; }
  const from = health.state;
  health.state = to;
  health.lastTransitionAt = nowIso();
  health.lastTransitionReason = reason;
  health.history.push({ at: health.lastTransitionAt, from, to, reason });
  health.history = health.history.slice(-50);
}

/** Record a sync conflict. An unacknowledged conflict of the same type is
 *  updated in place (occurrences++) instead of spamming the list. */
function recordConflict(child: ChildInstance, type: string, detail: string): SyncConflict {
  ensureChild(child);
  child.health!.totalConflicts += 1;
  const active = child.conflicts!.find(
    (c) => c.type === type && !c.acknowledgedAt);
  if (active) {
    active.at = nowIso(); active.detail = detail; active.occurrences += 1;
    return active;
  }
  const conflict: SyncConflict = {
    id: uid('conflict'), type, detail, at: nowIso(), occurrences: 1,
    acknowledgedAt: null, acknowledgedBy: '',
  };
  child.conflicts!.unshift(conflict);
  child.conflicts = child.conflicts!.slice(0, 50);
  return conflict;
}

function compareVersions(a: string, b: string): number | null {
  const parse = (v: string) => {
    const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(v || '').trim());
    return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
  };
  const pa = parse(a); const pb = parse(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] - pb[i];
  return 0;
}

/** Validate a summary a child actually sent before it may replace the last
 *  accepted one. Fatal conflicts reject the summary (last accepted data is
 *  kept and shown stale); warnings accept it but degrade health. Nothing
 *  here invents or repairs child numbers. */
function validateSummary(child: ChildInstance, data: any):
  { fatal: Array<{ type: string; detail: string }>;
    warnings: Array<{ type: string; detail: string }> } {
  const fatal: Array<{ type: string; detail: string }> = [];
  const warnings: Array<{ type: string; detail: string }> = [];
  const summary = data?.summary;
  if (String(data?.childId || '') !== child.childId)
    fatal.push({ type: 'identity_mismatch',
      detail: `Peer answered as childId "${String(data?.childId || '(missing)')}" but is registered as "${child.childId}"; summary rejected.` });
  if (!summary || typeof summary !== 'object' || Array.isArray(summary)) {
    fatal.push({ type: 'malformed_summary',
      detail: 'Peer response carried no summary object; nothing accepted.' });
    return { fatal, warnings };
  }
  if (child.knownInstanceId && summary.instanceId &&
      String(summary.instanceId) !== child.knownInstanceId)
    fatal.push({ type: 'instance_changed',
      detail: `Peer instanceId changed (${child.knownInstanceId} -> ${String(summary.instanceId)}); a different instance may now sit behind this URL. Summary rejected until an operator resets the known identity (PATCH resetIdentity:true).` });
  const generatedAt = Date.parse(String(summary.generatedAt || ''));
  if (!Number.isFinite(generatedAt)) {
    fatal.push({ type: 'malformed_summary',
      detail: 'Summary generatedAt is missing or unparseable; freshness cannot be verified, summary rejected.' });
  } else if (generatedAt > Date.now() + 300000) {
    fatal.push({ type: 'clock_skew',
      detail: `Summary generatedAt ${summary.generatedAt} is more than 5 minutes in the future; peer clock skew suspected, summary rejected.` });
  } else {
    const summaryId = String(summary.summaryId || '');
    if ((summaryId && child.lastSummaryId && summaryId === child.lastSummaryId) ||
        (!summaryId && child.lastSummaryGeneratedAt &&
         generatedAt === Date.parse(child.lastSummaryGeneratedAt)))
      fatal.push({ type: 'duplicate_summary',
        detail: 'Peer returned the same summary as last accepted (same summaryId/generatedAt); treated as stale, not counted as a fresh report.' });
    else if (child.lastSummaryGeneratedAt &&
        generatedAt < Date.parse(child.lastSummaryGeneratedAt))
      fatal.push({ type: 'stale_summary',
        detail: `Summary generatedAt ${summary.generatedAt} is older than the last accepted ${child.lastSummaryGeneratedAt}; out-of-order/replayed summary rejected.` });
  }
  const num = (v: any) => (typeof v === 'number' && Number.isFinite(v) && v >= 0
    ? v : null);
  const groups: Array<[string, any, string[]]> = [
    ['agents', summary.agents, ['total', 'active', 'stale']],
    ['alerts', summary.alerts, ['total', 'open', 'criticalOpen']],
    ['cases', summary.cases, ['total', 'open']],
  ];
  for (const [name, group, fields] of groups) {
    if (!group || typeof group !== 'object') {
      fatal.push({ type: 'malformed_summary',
        detail: `Summary is missing the "${name}" group; summary rejected.` });
      continue;
    }
    for (const field of fields)
      if (num(group[field]) === null)
        fatal.push({ type: 'malformed_summary',
          detail: `Summary ${name}.${field} is not a non-negative number (${JSON.stringify(group[field])}); summary rejected.` });
  }
  const a = summary.agents || {}; const al = summary.alerts || {};
  const cs = summary.cases || {};
  if (num(a.active) !== null && num(a.total) !== null && a.active > a.total)
    fatal.push({ type: 'inconsistent_summary',
      detail: `Summary agents.active (${a.active}) exceeds agents.total (${a.total}); summary rejected, last accepted data kept.` });
  if (num(al.criticalOpen) !== null && num(al.open) !== null &&
      al.criticalOpen > al.open)
    fatal.push({ type: 'inconsistent_summary',
      detail: `Summary alerts.criticalOpen (${al.criticalOpen}) exceeds alerts.open (${al.open}); summary rejected.` });
  if (num(al.open) !== null && num(al.total) !== null && al.open > al.total)
    fatal.push({ type: 'inconsistent_summary',
      detail: `Summary alerts.open (${al.open}) exceeds alerts.total (${al.total}); summary rejected.` });
  if (num(cs.open) !== null && num(cs.total) !== null && cs.open > cs.total)
    fatal.push({ type: 'inconsistent_summary',
      detail: `Summary cases.open (${cs.open}) exceeds cases.total (${cs.total}); summary rejected.` });
  const lastVersion = String(child.lastSummary?.version || '');
  const cmp = compareVersions(String(summary.version || ''), lastVersion);
  if (cmp !== null && cmp < 0)
    warnings.push({ type: 'version_regression',
      detail: `Peer version went backwards (${lastVersion} -> ${String(summary.version)}); summary accepted but flagged — confirm this was an intentional rollback.` });
  return { fatal, warnings };
}

function effectiveHealth(child: ChildInstance) {
  ensureChild(child);
  const health = child.health!;
  const staleSeconds = child.lastOkAt
    ? Math.max(0, Math.floor((Date.now() - Date.parse(child.lastOkAt)) / 1000))
    : null;
  let effectiveState: ChildHealthState = health.state;
  let effectiveReason = health.lastTransitionReason;
  if (child.enabled === false) {
    effectiveState = 'disabled';
    effectiveReason = 'Child is disabled by an operator; it is not polled.';
  } else if (health.state === 'healthy' && staleSeconds !== null &&
      staleSeconds * 1000 > staleAfterMs()) {
    effectiveState = 'degraded';
    effectiveReason = `Last accepted summary is ${staleSeconds}s old (stale after ${Math.round(staleAfterMs() / 1000)}s); health is unproven until the next poll.`;
  }
  const hourAgo = Date.now() - 3600000;
  return {
    ...health, effectiveState, effectiveReason, staleSeconds,
    transitionsLastHour: health.history
      .filter((h) => Date.parse(h.at) >= hourAgo).length,
    activeConflicts: child.conflicts!.filter((c) => !c.acknowledgedAt).length,
  };
}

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
    version: appVersion(),
    // Phase 16C: lets the master detect duplicate/stale summaries and a
    // different instance answering behind a registered child's URL.
    summaryId: uid('sum'),
    instanceId: license.instanceId,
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
  ensureChild(child);
  const health = child.health!;
  child.lastPollAt = nowIso();
  health.totalPolls += 1;
  const startedAt = Date.now();
  const finish = (result: any) => ({
    ...result,
    health: effectiveHealth(child),
    conflicts: (result.conflicts || []).map((c: SyncConflict) => ({ ...c })),
  });
  let res: Response;
  try {
    const secret = decryptSecret(child.secretEnc);
    const timestamp = String(Math.floor(Date.now() / 1000));
    const nonce = crypto.randomBytes(12).toString('base64url');
    res = await fetch(`${child.baseUrl}/api/federation/summary`, {
      headers: {
        'x-eoh-federation-child': child.childId,
        'x-eoh-federation-timestamp': timestamp,
        'x-eoh-federation-nonce': nonce,
        'x-eoh-federation-signature':
          federationSignature(secret, child.childId, timestamp, nonce),
      },
      redirect: 'manual', signal: AbortSignal.timeout(6000),
    });
  } catch (e: any) {
    // Transport failure (refused/timeout/DNS/TLS): the only path to
    // "unreachable", and only after repeated consecutive failures.
    const latencyMs = Date.now() - startedAt;
    health.lastLatencyMs = latencyMs;
    health.consecutiveFailures += 1;
    health.consecutiveSuccesses = 0;
    health.totalFailures += 1;
    child.lastPollOk = false; child.lastReachable = false;
    child.lastError = String(e?.cause?.message || e?.message || e).slice(0, 300);
    const threshold = unreachableAfter();
    transition(child,
      health.consecutiveFailures >= threshold ? 'unreachable' : 'degraded',
      health.consecutiveFailures >= threshold
        ? `${health.consecutiveFailures} consecutive transport failures (threshold ${threshold}); last error: ${child.lastError}`
        : `Transport failure ${health.consecutiveFailures}/${threshold}: ${child.lastError}`);
    return finish({ ok: false, reachable: false, accepted: false,
      latencyMs, error: child.lastError, conflicts: [] });
  }
  const latencyMs = Date.now() - startedAt;
  health.lastLatencyMs = latencyMs;
  child.lastReachable = true; child.lastReachableAt = nowIso();
  const data: any = await readJsonCapped(res, 1_000_000).catch(() => null);
  if (!res.ok || !data?.summary) {
    // The peer answered: reachable but not syncing (auth/config/server
    // error). Degraded — never unreachable while it responds.
    health.consecutiveFailures += 1;
    health.consecutiveSuccesses = 0;
    health.totalFailures += 1;
    child.lastPollOk = false;
    child.lastError = `child returned ${res.status}${data?.error ? `: ${data.error}` : ''}`;
    const type = res.status === 401 || res.status === 403
      ? 'auth_rejected' : 'peer_http_error';
    const conflict = recordConflict(child, type,
      `Peer is reachable but rejected the summary poll (${child.lastError}). ` +
      (type === 'auth_rejected'
        ? 'Check that the secret/childId on the master matches the child identity.'
        : 'Check the child instance logs.'));
    transition(child, 'degraded',
      `Peer reachable but poll failed: ${child.lastError}`);
    return finish({ ok: false, reachable: true, accepted: false,
      latencyMs, error: child.lastError, conflicts: [conflict] });
  }
  const { fatal, warnings } = validateSummary(child, data);
  if (fatal.length) {
    health.consecutiveSuccesses = 0;
    health.totalFailures += 1;
    child.lastPollOk = false;
    child.lastError = fatal.map((f) => `${f.type}: ${f.detail}`).join(' ');
    const conflicts = fatal.map((f) => recordConflict(child, f.type, f.detail));
    transition(child, 'degraded',
      `Peer reachable but summary rejected (${fatal.map((f) => f.type).join(', ')}); last accepted summary kept and marked stale.`);
    return finish({ ok: false, reachable: true, accepted: false,
      latencyMs, error: child.lastError, conflicts });
  }
  // Accepted summary. Warnings (slow peer, version regression) still
  // degrade health; recovery from unreachable needs a second clean poll.
  const wasUnreachable = health.state === 'unreachable';
  health.consecutiveFailures = 0;
  health.consecutiveSuccesses += 1;
  child.lastPollOk = true;
  child.lastOkAt = nowIso(); child.lastAcceptedAt = child.lastOkAt;
  child.lastError = ''; child.lastSummary = data.summary;
  child.lastSummaryId = String(data.summary.summaryId || '');
  child.lastSummaryGeneratedAt = data.summary.generatedAt || null;
  if (data.summary.instanceId && !child.knownInstanceId)
    child.knownInstanceId = String(data.summary.instanceId);
  const conflicts = warnings.map((w) => recordConflict(child, w.type, w.detail));
  if (latencyMs > slowPollMs()) {
    conflicts.push(recordConflict(child, 'slow_peer',
      `Summary poll took ${latencyMs}ms (slow threshold ${slowPollMs()}ms); summary accepted.`));
    transition(child, 'degraded',
      `Summary accepted but peer is slow (${latencyMs}ms > ${slowPollMs()}ms).`);
  } else if (warnings.length) {
    transition(child, 'degraded',
      `Summary accepted with sync warning(s): ${warnings.map((w) => w.type).join(', ')}.`);
  } else if (wasUnreachable && health.consecutiveSuccesses < 2) {
    transition(child, 'degraded',
      'First clean poll after unreachable; one more consecutive clean poll is required before healthy (recovery hysteresis).');
  } else {
    transition(child, 'healthy',
      `Clean summary accepted in ${latencyMs}ms.`);
  }
  return finish({ ok: true, reachable: true, accepted: true,
    latencyMs, summary: data.summary, conflicts });
}
function childView(c: ChildInstance) {
  ensureChild(c);
  const { secretEnc: _drop, health: _health, ...rest } = c;
  return { ...rest, health: effectiveHealth(c),
    secretStored: 'aes-256-gcm-encrypted' };
}
function validateChildBaseUrl(raw: any, allowInsecureHttp: any):
  { baseUrl: string } | { error: string } {
  let url: URL;
  try { url = new URL(String(raw || '')); } catch {
    return { error: 'baseUrl must be a valid URL.' };
  }
  if (url.username || url.password)
    return { error: 'baseUrl must not contain credentials.' };
  if (url.hostname === '169.254.169.254' ||
      url.hostname === 'metadata.google.internal')
    return { error: 'baseUrl points at a cloud metadata endpoint; refused.' };
  if (url.protocol !== 'https:' && allowInsecureHttp !== true)
    return { error: 'Child baseUrl must be https. For a LAN-only child, pass allowInsecureHttp:true explicitly (summaries are HMAC-signed but not confidential over http).' };
  return { baseUrl: `${url.origin}${url.pathname.replace(/\/+$/, '')}` };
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

const cefEsc = (s: any) => singleLine(s).replace(/\\/g, '\\\\')
  .replace(/\|/g, '\\|');
const cefExtEsc = (s: any) => singleLine(s).replace(/\\/g, '\\\\')
  .replace(/=/g, '\\=');
export function auditToCef(entry: any): string {
  const sev = /delete|revoke|reset|void|suspend/i.test(String(entry.action || '')) ? 7 : 3;
  return `CEF:0|Cyverax|Cyverax Horus Shield|${appVersion()}|${cefEsc(entry.action || 'audit')}|` +
    `${cefEsc(entry.action || 'audit')}|${sev}|` +
    `rt=${Date.parse(entry.timestamp || '') || Date.now()} ` +
    `suser=${cefExtEsc(entry.actor || '')} src=${cefExtEsc(entry.ip || '')} ` +
    `cs1Label=instance cs1=${cefExtEsc(entry.instanceId || 'default')} ` +
    `msg=${cefExtEsc(entry.detail || '')} externalId=${cefExtEsc(entry.id || '')}` +
    (entry.hash ? ` cn1Label=auditSeq cn1=${Number(entry.seq) || 0} cs2Label=auditHash cs2=${cefExtEsc(entry.hash)} cs3Label=auditPrevHash cs3=${cefExtEsc(entry.prevHash || '')}` : '');
}
// RFC 5424 PARAM-VALUE escaping: backslash-escape " \ ] (after
// single-lining, so no field can forge an extra syslog record --
// phase 37: detail/action/actor/id/timestamp/hostname were raw, so a
// newline in any audit field injected forged lines into both the
// export file and the forwarded TCP/UDP stream).
const sdEsc = (s: any) => singleLine(s, 500).replace(/([\\"\]])/g, '\\$1');
export function auditToSyslog(entry: any, facility = 13): string {
  const fac = Number.isInteger(facility) && facility >= 0 && facility <= 23
    ? facility : 13;
  const pri = fac * 8 + 6; // informational
  const parsedTs = Date.parse(entry.timestamp || '');
  const ts = Number.isFinite(parsedTs) ? new Date(parsedTs).toISOString() : nowIso();
  const host = singleLine(os.hostname(), 255).replace(/\s+/g, '-') || '-';
  const msgId = singleLine(entry.id || '-', 32).replace(/\s+/g, '-') || '-';
  const sd = `[eyeofhorus@0 instance="${sdEsc(entry.instanceId || 'default')}" ` +
    `actor="${sdEsc(entry.actor || '')}" ` +
    `action="${sdEsc(entry.action || '')}"` +
    (entry.hash ? ` seq="${Number(entry.seq) || 0}" hash="${sdEsc(entry.hash)}" prevHash="${sdEsc(entry.prevHash || '')}"` : '') + `]`;
  return `<${pri}>1 ${ts} ${host} eyeofhorus - ${msgId} ${sd} ` +
    singleLine(`${entry.action || 'audit'} ${entry.detail || ''}`).trim();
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

// --- Failover readiness (phase 16C) ------------------------------------------
// An honest readiness ASSESSMENT from evidence this instance can actually
// see (DB client, replica configuration/probe, shared-secret presence,
// recorded backup, federation child health). Cyverax Horus Shield has NO built-in
// automatic failover, consensus, or split-brain protection, and this
// verdict never claims otherwise: the best possible outcome is "ready for
// manual failover" pending an external failover manager / load balancer
// that this process cannot detect or verify.

type ReadinessStatus = 'pass' | 'warn' | 'fail' | 'unknown';
interface ReadinessCheck {
  id: string; label: string; status: ReadinessStatus;
  detail: string; remediation: string;
}
export function failoverReadiness(input: {
  primaryClient: string; replicaConfigured: boolean; probe: any;
  children: ChildInstance[]; lastBackupAt: string | null;
}): any {
  const checks: ReadinessCheck[] = [];
  const isPg = input.primaryClient === 'pg';
  const isSqlite = input.primaryClient === 'better-sqlite3';
  checks.push({
    id: 'primary-db', label: 'Primary database can replicate',
    status: isPg ? 'pass' : isSqlite ? 'fail' : 'warn',
    detail: isPg
      ? 'Primary is PostgreSQL, which supports streaming replication.'
      : isSqlite
        ? 'Primary is SQLite (single-host file); it cannot stream-replicate, so there is nothing to fail over to.'
        : `Primary client "${input.primaryClient}" is not PostgreSQL; its replication/failover is external and is not probed by Eyeofhorus.`,
    remediation: isPg ? '' : 'Run PostgreSQL as the primary for any HA deployment (docs/HA.md).',
  });
  checks.push({
    id: 'replica-configured', label: 'Read replica configured',
    status: input.replicaConfigured ? 'pass' : 'fail',
    detail: input.replicaConfigured
      ? 'DATABASE_REPLICA_URL is set.'
      : 'DATABASE_REPLICA_URL is not set; no replica is known to this instance.',
    remediation: input.replicaConfigured ? ''
      : 'Provision a streaming replica and set DATABASE_REPLICA_URL so it can be probe-verified.',
  });
  const probe = input.probe;
  checks.push({
    id: 'replica-probe', label: 'Replica probe-verified in recovery',
    status: !probe ? 'unknown'
      : probe.ok && probe.inRecovery ? 'pass' : 'fail',
    detail: !probe
      ? 'Not probed in this request; a configured-but-unprobed replica is unproven. Re-request with ?probe=1.'
      : probe.ok
        ? probe.inRecovery
          ? 'Probe connected and pg_is_in_recovery()=true: a real streaming replica answered.'
          : 'Probe connected but pg_is_in_recovery()=false: that endpoint is NOT a replica (it may be another primary — split-brain risk).'
        : `Replica probe failed: ${probe.error || 'unknown error'}`,
    remediation: probe?.ok && probe.inRecovery ? ''
      : 'Probe with ?probe=1 and confirm inRecovery=true before trusting this replica for failover.',
  });
  const lagLimit = envInt('HA_MAX_REPLAY_LAG_SECONDS', 60, 1, 86400);
  const lag = probe?.ok ? probe.replayLagSeconds : null;
  checks.push({
    id: 'replica-lag', label: 'Replica replay lag within RPO',
    status: lag === null || lag === undefined ? 'unknown'
      : lag <= lagLimit ? 'pass' : lag <= lagLimit * 5 ? 'warn' : 'fail',
    detail: lag === null || lag === undefined
      ? 'Replay lag unknown (no successful probe with a replay timestamp).'
      : `Replay lag is ${Math.round(lag)}s (pass threshold ${lagLimit}s, HA_MAX_REPLAY_LAG_SECONDS).`,
    remediation: lag !== null && lag !== undefined && lag <= lagLimit ? ''
      : 'Investigate replication lag; data written inside the lag window would be lost in a failover.',
  });
  const sharedSecrets = ['JWT_SECRET', 'AGENT_ENROLLMENT_KEY',
    ...(input.children.length ? ['FEDERATION_ENCRYPTION_KEY'] : [])];
  const missingSecrets = sharedSecrets
    .filter((name) => !(process.env[name] || '').trim());
  checks.push({
    id: 'shared-secrets', label: 'Shared secrets set for console replicas',
    status: missingSecrets.length ? 'warn' : 'pass',
    detail: missingSecrets.length
      ? `Not set on this instance: ${missingSecrets.join(', ')}. Every console replica must share identical values or sessions/enrollment/federation decryption will fail per-replica. (Presence only is checked; values are never exposed.)`
      : `Set on this instance: ${sharedSecrets.join(', ')}. They must be identical on every console replica (presence only is checked; values are never exposed).`,
    remediation: missingSecrets.length
      ? `Set ${missingSecrets.join(', ')} identically on all console replicas.` : '',
  });
  const backupAgeDays = input.lastBackupAt
    ? (Date.now() - Date.parse(input.lastBackupAt)) / 86400000 : null;
  checks.push({
    id: 'backup-evidence', label: 'Recent recorded backup',
    status: backupAgeDays === null || !Number.isFinite(backupAgeDays)
      ? 'unknown' : backupAgeDays <= 7 ? 'pass' : 'warn',
    detail: backupAgeDays === null || !Number.isFinite(backupAgeDays)
      ? 'No backup is recorded in compliance settings on this instance; an external backup may exist but is not evidence here.'
      : `Last recorded backup ${input.lastBackupAt} (${backupAgeDays.toFixed(1)} days ago). Replication copies deletions/corruption too, so restore-tested backups remain required.`,
    remediation: backupAgeDays !== null && backupAgeDays <= 7 ? ''
      : 'Run a Tier-3 backup and a restore test; keep backups off-host.',
  });
  const enabledChildren = input.children.filter((c) => c.enabled);
  const childStates = enabledChildren.map(
    (c) => effectiveHealth(c).effectiveState);
  const unhealthy = childStates.filter((s) => s !== 'healthy').length;
  checks.push({
    id: 'federation-children', label: 'Federation child instances healthy',
    status: !enabledChildren.length ? 'unknown'
      : unhealthy ? 'warn' : 'pass',
    detail: !enabledChildren.length
      ? 'No enabled federation children are registered; federation health does not apply (federation is aggregation, not HA).'
      : unhealthy
        ? `${unhealthy}/${enabledChildren.length} enabled child instance(s) are not healthy (${childStates.join(', ')}); see GET /api/federation/health.`
        : `All ${enabledChildren.length} enabled child instance(s) are healthy.`,
    remediation: unhealthy
      ? 'Resolve degraded/unreachable children before relying on federation totals during an incident.' : '',
  });
  checks.push({
    id: 'external-failover-manager',
    label: 'External failover manager + load balancer',
    status: 'unknown',
    detail: 'Cyverax Horus Shield cannot detect Patroni/repmgr/cloud HA or the load balancer from inside the process, so their presence is never assumed. Automatic failover does not exist in Cyverax Horus Shield itself.',
    remediation: 'Operator must confirm: failover manager elects/promotes primaries, console replicas sit behind a TLS load balancer using GET /api/ready, and the primary connection string points at the manager endpoint.',
  });

  const blockers = checks.filter((c) =>
    c.status === 'fail' &&
    ['primary-db', 'replica-configured', 'replica-probe', 'replica-lag']
      .includes(c.id));
  const warnings = checks.filter((c) => c.status === 'warn');
  const unknowns = checks.filter((c) => c.status === 'unknown');
  const replicaProven = checks.find((c) => c.id === 'replica-probe')
    ?.status === 'pass';
  const verdict = blockers.length ? 'not_ready'
    : !replicaProven ? 'partially_ready'
    : 'ready_for_manual_failover';
  return {
    assessedAt: nowIso(),
    verdict,
    verdictDetail: verdict === 'not_ready'
      ? `Not ready to fail over: ${blockers.map((b) => b.label).join('; ')}. Fix the blockers, then re-probe.`
      : verdict === 'partially_ready'
        ? 'Partially ready: a replica is configured but has not been probe-verified in recovery with acceptable lag in this assessment. Probe with ?probe=1 before trusting it.'
        : 'Ready for MANUAL failover as far as this instance can verify: PostgreSQL primary, probe-verified replica in recovery within the lag threshold. This is not automatic failover — promotion and traffic switching remain with your external failover manager/load balancer, which Cyverax Horus Shield cannot detect.',
    automaticFailover: false,
    automaticFailoverNote: 'Cyverax Horus Shield has no built-in automatic failover, primary election, consensus, or split-brain protection. Failover is external (Patroni/repmgr/cloud managed HA) plus operator action.',
    estimatedDataLossSeconds: lag === undefined ? null : lag,
    estimatedDataLossNote: lag === null || lag === undefined
      ? 'Unknown: no successful replica probe measured replay lag.'
      : 'Approximate RPO from measured replay lag at probe time; it changes with load.',
    recoveryTimeObjective: null,
    recoveryTimeNote: 'Unknown: RTO depends on the external failover manager, DNS/LB behavior, and operator response — none of which this instance can measure.',
    counts: {
      pass: checks.filter((c) => c.status === 'pass').length,
      warn: warnings.length,
      fail: checks.filter((c) => c.status === 'fail').length,
      unknown: unknowns.length,
    },
    blockers: blockers.map((b) => ({ id: b.id, label: b.label,
      detail: b.detail, remediation: b.remediation })),
    checks,
  };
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
  app.post('/api/billing/invoices', requireMasterAdmin, asyncRoute(async (req, res) => {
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
  app.post('/api/billing/invoices/:id/finalize', requireMasterAdmin, asyncRoute(async (req, res) => {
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
  app.post('/api/billing/invoices/:id/mark-paid', requireMasterAdmin, asyncRoute(async (req, res) => {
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
  app.post('/api/billing/invoices/:id/void', requireMasterAdmin, asyncRoute(async (req, res) => {
    const inv = await findInvoice(String(req.params.id));
    if (!inv) { res.status(404).json({ error: 'Invoice not found.' }); return; }
    if (inv.status === 'paid') {
      res.status(409).json({ error: 'A paid invoice cannot be voided; issue a credit/refund in your payment system instead.' }); return;
    }
    inv.status = 'void';
    inv.history.push({ at: nowIso(), by: actorOf(req), action: 'voided',
      detail: cleanStr(req.body?.reason, 300) }); inv.history = inv.history.slice(-200);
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
  app.post('/api/billing/invoices/:id/stripe-sync', requireMasterAdmin, asyncRoute(async (req, res) => {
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
  app.post('/api/billing/dunning/run', requireMasterAdmin, asyncRoute(async (req, res) => {
    res.json(await runDunning(actorOf(req)));
  }));
  // Periodic dunning evaluation (records stages only; see runDunning note).
  const dunningTimer = setInterval(() => { runDunning('system', { skipIfBusy: true }).catch(() => {}); }, 6 * 3600000);
  dunningTimer.unref?.();

  // Federation: child identity + signed summary (own auth, exempted).
  app.get('/api/federation/identity', requireMasterAdmin, asyncRoute(async (_req, res) => {
    const state = await federationStore.load();
    res.json({ identity: state.identity
      ? { childId: state.identity.childId, setAt: state.identity.setAt, setBy: state.identity.setBy }
      : null,
      note: 'Set an identity + shared secret here, then register this instance as a child on the master instance with the same childId and secret. Only the secret hash is stored here.' });
  }));
  app.put('/api/federation/identity', requireMasterAdmin, asyncRoute(async (req, res) => {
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
    if (!timestamp || Math.abs(Date.now() / 1000 - Number(timestamp)) > 300 ||
        !nonce || nonce.length > 200) {
      res.status(401).json({ error: 'Stale or missing federation timestamp/nonce.' }); return;
    }
    const expected = federationSignature(secretHash, childId, timestamp, nonce, true);
    if (!timingSafeEqualStr(expected, signature)) {
      res.status(401).json({ error: 'Federation signature verification failed.' }); return;
    }
    let nonceFresh: boolean;
    try {
      nonceFresh = await consumeFederationNonce(`${childId}:${nonce}`);
    } catch {
      res.status(503).json({ error: 'Federation replay check unavailable (database); request refused.' }); return;
    }
    if (!nonceFresh) {
      res.status(401).json({ error: 'Federation nonce replay rejected.' }); return;
    }
    res.json({ childId, summary: await localSummary(ctx) });
  }));

  // Federation: master-side child registry + aggregated dashboard.
  app.get('/api/federation/children', requireMasterAdmin, asyncRoute(async (_req, res) => {
    const state = await federationStore.load();
    res.json(state.children.map(childView));
  }));
  app.post('/api/federation/children', requireMasterAdmin, asyncRoute(async (req, res) => {
    const name = cleanStr(req.body?.name, 200);
    const childId = cleanStr(req.body?.childId, 100);
    const secret = typeof req.body?.secret === 'string' ? req.body.secret : '';
    if (!name || !childId) { res.status(400).json({ error: 'name and childId are required.' }); return; }
    if (secret.length < 24) {
      res.status(400).json({ error: 'Federation secret must be at least 24 characters (same secret set on the child).' }); return;
    }
    const checked = validateChildBaseUrl(req.body?.baseUrl,
      req.body?.allowInsecureHttp);
    if ('error' in checked) {
      res.status(400).json({ error: checked.error }); return;
    }
    const state = await federationStore.load();
    if (state.children.some((c) => c.childId === childId)) {
      res.status(409).json({ error: `A child with childId "${childId}" is already registered.`,
        conflict: 'duplicate_child_id' }); return;
    }
    // Same peer registered twice would double-count its agents/alerts in
    // federation totals — refuse it as a sync conflict, not silently merge.
    const samePeer = state.children.find((c) => c.baseUrl === checked.baseUrl);
    if (samePeer) {
      res.status(409).json({
        error: `baseUrl ${checked.baseUrl} is already registered as child "${samePeer.childId}" (${samePeer.name}); registering the same peer twice would double-count federation totals. PATCH that child instead.`,
        conflict: 'duplicate_peer', existingChildId: samePeer.id });
      return;
    }
    let secretEnc: string;
    try { secretEnc = encryptSecret(secret); } catch (e: any) {
      res.status(e?.status || 500).json({ error: e.message }); return;
    }
    const child: ChildInstance = ensureChild({
      id: uid('child'), name, childId, baseUrl: checked.baseUrl,
      secretEnc, enabled: true, createdAt: nowIso(), createdBy: actorOf(req),
      lastPollAt: null, lastOkAt: null, lastError: '', lastSummary: null,
    });
    await federationStore.mutate((s) => { s.children.push(child); });
    const poll = await pollChild(child);
    await federationStore.save();
    res.status(201).json({ child: childView(child), poll });
  }));
  app.post('/api/federation/children/:id/poll', requireMasterAdmin, asyncRoute(async (req, res) => {
    const state = await federationStore.load();
    const child = state.children.find((c) => c.id === String(req.params.id));
    if (!child) { res.status(404).json({ error: 'Child instance not found.' }); return; }
    if (!child.enabled) {
      res.status(409).json({ error: 'Child is disabled; enable it (PATCH enabled:true) before polling.',
        child: childView(child) }); return;
    }
    const poll = await pollChild(child);
    await federationStore.save();
    res.json({ child: childView(child), poll });
  }));
  // Operator conflict resolution: fix name/URL/secret, enable/disable, or
  // reset the known peer identity after an intentional instance swap —
  // without deleting the child and losing its health/conflict history.
  // Health state/counters are NOT reset by an edit; the follow-up poll
  // earns the next state honestly.
  app.patch('/api/federation/children/:id', requireMasterAdmin, asyncRoute(async (req, res) => {
    const state = await federationStore.load();
    const child = state.children.find((c) => c.id === String(req.params.id));
    if (!child) { res.status(404).json({ error: 'Child instance not found.' }); return; }
    ensureChild(child);
    if (req.body?.name !== undefined) {
      const name = cleanStr(req.body.name, 200);
      if (!name) { res.status(400).json({ error: 'name must not be empty.' }); return; }
      child.name = name;
    }
    if (req.body?.childId !== undefined) {
      const childId = cleanStr(req.body.childId, 100);
      if (!childId) { res.status(400).json({ error: 'childId must not be empty.' }); return; }
      if (state.children.some((c) => c.id !== child.id && c.childId === childId)) {
        res.status(409).json({ error: `A child with childId "${childId}" is already registered.`,
          conflict: 'duplicate_child_id' }); return;
      }
      child.childId = childId;
    }
    if (req.body?.baseUrl !== undefined) {
      const checked = validateChildBaseUrl(req.body.baseUrl,
        req.body?.allowInsecureHttp);
      if ('error' in checked) {
        res.status(400).json({ error: checked.error }); return;
      }
      const samePeer = state.children.find(
        (c) => c.id !== child.id && c.baseUrl === checked.baseUrl);
      if (samePeer) {
        res.status(409).json({
          error: `baseUrl ${checked.baseUrl} is already registered as child "${samePeer.childId}"; the same peer must not be counted twice.`,
          conflict: 'duplicate_peer', existingChildId: samePeer.id });
        return;
      }
      child.baseUrl = checked.baseUrl;
    }
    if (req.body?.secret !== undefined) {
      const secret = typeof req.body.secret === 'string' ? req.body.secret : '';
      if (secret.length < 24) {
        res.status(400).json({ error: 'Federation secret must be at least 24 characters (same secret set on the child).' }); return;
      }
      try { child.secretEnc = encryptSecret(secret); } catch (e: any) {
        res.status(e?.status || 500).json({ error: e.message }); return;
      }
    }
    if (req.body?.resetIdentity === true) {
      child.knownInstanceId = '';
      child.lastSummary = null; child.lastSummaryId = '';
      child.lastSummaryGeneratedAt = null; child.lastAcceptedAt = null;
      child.lastOkAt = null; child.lastPollOk = false;
    }
    if (req.body?.enabled !== undefined) {
      child.enabled = req.body.enabled === true;
      if (!child.enabled)
        transition(child, 'disabled', 'Disabled by an operator; not polled.');
      else if (child.health!.state === 'disabled')
        transition(child, 'unknown', 'Re-enabled by an operator; awaiting poll.');
    }
    child.updatedAt = nowIso(); child.updatedBy = actorOf(req);
    const poll = child.enabled && req.body?.poll !== false
      ? await pollChild(child) : null;
    await federationStore.save();
    res.json({ child: childView(child), poll });
  }));
  // Acknowledge sync conflicts (one by id, or all active). Acknowledging
  // records operator awareness only — it never upgrades health; the next
  // clean poll does that.
  app.post('/api/federation/children/:id/conflicts/ack', requireMasterAdmin, asyncRoute(async (req, res) => {
    const state = await federationStore.load();
    const child = state.children.find((c) => c.id === String(req.params.id));
    if (!child) { res.status(404).json({ error: 'Child instance not found.' }); return; }
    ensureChild(child);
    const wanted = cleanStr(req.body?.conflictId, 100);
    let acknowledged = 0;
    for (const conflict of child.conflicts!) {
      if (conflict.acknowledgedAt) continue;
      if (wanted && conflict.id !== wanted) continue;
      conflict.acknowledgedAt = nowIso();
      conflict.acknowledgedBy = actorOf(req);
      acknowledged += 1;
    }
    if (wanted && acknowledged === 0) {
      res.status(404).json({ error: 'Active conflict not found on this child.' }); return;
    }
    await federationStore.save();
    res.json({ acknowledged, child: childView(child),
      note: 'Acknowledgement records operator awareness only; health improves only on a clean accepted poll.' });
  }));
  app.get('/api/federation/conflicts', requireMasterAdmin, asyncRoute(async (req, res) => {
    const state = await federationStore.load();
    const activeOnly = String(req.query.active || '') !== '0';
    const conflicts = state.children.flatMap((child) => {
      ensureChild(child);
      return child.conflicts!
        .filter((c) => !activeOnly || !c.acknowledgedAt)
        .map((c) => ({ ...c, childRecordId: child.id,
          childId: child.childId, childName: child.name,
          health: effectiveHealth(child).effectiveState }));
    }).sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
    res.json({ generatedAt: nowIso(), activeOnly,
      active: conflicts.filter((c) => !c.acknowledgedAt).length, conflicts });
  }));
  app.get('/api/federation/health', requireMasterAdmin, asyncRoute(async (_req, res) => {
    const state = await federationStore.load();
    const children = state.children.map((child) => ({
      id: child.id, name: child.name, childId: child.childId,
      baseUrl: child.baseUrl, enabled: child.enabled,
      lastPollAt: child.lastPollAt, lastOkAt: child.lastOkAt,
      lastReachableAt: child.lastReachableAt, lastError: child.lastError,
      health: effectiveHealth(child),
    }));
    const counts: Record<ChildHealthState, number> = {
      unknown: 0, healthy: 0, degraded: 0, unreachable: 0, disabled: 0 };
    for (const c of children) counts[c.health.effectiveState] += 1;
    res.json({ generatedAt: nowIso(), counts, children,
      thresholds: { unreachableAfterConsecutiveTransportFailures: unreachableAfter(),
        slowPollMs: slowPollMs(), staleAfterMs: staleAfterMs(),
        recoveryCleanPollsRequired: 2 },
      note: 'Health is earned from real polls only. A peer that answers with an HTTP error or a conflicting summary is degraded, not unreachable; unreachable requires repeated transport failures.' });
  }));
  app.delete('/api/federation/children/:id', requireMasterAdmin, asyncRoute(async (req, res) => {
    const state = await federationStore.load();
    const before = state.children.length;
    state.children = state.children.filter((c) => c.id !== String(req.params.id));
    if (state.children.length === before) {
      res.status(404).json({ error: 'Child instance not found.' }); return;
    }
    await federationStore.save();
    res.json({ success: true });
  }));
  app.get('/api/federation/dashboard', requireMasterAdmin, asyncRoute(async (req, res) => {
    const state = await federationStore.load();
    const cached = String(req.query.cached || '') === '1';
    const children: any[] = [];
    for (const child of state.children.filter((c) => c.enabled)) {
      ensureChild(child);
      // Cached mode reports the last real poll outcome — a child whose
      // last poll failed is NOT reporting just because an old summary
      // exists; that summary is shown per-child, marked stale.
      const poll = cached
        ? { ok: child.lastPollOk === true && !!child.lastSummary,
            reachable: child.lastReachable === true,
            accepted: child.lastPollOk === true,
            summary: child.lastSummary, error: child.lastError,
            conflicts: [] as any[] }
        : await pollChild(child);
      const health = effectiveHealth(child);
      children.push({ id: child.id, name: child.name, childId: child.childId,
        baseUrl: child.baseUrl, reachable: poll.reachable,
        reporting: poll.ok, error: poll.ok ? '' : (poll as any).error,
        lastPollAt: child.lastPollAt, lastOkAt: child.lastOkAt,
        lastReachableAt: child.lastReachableAt,
        health, conflicts: (poll as any).conflicts || [],
        activeConflicts: health.activeConflicts,
        summary: poll.ok ? (poll as any).summary : child.lastSummary,
        stale: !poll.ok && !!child.lastSummary });
    }
    if (!cached) await federationStore.save();
    const local = await localSummary(ctx);
    const reporting = children.filter((c) => c.reporting && c.summary);
    const sum = (fn: (s: any) => number) =>
      fn(local) + reporting.reduce((a, c) => a + fn(c.summary), 0);
    const countState = (s: ChildHealthState) =>
      children.filter((c) => c.health.effectiveState === s).length;
    const partial = reporting.length < children.length ||
      children.some((c) => c.health.effectiveState !== 'healthy');
    res.json({
      generatedAt: nowIso(), cached, local, children,
      totals: {
        instancesReporting: 1 + reporting.length,
        childrenRegistered: children.length,
        childrenReporting: reporting.length,
        childrenHealthy: countState('healthy'),
        childrenDegraded: countState('degraded'),
        childrenUnreachable: countState('unreachable'),
        childrenUnknown: countState('unknown'),
        activeConflicts: children.reduce((a, c) => a + c.activeConflicts, 0),
        partial,
        agentsTotal: sum((s) => s.agents?.total || 0),
        agentsActive: sum((s) => s.agents?.active || 0),
        alertsOpen: sum((s) => s.alerts?.open || 0),
        alertsCriticalOpen: sum((s) => s.alerts?.criticalOpen || 0),
        casesOpen: sum((s) => s.cases?.open || 0),
        billableEndpoints: sum((s) => s.suite?.billableEndpoints || 0),
        monthlyTotalUsd: sum((s) => s.suite?.monthlyTotalUsd || 0),
      },
      note: partial
        ? 'Totals are PARTIAL: only children whose latest summary was accepted are counted. Degraded/unreachable/conflicting children are excluded; their last accepted summary, if any, is shown per-child and marked stale.'
        : 'Totals include this instance plus every registered child that reported just now.',
    });
  }));

  // Audit-log export + forwarding config (admin-only via RBAC prefix too).
  app.get('/api/audit-log/export', requireMasterAdmin, asyncRoute(async (req, res) => {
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
  app.get('/api/audit-log/forwarding', requireMasterAdmin, asyncRoute(async (_req, res) => {
    res.json(await auditForwardStore.load());
  }));
  app.put('/api/audit-log/forwarding', requireMasterAdmin, asyncRoute(async (req, res) => {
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
  app.post('/api/audit-log/forwarding/test', requireMasterAdmin, asyncRoute(async (req, res) => {
    const cfg = await auditForwardStore.load();
    if (!cfg.host) {
      res.status(409).json({ error: 'No syslog collector host is configured; set one via PUT /api/audit-log/forwarding first.' }); return;
    }
    const entry = { id: `audit-test-${crypto.randomUUID()}`, timestamp: nowIso(),
      actor: actorOf(req), action: 'audit.forwarding.test',
      detail: 'Cyverax Horus Shield audit forwarding test message', instanceId: 'default', ip: '' };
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
  app.get('/api/platform/ha-status', requireMasterAdmin, asyncRoute(async (req, res) => {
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
    const federation = await federationStore.load();
    const compliance = getComplianceState();
    res.json({
      primary: { client: cfg.client, description: cfg.description },
      replica: { configured: replicaConfigured,
        env: 'DATABASE_REPLICA_URL',
        note: replicaConfigured
          ? 'A replica URL is configured. Cyverax Horus Shield writes always go to the primary; use the replica for reporting/backup reads. Probe with ?probe=1.'
          : 'No read replica configured. Single-primary deployment: HA requires external PostgreSQL streaming replication + a load balancer / failover manager (see docs/HA.md).' },
      probe,
      // Phase 16C: evidence-based readiness verdict. Never claims
      // automatic failover (automaticFailover is always false).
      readiness: failoverReadiness({
        primaryClient: cfg.client, replicaConfigured, probe,
        children: federation.children,
        lastBackupAt: compliance.settings?.lastBackupAt || null,
      }),
      guidance: [
        'Run PostgreSQL (not SQLite) for any HA deployment; SQLite is single-host only.',
        'Streaming replication: primary wal_level=replica, replica pg_basebackup + standby.signal; monitor replay lag.',
        'Failover is external (Patroni/repmgr or cloud managed HA); Cyverax Horus Shield itself is stateless apart from the DB and data/ backups.',
        'Run 2+ console replicas behind a TLS load balancer sharing one primary DB; agent enrollment keys and JWT_SECRET must match across replicas.',
        'Backups (Tier 3) + restore tests remain required even with replication - replication copies mistakes too.',
      ],
      docs: 'docs/HA.md',
    });
  }));
}
