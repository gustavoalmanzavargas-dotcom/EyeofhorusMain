// Master licensing + client-bound agent distribution + auto-isolate
// policy + agent-health dashboard API (Workstream A).
//
// Gustavo's main Horus instance is the master: the super-admin (existing
// `admin` role, unscoped across instances/clients) issues, revokes and
// validates client licenses here. A client is an instance (tenant);
// client admins (operator/viewer accounts assigned to that instance) see
// only their own license, usage, downloads and agent health.
//
// Licenses are Ed25519-signed tokens (offline-verifiable with the public
// key from GET /api/master/public-key; see verifySignedToken). Device
// limits are enforced at enrollment (checkEnrollmentGate, called from
// server/agentChannel.ts and server/mdm.ts): a 10-device license admits
// exactly 10 enrolled devices; beyond that enrollment is refused, or
// admitted as billed overage when the license's overagePolicy is
// 'allow_overage' (Business $75/extra, Enterprise $55/extra by default;
// configurable per license).
//
// Phase 45 (Gustavo, 2026-12-26): the phase-14 unlicensed 15-device
// lock is REMOVED from Horus -- that lock belongs to NexusRMM only,
// and there is NO free tier in Horus either. Clients pay per
// endpoint: a workspace's endpoint limit is exactly its signed
// license's deviceLimit (overage policy as before), and without a
// valid signed license (unconfigured/expired/revoked, or a bundle
// failing its integrity check) the limit is 0 -- new enrollment is
// refused with a clear paid-license message, existing devices keep
// working. The master admin (Gustavo) creates clients and issues
// licenses; client admins are confined to their own workspace and
// cannot create clients or touch master accounts (server.ts RBAC +
// isMasterAdmin). Code protection and rate limits are unchanged.
//
// Phase 48 (Gustavo, 2026-12-26): 2-month free trial offer to pitch
// clients, then paid per-endpoint. A trial is a signed license of
// kind 'trial': exactly 2 CALENDAR months from its start (UTC, day
// clamped to the target month's last day, e.g. Dec 31 -> Feb 28),
// a master-set endpoint count, overage always refused, $0. One
// trial per client EVER (no re-trial, no permanent free tier); the
// only extension is a master-only explicit extension, audited and
// capped at +1 calendar month total. During the trial enrollment
// works within the trial endpoint count and trial status (expiry
// date + days remaining) is visible to master and client. At
// expiry the service stops unless converted to paid: new AND
// re-enrollment, agent heartbeat/telemetry, agent-download minting
// and client console access are refused with a clear conversion
// message; workspace/endpoints/data are preserved untouched. The
// master converts a trial to a paid license in place (same
// workspace, same endpoints) or issues a paid license, which also
// marks the trial converted. Trial create/expire/extend/convert
// are audited. The master ('default') workspace never trials.
//
// Phase 49: trial-expiry lifecycle notifications. The hourly sweep
// (plus lazy checks on trial-status reads) emails the master admin
// (systemConfig.adminEmail) and the client workspace's admin users
// at 14, 7 and 1 day(s) remaining and once expired, via the real
// SMTP client (server/siem/alerting.ts sendEmail). Only the most
// urgent due threshold fires (a trial created/backdated inside a
// window gets that window's notice, not a stack of stale ones).
// Delivery state is persisted per trial+threshold+expiry date:
// a delivered threshold never re-sends, an extension (new expiry
// date) re-arms thresholds for the new date, and conversion or
// revocation cancels pending notices. When SMTP or recipients are
// not configured the attempt is recorded as not_configured and
// exposed in the trial status API (never claimed sent), then
// retried on later sweeps once configured. No pricing or private
// business detail goes in the email body.
//
// Phase 50: client self-install binding lifecycle. Client admins can
// list (metadata only, never the token) and revoke binding tokens for
// their OWN workspace -- a leaked token no longer waits on the master
// -- while cross-tenant list/revoke stays confined (revoke answers
// the same 404 as an unknown token, leaking nothing). Bindings are
// bounded: at most BINDING_MAX_ACTIVE_PER_INSTANCE (default 20) active
// per workspace (mint refused 429, active tokens never silently
// evicted), expired/revoked records pruned after 30 days, and total
// retained capped (default 500, expired/revoked pruned first, fail
// closed if all active). Minting pre-license stays intentional
// staging, so the 201 now carries seat/license readiness + an honest
// warning instead of refusing. Revokes are audited. The trial-expiry
// audit sweep is single-flight coalesced (hourly + boot + lazy reads
// share one run; failure never wedges it).
//
// Agent distribution: per-client signed binding tokens. The console
// mints a download (direct per-OS file or one-line script) with the
// tenant + license binding embedded; installing auto-enrolls the host
// into the right client, and the binding token doubles as the
// enrollment credential for the installer/bundle routes.
import crypto from 'crypto';
import { publicBaseUrl as proxyPublicBaseUrl } from './proxy';
import type { Express, Request, Response } from 'express';
import { KvStore, actorOf, asyncRoute, cleanStr, isAdmin, isMasterAdmin, nowIso, uid } from './suitesStore';
import { SUITE_CATALOG, suiteById, type SuiteId } from './suites';
import {
  registerAgentUpdateRoutes, getUpdateConfig, compareVersions, type AgentUpdatesContext,
} from './agentUpdates';
import { verifyBundleIntegrity } from './integrity';
import { agentTlsPin } from './tls';
import { sendEmail } from './siem/alerting';

// Phase 45: no free tier in Horus (see header). Without a paid
// per-endpoint signed license the new-enrollment limit is 0.
export const UNLICENSED_DEVICE_LIMIT = 0;

// Phase 48 trial terms (see header).
export const TRIAL_MONTHS = 2;
export const TRIAL_MAX_EXTENSION_MONTHS = 1;

// Phase 50 binding bounds (see header). Env overrides exist so tests
// can exercise the caps without minting hundreds of tokens; invalid
// or non-positive values fall back to the defaults.
export function bindingMaxActivePerInstance(): number {
  const n = Math.floor(Number(process.env.BINDING_MAX_ACTIVE_PER_INSTANCE));
  return Number.isFinite(n) && n > 0 ? Math.min(n, 1000) : 20;
}
export function bindingMaxRetained(): number {
  const n = Math.floor(Number(process.env.BINDING_MAX_RETAINED));
  return Number.isFinite(n) && n > 0 ? Math.min(n, 100000) : 500;
}
export const BINDING_LIST_LIMIT = 100;
export const BINDING_PRUNE_AFTER_MS = 30 * 86400000;

/** Add calendar months in UTC, clamping the day to month end. */
export function addCalendarMonthsUtc(iso: string, months: number): string {
  const d = new Date(iso);
  const day = d.getUTCDate();
  const target = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + months, 1,
    d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds(), d.getUTCMilliseconds()));
  const lastDay = new Date(Date.UTC(target.getUTCFullYear(), target.getUTCMonth() + 1, 0)).getUTCDate();
  target.setUTCDate(Math.min(day, lastDay));
  return target.toISOString();
}

// MDM device counter, registered by suitesRegister (avoids a circular
// import with server/mdm.ts). Counts toward the same device cap.
let mdmCountProvider: ((instanceId: string) => Promise<number>) | null = null;
export function registerMdmDeviceCounter(fn: (instanceId: string) => Promise<number>): void {
  mdmCountProvider = fn;
}
async function mdmCount(instanceId: string): Promise<number> {
  try { return mdmCountProvider ? await mdmCountProvider(instanceId) : 0; }
  catch { return 0; }
}

// ---------------------------------------------------------------------------
// Signing keys + signed tokens
// ---------------------------------------------------------------------------
interface LicenseRecord {
  id: string;
  // Phase 48: absent on pre-trial records = 'paid'.
  kind?: 'paid' | 'trial';
  trialStartedAt?: string | null;
  trialExtensionMonths?: number;
  convertedAt?: string | null;
  convertedBy?: string | null;
  convertedToLicenseId?: string | null;
  expiryAuditedAt?: string | null;
  // Phase 49: persisted trial-expiry notice delivery state.
  trialNotices?: TrialNoticeRecord[];
  instanceId: string;
  clientName: string;
  suiteId: SuiteId | null;
  deviceLimit: number;
  overagePolicy: 'refuse' | 'allow_overage';
  overageRateUsd: number;
  issuedAt: string;
  issuedBy: string;
  expiresAt: string | null;
  revokedAt: string | null;
  revokedBy: string | null;
  revokeReason: string;
  token: string;
  history: Array<{ at: string; by: string; action: string; detail: string }>;
}
/** Phase 49: one trial-expiry notice threshold's delivery state.
 *  Keyed by (thresholdDays, expiresAt): an extension changes
 *  expiresAt, which re-arms thresholds for the new date. Recipient
 *  addresses are never stored -- only a count and SHA-256 hashes of
 *  delivered recipients, so a partial-delivery retry does not
 *  re-mail people who already got it. */
export interface TrialNoticeRecord {
  // 14 | 7 | 1 = days remaining warning; 0 = expired notice.
  thresholdDays: number;
  expiresAt: string;
  status: 'delivered' | 'not_configured' | 'failed' | 'superseded';
  attempts: number;
  lastAttemptAt: string | null;
  deliveredAt: string | null;
  recipientCount: number;
  deliveredRecipientHashes: string[];
  error: string | null;
}
interface BindingRecord {
  jti: string;
  instanceId: string;
  licenseId: string | null;
  createdAt: string;
  createdBy: string;
  expiresAt: string;
  revokedAt: string | null;
  // Phase 50: who revoked it (master or own-workspace client admin).
  revokedBy?: string | null;
  label: string;
}
export interface AutoIsolatePolicy {
  enabled: boolean;
  // 'critical' detections only, or 'high' and above.
  minSeverity: 'critical' | 'high';
  updatedAt: string | null;
  updatedBy: string | null;
}
interface MasterState {
  privateKeyPem: string;
  publicKeyPem: string;
  licenses: LicenseRecord[];
  bindings: BindingRecord[];
  autoIsolate: AutoIsolatePolicy;
  audit: Array<{ at: string; by: string; action: string; detail: string }>;
}

function generateKeys(): { privateKeyPem: string; publicKeyPem: string } {
  const envPriv = process.env.MASTER_LICENSE_PRIVATE_KEY_PEM || '';
  if (envPriv) {
    const pub = crypto.createPublicKey(crypto.createPrivateKey(envPriv))
      .export({ type: 'spki', format: 'pem' }).toString();
    return { privateKeyPem: envPriv, publicKeyPem: pub };
  }
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

const store = new KvStore<MasterState>('wsA.masterLicensing', () => ({
  ...generateKeys(),
  licenses: [],
  bindings: [],
  // Auto-isolate on critical detection is ON by default (Gustavo:
  // "if a device gets a virus/hacked, isolate it"); configurable and
  // every trigger is audited. Release stays a console action.
  autoIsolate: { enabled: true, minSeverity: 'critical', updatedAt: null, updatedBy: null },
  audit: [],
}));
// NOTE: do not load/save at import time -- the DB is not initialized yet
// and a failed early save would poison the store. registerMasterRoutes
// (called after DB init) warms + persists generated keys.

const b64u = (buf: Buffer | string) => Buffer.from(buf).toString('base64url');

/** Sign a payload as `eoh_<kind>_<payload>.<signature>` (Ed25519). */
export function signToken(kind: 'lic' | 'bind', payload: any, privateKeyPem: string): string {
  const body = b64u(JSON.stringify(payload));
  const sig = crypto.sign(null, Buffer.from(`eoh1.${kind}.${body}`),
    crypto.createPrivateKey(privateKeyPem));
  return `eoh_${kind}_${body}.${b64u(sig)}`;
}

/** Offline verification: needs only the token + the master public key. */
export function verifySignedToken(token: unknown, publicKeyPem: string):
  { valid: boolean; kind?: string; payload?: any; error?: string } {
  try {
    const m = /^eoh_(lic|bind)_([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.exec(String(token || ''));
    if (!m) return { valid: false, error: 'malformed token' };
    const [, kind, body, sig] = m;
    const ok = crypto.verify(null, Buffer.from(`eoh1.${kind}.${body}`),
      crypto.createPublicKey(publicKeyPem), Buffer.from(sig, 'base64url'));
    if (!ok) return { valid: false, error: 'bad signature' };
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (payload.exp && Date.parse(payload.exp) <= Date.now())
      return { valid: false, kind, payload, error: 'expired' };
    return { valid: true, kind, payload };
  } catch (e: any) {
    return { valid: false, error: e.message };
  }
}

function publicKeySync(): string | null {
  return store.peek()?.publicKeyPem || null;
}

/** Sync binding-token check for the auth middleware (installer/enroll). */
export function verifyBindingTokenSync(token: unknown):
  { instanceId: string; licenseId: string | null; jti: string } | null {
  const pub = publicKeySync();
  if (!pub || typeof token !== 'string' || !token.startsWith('eoh_bind_')) return null;
  const v = verifySignedToken(token, pub);
  if (!v.valid || v.kind !== 'bind') return null;
  const rec = store.peek()?.bindings.find((b) => b.jti === v.payload.jti);
  // Unknown jti (never issued here, or store not loaded) is NOT valid:
  // revocation/existence must be positively confirmed.
  if (!rec || rec.revokedAt) return null;
  if (rec.instanceId !== v.payload.instanceId) return null;
  if (Date.parse(rec.expiresAt) <= Date.now()) return null;
  return { instanceId: rec.instanceId, licenseId: rec.licenseId || null, jti: rec.jti };
}

export function getAutoIsolatePolicySync(): AutoIsolatePolicy {
  return store.peek()?.autoIsolate || { enabled: true, minSeverity: 'critical', updatedAt: null, updatedBy: null };
}

// ---------------------------------------------------------------------------
// Usage + enrollment gate
// ---------------------------------------------------------------------------
export function enrolledCount(agents: any[], instanceId: string): number {
  return agents.filter((a) => (a.instanceId || 'default') === instanceId && a.lastSeen).length;
}

export function activeLicenseFor(state: MasterState, instanceId: string): LicenseRecord | null {
  const now = Date.now();
  return state.licenses
    .filter((l) => l.instanceId === instanceId && !l.revokedAt && !l.convertedAt &&
      (!l.expiresAt || Date.parse(l.expiresAt) > now))
    .sort((a, b) => Date.parse(b.issuedAt) - Date.parse(a.issuedAt))[0] || null;
}

export function licenseStatusOf(state: MasterState, instanceId: string):
  'unconfigured' | 'active' | 'trial' | 'trial_expired' | 'expired' | 'revoked' {
  const active = activeLicenseFor(state, instanceId);
  if (active) return active.kind === 'trial' ? 'trial' : 'active';
  const mine = state.licenses.filter((l) => l.instanceId === instanceId);
  if (!mine.length) return 'unconfigured';
  const latest = mine.sort((a, b) => Date.parse(b.issuedAt) - Date.parse(a.issuedAt))[0];
  if (latest.revokedAt) return 'revoked';
  return latest.kind === 'trial' && !latest.convertedAt ? 'trial_expired' : 'expired';
}

/** The client's one-ever trial record, if any. */
export function trialFor(state: MasterState, instanceId: string): LicenseRecord | null {
  return state.licenses
    .filter((l) => l.instanceId === instanceId && l.kind === 'trial')
    .sort((a, b) => Date.parse(b.issuedAt) - Date.parse(a.issuedAt))[0] || null;
}

export interface TrialStatus {
  isTrial: boolean;
  status: 'none' | 'active' | 'expired' | 'converted' | 'revoked';
  licenseId: string | null;
  startedAt: string | null;
  expiresAt: string | null;
  daysRemaining: number | null;
  deviceLimit: number | null;
  extensionMonthsUsed: number;
  convertedToLicenseId: string | null;
  message: string;
  // Phase 49: expiry-notice delivery state (no addresses). A
  // not_configured/failed entry means the warning did NOT go out.
  notifications: Array<{
    thresholdDays: number; expiresAt: string;
    status: TrialNoticeRecord['status'] | 'cancelled';
    attempts: number; lastAttemptAt: string | null;
    deliveredAt: string | null; recipientCount: number;
    error: string | null;
  }>;
}

export function trialStatusOf(state: MasterState, instanceId: string): TrialStatus {
  const t = trialFor(state, instanceId);
  if (!t) return { isTrial: false, status: 'none', licenseId: null, startedAt: null,
    expiresAt: null, daysRemaining: null, deviceLimit: null, extensionMonthsUsed: 0,
    convertedToLicenseId: null, message: '', notifications: [] };
  const expiresAt = t.expiresAt;
  const msLeft = expiresAt ? Date.parse(expiresAt) - Date.now() : 0;
  const status = t.convertedAt ? 'converted' : t.revokedAt ? 'revoked'
    : msLeft > 0 ? 'active' : 'expired';
  const daysRemaining = status === 'active' ? Math.ceil(msLeft / 86400000) : 0;
  const date = expiresAt ? expiresAt.slice(0, 10) : '';
  const message = status === 'active'
    ? `Free trial: ${daysRemaining} day(s) remaining, ends ${date} (${t.deviceLimit} endpoint(s) included). After ${date} the service stops unless converted to a paid per-endpoint license.`
    : status === 'expired'
    ? `Free trial ended ${date}: the service has stopped (enrollment, agent reporting and client console access are blocked) and there is no free tier. Workspace, endpoints and data are preserved -- the master admin can convert this trial to a paid per-endpoint license to resume service.`
    : status === 'converted'
    ? `Trial converted to a paid per-endpoint license${t.convertedAt ? ` on ${t.convertedAt.slice(0, 10)}` : ''}; workspace and endpoints were preserved.`
    : 'Trial revoked by the master admin.';
  const notifications = (t.trialNotices || []).slice(-8).map((n) => ({
    thresholdDays: n.thresholdDays, expiresAt: n.expiresAt,
    // Conversion/revocation cancels anything not yet delivered.
    status: ((t.convertedAt || t.revokedAt) &&
      (n.status === 'not_configured' || n.status === 'failed'))
      ? 'cancelled' as const : n.status,
    attempts: n.attempts, lastAttemptAt: n.lastAttemptAt,
    deliveredAt: n.deliveredAt, recipientCount: n.recipientCount,
    error: n.error || null,
  }));
  return { isTrial: true, status, licenseId: t.id,
    startedAt: t.trialStartedAt || t.issuedAt, expiresAt, daysRemaining,
    deviceLimit: t.deviceLimit, extensionMonthsUsed: t.trialExtensionMonths || 0,
    convertedToLicenseId: t.convertedToLicenseId || null, message,
    notifications };
}

/**
 * Sync trial-expired check (agent channel / auth middleware). True
 * only when the client's trial has ended and no paid license is
 * active -- paid expiry keeps the phase-45 behavior (existing
 * devices keep working), trial expiry stops the service.
 */
export function trialExpiredSync(instanceId: string): TrialStatus | null {
  const state = store.peek();
  if (!state || instanceId === 'default') return null;
  if (activeLicenseFor(state, instanceId)) return null;
  const t = trialStatusOf(state, instanceId);
  return t.status === 'expired' ? t : null;
}

let auditTrialExpiriesInFlight: Promise<void> | null = null;

/**
 * Audit trial expiry exactly once per trial (lazy + hourly sweep).
 * Phase 50: single-flight -- concurrent callers (hourly timer, boot,
 * usage/license-status reads) coalesce onto one run instead of
 * stacking store load/mutate work; the in-flight slot clears in
 * finally so a failure never wedges later sweeps.
 */
export function auditTrialExpiries(): Promise<void> {
  if (auditTrialExpiriesInFlight) return auditTrialExpiriesInFlight;
  const run = (async () => { await auditTrialExpiriesOnce(); })();
  auditTrialExpiriesInFlight = run;
  const clear = () => {
    if (auditTrialExpiriesInFlight === run) auditTrialExpiriesInFlight = null;
  };
  run.then(clear, clear);
  return run;
}

async function auditTrialExpiriesOnce(): Promise<void> {
  const state = await store.load();
  const due = state.licenses.filter((l) => l.kind === 'trial' && !l.convertedAt &&
    !l.revokedAt && !l.expiryAuditedAt && l.expiresAt &&
    Date.parse(l.expiresAt) <= Date.now());
  // Phase 49: no early return -- expiry warnings are due before
  // expiry, so the notice sweep runs even when nothing just expired.
  if (due.length) await store.mutate((s) => {
    for (const l of s.licenses) {
      if (l.kind === 'trial' && !l.convertedAt && !l.revokedAt &&
          !l.expiryAuditedAt && l.expiresAt && Date.parse(l.expiresAt) <= Date.now()) {
        l.expiryAuditedAt = nowIso();
        l.history.push({ at: nowIso(), by: 'system', action: 'trial_expired',
          detail: `trial ended ${l.expiresAt}; service stopped pending paid conversion; data preserved` });
        l.history = l.history.slice(-100);
        s.audit.push({ at: nowIso(), by: 'system', action: 'trial_expired',
          detail: `${l.id} (${l.instanceId}) ended ${l.expiresAt}` });
      }
    }
    s.audit = s.audit.slice(-500);
  });
  await sendDueTrialNotices().catch((e) =>
    console.error('[Eyeofhorus] trial notice sweep failed:', e?.message || e));
}

// ---------------------------------------------------------------------------
// Phase 49: trial-expiry lifecycle notifications (see header)
// ---------------------------------------------------------------------------
export interface TrialNoticeDeps {
  /** Current SMTP config + master admin email (server.ts state). */
  getEmailConfig: () => { email: any; adminEmail: string };
  /** Enabled admin users assigned to the client workspace. */
  listClientAdminEmails: (instanceId: string) => Promise<string[]>;
}
let trialNoticeDeps: TrialNoticeDeps | null = null;
let trialNoticeSweepRunning = false;
export const TRIAL_NOTICE_THRESHOLDS = [14, 7, 1, 0];

function trialNoticeEmail(t: LicenseRecord, thresholdDays: number):
  { subject: string; body: string } {
  const date = (t.expiresAt || '').slice(0, 10);
  const name = t.clientName || t.instanceId;
  if (thresholdDays === 0) {
    return {
      subject: `[Eyeofhorus] Free trial ended ${date} - ${name} / Prueba gratuita finalizada`,
      body: [
        `The Eyeofhorus free trial for ${name} ended on ${date}.`,
        `The service has stopped (enrollment, agent reporting and client console access are blocked) and there is no free tier. Workspace, endpoints (${t.deviceLimit} trial endpoint(s)) and data are preserved.`,
        'To resume service, contact the master administrator to convert this trial to a paid per-endpoint license in the same workspace.',
        '',
        `La prueba gratuita de Eyeofhorus para ${name} finalizó el ${date}.`,
        'El servicio se detuvo (registro, informes de agentes y acceso del cliente a la consola están bloqueados) y no hay nivel gratuito. El espacio de trabajo, los endpoints y los datos se conservan.',
        'Para reanudar el servicio, contacte al administrador principal para convertir esta prueba en una licencia paga por endpoint en el mismo espacio de trabajo.',
      ].join('\r\n'),
    };
  }
  return {
    subject: `[Eyeofhorus] Free trial ends in ${thresholdDays} day(s) (${date}) - ${name} / La prueba gratuita termina pronto`,
    body: [
      `The Eyeofhorus free trial for ${name} ends on ${date} (${thresholdDays} day(s) remaining, ${t.deviceLimit} endpoint(s) included).`,
      `After ${date} the service stops unless the trial is converted to a paid per-endpoint license. Workspace, endpoints and data are preserved either way.`,
      'To convert, contact the master administrator before the trial ends so service continues without interruption.',
      '',
      `La prueba gratuita de Eyeofhorus para ${name} termina el ${date} (quedan ${thresholdDays} día(s), ${t.deviceLimit} endpoint(s) incluidos).`,
      `Después del ${date} el servicio se detiene a menos que la prueba se convierta en una licencia paga por endpoint. El espacio de trabajo, los endpoints y los datos se conservan en cualquier caso.`,
      'Para convertirla, contacte al administrador principal antes de que termine la prueba para que el servicio continúe sin interrupción.',
    ].join('\r\n'),
  };
}

/**
 * Send every due trial-expiry notice exactly once per
 * trial+threshold+expiry date. Honest states only: delivered,
 * not_configured (SMTP host or recipients missing -- recorded and
 * visible in trial status, retried on later sweeps), or failed
 * (SMTP refused; delivered recipients are not re-mailed on retry).
 */
export async function sendDueTrialNotices(): Promise<void> {
  if (!trialNoticeDeps || trialNoticeSweepRunning) return;
  trialNoticeSweepRunning = true;
  try {
    const retryMs = Math.max(0,
      Number(process.env.TRIAL_NOTICE_RETRY_MS ?? 3600000) || 0);
    const state = await store.load();
    const now = Date.now();
    for (const trial of state.licenses) {
      if (trial.kind !== 'trial' || trial.convertedAt || trial.revokedAt ||
          !trial.expiresAt) continue;
      // A paid license already covering the client cancels notices
      // even if the trial record was not marked converted.
      const paid = activeLicenseFor(state, trial.instanceId);
      if (paid && paid.kind !== 'trial') continue;
      const msLeft = Date.parse(trial.expiresAt) - now;
      const daysRemaining = Math.ceil(msLeft / 86400000);
      const thresholdDays = msLeft <= 0 ? 0
        : daysRemaining <= 1 ? 1
        : daysRemaining <= 7 ? 7
        : daysRemaining <= 14 ? 14 : null;
      if (thresholdDays === null) continue;
      const existing = (trial.trialNotices || []).find((n) =>
        n.thresholdDays === thresholdDays && n.expiresAt === trial.expiresAt);
      if (existing?.status === 'delivered') continue;
      if (existing?.lastAttemptAt &&
          now - Date.parse(existing.lastAttemptAt) < retryMs) continue;
      const cfg = trialNoticeDeps.getEmailConfig();
      const clientEmails = await trialNoticeDeps
        .listClientAdminEmails(trial.instanceId).catch(() => [] as string[]);
      const recipients = [...new Set(
        [cfg.adminEmail, ...clientEmails]
          .map((e) => String(e || '').trim().toLowerCase())
          .filter((e) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)),
      )].slice(0, 50);
      const hashOf = (e: string) =>
        crypto.createHash('sha256').update(e).digest('hex');
      const alreadyDelivered = new Set(existing?.deliveredRecipientHashes || []);
      const toSend = recipients.filter((e) => !alreadyDelivered.has(hashOf(e)));
      let status: TrialNoticeRecord['status'];
      let error: string | null = null;
      const deliveredHashes = new Set(alreadyDelivered);
      if (!recipients.length) {
        status = 'not_configured';
        error = 'no recipients configured (set the master admin email and/or client admin accounts); warning not sent';
      } else if (!toSend.length) {
        status = 'delivered';
      } else {
        const { subject, body } = trialNoticeEmail(trial, thresholdDays);
        const results = await Promise.all(toSend.map(async (to) => ({
          to, result: await sendEmail(
            { ...(cfg.email || {}), to, subject, body },
            { level: 0, rule: 'trial expiry notice' }),
        })));
        for (const r of results) if (r.result.ok) deliveredHashes.add(hashOf(r.to));
        const failedCount = results.filter((r) => !r.result.ok).length;
        if (!failedCount) status = 'delivered';
        else if (results.every((r) => !r.result.configured)) {
          status = 'not_configured';
          error = 'SMTP host is not configured; warning not sent';
        } else {
          status = 'failed';
          error = `SMTP delivery failed for ${failedCount} of ${results.length} recipient(s); will retry`;
        }
      }
      const action = thresholdDays === 0
        ? 'trial_expired_notice' : 'trial_expiry_warning';
      await store.mutate((st) => {
        const t = st.licenses.find((l) => l.id === trial.id);
        // Converted/revoked/extended while sending: do not record a
        // stale notice against the old expiry date.
        if (!t || t.convertedAt || t.revokedAt ||
            t.expiresAt !== trial.expiresAt) return;
        t.trialNotices = (t.trialNotices || []).slice(-16);
        let rec = t.trialNotices.find((n) =>
          n.thresholdDays === thresholdDays && n.expiresAt === trial.expiresAt);
        if (!rec) {
          rec = { thresholdDays, expiresAt: trial.expiresAt,
            status, attempts: 0, lastAttemptAt: null, deliveredAt: null,
            recipientCount: recipients.length,
            deliveredRecipientHashes: [], error: null };
          t.trialNotices.push(rec);
        }
        rec.status = status;
        rec.attempts += 1;
        rec.lastAttemptAt = nowIso();
        rec.recipientCount = recipients.length;
        rec.deliveredRecipientHashes = [...deliveredHashes];
        rec.error = error;
        if (status === 'delivered') rec.deliveredAt = nowIso();
        // Less urgent thresholds for the same expiry are superseded
        // by the most urgent one that fired.
        for (const n of t.trialNotices)
          if (n.expiresAt === trial.expiresAt &&
              n.thresholdDays > thresholdDays && n.status !== 'delivered')
            n.status = 'superseded';
        t.history.push({ at: nowIso(), by: 'system', action,
          detail: `threshold=${thresholdDays === 0 ? 'expired' : `${thresholdDays}d`} expires=${trial.expiresAt} recipients=${recipients.length} result=${status}` });
        st.audit.push({ at: nowIso(), by: 'system', action,
          detail: `${t.id} (${t.instanceId}) threshold=${thresholdDays === 0 ? 'expired' : `${thresholdDays}d`} recipients=${recipients.length} result=${status}` });
        st.audit = st.audit.slice(-500);
      });
    }
  } finally {
    trialNoticeSweepRunning = false;
  }
}

/**
 * Effective device limit for an instance, from the SIGNED license only.
 * Phase 45: no valid paid license (unconfigured/expired/revoked)
 * or a tampered bundle => limit 0 (no free tier, no 15-device lock).
 * A signed license's deviceLimit is the paid endpoint count.
 */
export function effectiveLimit(state: MasterState | null, instanceId: string):
  { limit: number; licensed: boolean; license: LicenseRecord | null; tampered: boolean } {
  const tampered = verifyBundleIntegrity().status === 'tampered';
  const license = !tampered && state ? activeLicenseFor(state, instanceId) : null;
  if (license) return { limit: license.deviceLimit, licensed: true, license, tampered };
  return { limit: UNLICENSED_DEVICE_LIMIT, licensed: false, license: null, tampered };
}

/** Sync variant for in-mutation re-checks (MDM enroll). Fail-closed. */
export function effectiveLimitSync(instanceId: string) {
  return effectiveLimit(store.peek(), instanceId);
}

export function usageFor(state: MasterState, agents: any[], instanceId: string, mdmDevices = 0) {
  const eff = effectiveLimit(state, instanceId);
  const license = eff.license;
  const suite = suiteById(license?.suiteId);
  const enrolledAgents = enrolledCount(agents, instanceId);
  const enrolled = enrolledAgents + mdmDevices;
  const preRegistered = agents.filter((a) =>
    (a.instanceId || 'default') === instanceId && !a.lastSeen).length;
  const limit = eff.limit;
  const overage = license ? Math.max(0, enrolled - limit) : 0;
  const rate = license ? license.overageRateUsd : 0;
  const trial = trialStatusOf(state, instanceId);
  const onTrial = license?.kind === 'trial';
  const integrity = verifyBundleIntegrity();
  return {
    instanceId,
    licenseStatus: eff.tampered ? 'tampered' as const : licenseStatusOf(state, instanceId),
    licensed: eff.licensed,
    unlicensedLimit: UNLICENSED_DEVICE_LIMIT,
    integrity: { status: integrity.status, watermark: integrity.watermark,
      version: integrity.version, detail: integrity.detail },
    licenseId: license?.id || null,
    suiteId: license?.suiteId || null,
    suiteName: suite?.name || null,
    devices: { enrolled, enrolledAgents, mdmDevices, preRegistered, limit,
      remaining: Math.max(0, limit - enrolled),
      overage, atLimit: enrolled >= limit },
    overagePolicy: license?.overagePolicy || 'refuse',
    licenseKind: license?.kind || null,
    licenseExpiresAt: license?.expiresAt || null,
    trial,
    monthly: {
      // Trial is free: $0 until converted to paid.
      baseUsd: onTrial ? 0 : suite ? suite.monthlyPriceUsd : 0,
      overageRateUsd: rate,
      overageUsd: overage * rate,
      totalUsd: (onTrial ? 0 : suite ? suite.monthlyPriceUsd : 0) + overage * rate,
      currency: 'USD' as const,
    },
    generatedAt: nowIso(),
  };
}

export async function usageForAsync(agents: any[], instanceId: string) {
  await auditTrialExpiries().catch(() => {});
  const state = await store.load();
  return usageFor(state, agents, instanceId, await mdmCount(instanceId));
}

export interface EnrollmentGateResult {
  allowed: boolean;
  status: number;
  error?: string;
  licenseId?: string | null;
  overage?: boolean;
  usage?: ReturnType<typeof usageFor>;
}

/**
 * Gate a NEW device enrollment into an instance. Existing devices
 * re-enrolling never call this. Licensed: per-license limit + overage
 * policy. Unlicensed/expired/revoked/tampered: limit 0, new
 * enrollment refused (phase 45 -- no free tier, no 15-device lock;
 * that lock is NexusRMM-only). Existing devices keep working.
 * opts.countPreRegistered also counts never-connected agent records
 * (admin pre-registration cannot be used to stockpile seats past cap).
 */
export async function checkEnrollmentGate(
  agents: any[], instanceId: string, opts: { countPreRegistered?: boolean } = {},
): Promise<EnrollmentGateResult> {
  const state = await store.load();
  const usage = usageFor(state, agents, instanceId, await mdmCount(instanceId));
  const counted = usage.devices.enrolled +
    (opts.countPreRegistered ? usage.devices.preRegistered : 0);
  const license = usage.licensed ? activeLicenseFor(state, instanceId) : null;
  if (counted < usage.devices.limit)
    return { allowed: true, status: 200, licenseId: license?.id || null, overage: false, usage };
  if (license && license.overagePolicy === 'allow_overage') {
    await store.mutate((s) => {
      s.audit.push({ at: nowIso(), by: 'enrollment', action: 'overage_enroll',
        detail: `${instanceId}: device ${counted + 1} over limit ${license.deviceLimit} admitted as billed overage at $${license.overageRateUsd}/mo` });
      s.audit = s.audit.slice(-500);
    });
    return { allowed: true, status: 200, licenseId: license.id, overage: true, usage };
  }
  await store.mutate((s) => {
    s.audit.push({ at: nowIso(), by: 'enrollment', action: 'enroll_refused_limit',
      detail: `${instanceId}: enrollment refused at ${counted}/${usage.devices.limit} devices (licenseStatus=${usage.licenseStatus})` });
    s.audit = s.audit.slice(-500);
  });
  const error = license?.kind === 'trial'
    ? `Free-trial endpoint limit reached: the trial covers ${license.deviceLimit} endpoint(s) and ${counted} are enrolled, and trial overage is not allowed. Enrollment refused. ${usage.trial.message}`
    : license
    ? `Paid endpoint limit reached for this client: license covers ${license.deviceLimit} endpoint(s) and ${counted} are enrolled. Enrollment refused (overage policy: refuse). The master admin can raise the paid limit or switch the license to allow_overage. Existing devices keep working.`
    : usage.licenseStatus === 'trial_expired'
    ? `${usage.trial.message} New enrollment is refused.`
    : `No paid per-endpoint license for this workspace (license status: ${usage.licenseStatus}): Horus has no free endpoint tier, so new enrollment is refused (${counted} already enrolled keep working). The master admin must issue a signed license covering this endpoint.`;
  return { allowed: false, status: 403, licenseId: license?.id || null, usage, error };
}

// ---------------------------------------------------------------------------
// Agent health
// ---------------------------------------------------------------------------
export function computeAgentHealth(agent: any, targetVersion: string | null) {
  const parts: Array<{ name: string; score: number; max: number; detail: string }> = [];
  const ageMs = agent.lastSeen ? Date.now() - Date.parse(agent.lastSeen) : null;
  const heartbeat = ageMs === null ? 0 : ageMs <= 90_000 ? 40 : ageMs <= 600_000 ? 25 : ageMs <= 3600_000 ? 10 : 0;
  parts.push({ name: 'heartbeat', score: heartbeat, max: 40,
    detail: ageMs === null ? 'never connected' : `last seen ${Math.round(ageMs / 1000)}s ago` });
  const sigAt = agent.signatures?.updatedAt || null;
  const sigAgeH = sigAt ? (Date.now() - Date.parse(sigAt)) / 3600000 : null;
  const sigScore = sigAgeH === null ? 0 : sigAgeH <= 24 ? 25 : sigAgeH <= 48 ? 15 : sigAgeH <= 168 ? 5 : 0;
  parts.push({ name: 'signatureFreshness', score: sigScore, max: 25,
    detail: sigAt ? `signatures updated ${sigAt}` : 'no signature data reported' });
  const version = String(agent.version || '');
  const verScore = !version ? 0 : !targetVersion ? 10
    : compareVersions(version, targetVersion) >= 0 ? 20 : 5;
  parts.push({ name: 'versionCompliance', score: verScore, max: 20,
    detail: version ? `agent ${version}${targetVersion ? `, target ${targetVersion}` : ', no target version set'}` : 'version not reported' });
  const prot = agent.protection || {};
  let protScore = 0;
  if (prot.tamperLock === 'enabled') protScore += 5;
  if (prot.clamav === 'installed') protScore += 5;
  if (prot.hashIoc === 'active' || prot.yara === 'installed') protScore += 5;
  parts.push({ name: 'protection', score: protScore, max: 15,
    detail: `clamav=${prot.clamav || 'unknown'} hashIoc=${prot.hashIoc || 'unknown'} yara=${prot.yara || 'unknown'} tamperLock=${prot.tamperLock || 'unknown'}${agent.isolated ? ' ISOLATED' : ''}` });
  const score = parts.reduce((n, p) => n + p.score, 0);
  return {
    agentId: agent.id, name: agent.name, instanceId: agent.instanceId || 'default',
    version: version || null, status: agent.status || null, isolated: !!agent.isolated,
    online: ageMs !== null && ageMs <= 90_000, lastSeen: agent.lastSeen || null,
    signatureUpdatedAt: sigAt, signatureStale: sigAgeH === null || sigAgeH > 48,
    licenseOverage: !!agent.licenseOverage,
    healthScore: score,
    band: score >= 80 ? 'healthy' : score >= 50 ? 'degraded' : 'critical',
    components: parts,
  };
}

// ---------------------------------------------------------------------------
// Phase 50: binding lifecycle helpers (see header)
// ---------------------------------------------------------------------------
export function bindingStatusOf(b: BindingRecord, now = Date.now()):
  'active' | 'expired' | 'revoked' {
  if (b.revokedAt) return 'revoked';
  return Date.parse(b.expiresAt) <= now ? 'expired' : 'active';
}

/** Metadata-only view: the signed token itself is never stored or listed. */
function bindingView(b: BindingRecord) {
  return { jti: b.jti, instanceId: b.instanceId, licenseId: b.licenseId,
    label: b.label, status: bindingStatusOf(b),
    createdAt: b.createdAt, createdBy: b.createdBy,
    expiresAt: b.expiresAt, revokedAt: b.revokedAt,
    revokedBy: b.revokedBy || null };
}

/**
 * Bound retained bindings before a mint. Expired/revoked records
 * older than 30 days are pruned; if the total retained cap is still
 * reached, the oldest expired/revoked go next. Active tokens are
 * NEVER evicted -- returns false (fail closed) when every retained
 * record is active and the cap leaves no room for a new one.
 */
function pruneBindingsForMint(state: MasterState, now = Date.now()): boolean {
  const cutoff = now - BINDING_PRUNE_AFTER_MS;
  state.bindings = state.bindings.filter((b) => {
    if (bindingStatusOf(b, now) === 'active') return true;
    const endedAt = Date.parse(b.revokedAt || b.expiresAt);
    return !(Number.isFinite(endedAt) && endedAt <= cutoff);
  });
  const cap = bindingMaxRetained();
  while (state.bindings.length >= cap) {
    // Bindings are newest-first; drop the oldest inactive record.
    let idx = -1;
    for (let i = state.bindings.length - 1; i >= 0; i--)
      if (bindingStatusOf(state.bindings[i], now) !== 'active') { idx = i; break; }
    if (idx < 0) return false;
    state.bindings.splice(idx, 1);
  }
  return true;
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------
export interface MasterContext extends AgentUpdatesContext {
  getInstances: () => any[];
  // Phase 48: create a client workspace (trial creation in one step).
  createInstance?: (name: string, id: string, createdBy: string) => any | null;
  // Phase 49: trial-expiry notice delivery dependencies.
  trialNotices?: TrialNoticeDeps;
}

function allowedInstances(req: Request): string[] | 'all' {
  if (isMasterAdmin(req)) return 'all';
  return (req as any).auth?.instanceIds?.length ? (req as any).auth.instanceIds : ['default'];
}
function canAccessInstance(req: Request, instanceId: string): boolean {
  const allowed = allowedInstances(req);
  return allowed === 'all' || allowed.includes(instanceId);
}
function requireSuperAdmin(req: Request, res: Response): boolean {
  if (!isMasterAdmin(req)) {
    res.status(403).json({ error: 'Forbidden: master licensing is master-admin only (Gustavo creates clients and issues paid per-endpoint licenses). Client admins can view their own license/usage.' });
    return false;
  }
  return true;
}
function licenseView(l: LicenseRecord, includeToken = false) {
  const { token, trialNotices, ...rest } = l;
  // Phase 49: notice state is visible, recipient hashes are not.
  const notices = (trialNotices || []).map(
    ({ deliveredRecipientHashes, ...n }) => n);
  return includeToken
    ? { ...l, trialNotices: notices }
    : { ...rest, trialNotices: notices,
        tokenPreview: `${token.slice(0, 18)}…` };
}
function publicBaseUrl(req: Request): string {
  // PUBLIC_URL (legacy) / PUBLIC_BASE_URL win; otherwise the
  // forwarded-aware request origin -- never a raw Host header, so
  // links issued through a Cloudflare Tunnel carry the public
  // hostname (phase 25, server/proxy.ts).
  const env = (process.env.PUBLIC_URL || '').replace(/\/+$/, '');
  if (env) return env;
  return proxyPublicBaseUrl(req);
}

export function registerMasterRoutes(app: Express, ctx: MasterContext): void {
  trialNoticeDeps = ctx.trialNotices || null;
  // Warm the cache (binding-token sync verify, auto-isolate policy) and
  // persist generated signing keys so issued tokens survive restarts.
  store.load().then(() => store.save()).then(() => auditTrialExpiries()).catch((e) =>
    console.error('[Eyeofhorus] master licensing store init failed:', e));
  const trialSweep = setInterval(() => { auditTrialExpiries().catch(() => {}); }, 3600_000);
  if (typeof (trialSweep as any).unref === 'function') (trialSweep as any).unref();
  // --- Keys + offline validation ---
  app.get('/api/master/public-key', asyncRoute(async (_req, res) => {
    const state = await store.load();
    res.json({ algorithm: 'Ed25519', publicKeyPem: state.publicKeyPem,
      note: 'Verify license/binding tokens offline: signature over "eoh1.<kind>.<payload-base64url>".' });
  }));

  app.post('/api/master/licenses/validate', asyncRoute(async (req, res) => {
    const state = await store.load();
    const v = verifySignedToken(req.body?.token, state.publicKeyPem);
    if (!v.valid) { res.json({ valid: false, error: v.error, payload: v.payload || null }); return; }
    if (v.kind === 'lic') {
      const rec = state.licenses.find((l) => l.id === v.payload.licenseId);
      if (rec && !canAccessInstance(req, rec.instanceId)) {
        res.status(403).json({ error: 'Forbidden: no access to that client' }); return;
      }
      res.json({ valid: !!rec && !rec.revokedAt, kind: 'license', payload: v.payload,
        revoked: !!rec?.revokedAt, known: !!rec,
        usage: rec ? await usageForAsync(ctx.getAgents(), rec.instanceId) : null });
      return;
    }
    const rec = state.bindings.find((b) => b.jti === v.payload.jti);
    if (rec && !canAccessInstance(req, rec.instanceId)) {
      res.status(403).json({ error: 'Forbidden: no access to that client' }); return;
    }
    res.json({ valid: !!rec && !rec.revokedAt, kind: 'binding', payload: v.payload, revoked: !!rec?.revokedAt });
  }));

  // --- License CRUD (super-admin writes; scoped reads) ---
  app.get('/api/master/licenses', asyncRoute(async (req, res) => {
    const state = await store.load();
    const rows = await Promise.all(state.licenses
      .filter((l) => canAccessInstance(req, l.instanceId))
      .map(async (l) => ({ ...licenseView(l), kind: l.kind || 'paid',
        status: l.convertedAt ? 'converted' : l.revokedAt ? 'revoked'
        : l.expiresAt && Date.parse(l.expiresAt) <= Date.now()
          ? (l.kind === 'trial' ? 'trial_expired' : 'expired')
          : l.kind === 'trial' ? 'trial' : 'active',
        usage: await usageForAsync(ctx.getAgents(), l.instanceId) })));
    res.json({ licenses: rows, superAdmin: isMasterAdmin(req) });
  }));

  app.post('/api/master/licenses', asyncRoute(async (req, res) => {
    if (!requireSuperAdmin(req, res)) return;
    const instanceId = cleanStr(req.body?.instanceId, 100);
    if (!instanceId) { res.status(400).json({ error: 'instanceId (client) is required' }); return; }
    if (!ctx.getInstances().some((i) => i.id === instanceId)) {
      res.status(400).json({ error: `Unknown client/instance "${instanceId}". Create the client first (POST /api/instances).` });
      return;
    }
    const suiteId = (cleanStr(req.body?.suiteId, 30) || null) as SuiteId | null;
    if (suiteId && !suiteById(suiteId)) {
      res.status(400).json({ error: `suiteId must be one of: ${SUITE_CATALOG.map((s) => s.id).join(', ')}` });
      return;
    }
    const suite = suiteById(suiteId);
    const deviceLimit = Math.max(1, Math.min(100000,
      Number(req.body?.deviceLimit) || suite?.includedEndpoints || 10));
    const overagePolicy = req.body?.overagePolicy === 'allow_overage' ? 'allow_overage' : 'refuse';
    const overageRateUsd = Math.max(0, Number(req.body?.overageRateUsd) || suite?.overagePerEndpointUsd || 75);
    const termMonths = Math.min(60, Math.max(1, Number(req.body?.termMonths) || 12));
    const expiresAt = req.body?.expiresAt
      ? new Date(req.body.expiresAt).toISOString()
      : new Date(Date.now() + termMonths * 30.44 * 86400000).toISOString();
    const record = await store.mutate((s) => {
      const id = uid('lic');
      const payload = { v: 1, typ: 'license', kind: 'paid', licenseId: id, instanceId,
        clientName: cleanStr(req.body?.clientName, 200), suiteId, deviceLimit,
        overagePolicy, overageRateUsd, iat: nowIso(), exp: expiresAt };
      const rec: LicenseRecord = {
        id, kind: 'paid', instanceId, clientName: payload.clientName, suiteId, deviceLimit,
        overagePolicy, overageRateUsd, issuedAt: nowIso(), issuedBy: actorOf(req),
        expiresAt, revokedAt: null, revokedBy: null, revokeReason: '',
        token: signToken('lic', payload, s.privateKeyPem),
        history: [{ at: nowIso(), by: actorOf(req), action: 'issued',
          detail: `${suiteId || 'custom'} limit=${deviceLimit} policy=${overagePolicy} rate=$${overageRateUsd}` }],
      };
      s.licenses.unshift(rec);
      // Phase 48: issuing a paid license converts the client's trial
      // in place (same workspace/endpoints, trial marked converted).
      const priorTrial = s.licenses.find((l) => l.instanceId === instanceId &&
        l.kind === 'trial' && !l.convertedAt && !l.revokedAt);
      if (priorTrial) {
        priorTrial.convertedAt = nowIso(); priorTrial.convertedBy = actorOf(req);
        priorTrial.convertedToLicenseId = id;
        priorTrial.history.push({ at: nowIso(), by: actorOf(req), action: 'trial_converted',
          detail: `converted to paid license ${id} limit=${deviceLimit}` });
        s.audit.push({ at: nowIso(), by: actorOf(req), action: 'trial_converted',
          detail: `${priorTrial.id} (${instanceId}) -> paid ${id}` });
      }
      s.audit.push({ at: nowIso(), by: actorOf(req), action: 'license_issued',
        detail: `${id} -> ${instanceId} limit=${deviceLimit} policy=${overagePolicy}` });
      s.audit = s.audit.slice(-500);
      return rec;
    });
    res.status(201).json({ license: licenseView(record, true),
      usage: await usageForAsync(ctx.getAgents(), instanceId) });
  }));

  app.post('/api/master/licenses/:id/revoke', asyncRoute(async (req, res) => {
    if (!requireSuperAdmin(req, res)) return;
    const record = await store.mutate((s) => {
      const rec = s.licenses.find((l) => l.id === String(req.params.id));
      if (!rec) return null;
      rec.revokedAt = nowIso(); rec.revokedBy = actorOf(req);
      rec.revokeReason = cleanStr(req.body?.reason, 500);
      rec.history.push({ at: nowIso(), by: actorOf(req), action: 'revoked', detail: rec.revokeReason });
      s.audit.push({ at: nowIso(), by: actorOf(req), action: 'license_revoked', detail: `${rec.id} (${rec.instanceId})` });
      s.audit = s.audit.slice(-500);
      return rec;
    });
    if (!record) { res.status(404).json({ error: 'License not found' }); return; }
    res.json({ license: licenseView(record),
      note: 'License revoked: this client has no paid per-endpoint license, so new enrollment is refused (no free tier); already-enrolled agents keep reporting until removed.' });
  }));


  // --- Phase 48: 2-month free trial (master creates, then paid) ---
  // POST /api/master/trials {instanceId? | clientName, deviceLimit?,
  // suiteId?, startsAt?} -- creates the client workspace when
  // clientName is given and the workspace does not exist yet, then
  // issues the signed trial license: exactly 2 calendar months,
  // overage refused, $0. One trial per client ever.
  app.post('/api/master/trials', asyncRoute(async (req, res) => {
    if (!requireSuperAdmin(req, res)) return;
    const clientName = cleanStr(req.body?.clientName, 200);
    let instanceId = cleanStr(req.body?.instanceId, 100);
    if (!instanceId && clientName)
      instanceId = clientName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    if (!instanceId) { res.status(400).json({ error: 'instanceId or clientName (business name) is required' }); return; }
    if (instanceId === 'default') {
      res.status(400).json({ error: 'The master workspace cannot be put on a trial; trials are for client workspaces.' }); return;
    }
    if (!/^[a-z0-9][a-z0-9._-]{0,99}$/.test(instanceId)) {
      res.status(400).json({ error: 'instanceId must be lowercase alphanumeric/-/_/.' }); return;
    }
    const suiteId = (cleanStr(req.body?.suiteId, 30) || null) as SuiteId | null;
    if (suiteId && !suiteById(suiteId)) {
      res.status(400).json({ error: `suiteId must be one of: ${SUITE_CATALOG.map((x) => x.id).join(', ')}` }); return;
    }
    const suite = suiteById(suiteId);
    const deviceLimit = Math.max(1, Math.min(100000,
      Number(req.body?.deviceLimit) || suite?.includedEndpoints || 10));
    // startsAt: master-only backdating (e.g. trial agreed earlier);
    // audited. Future starts are refused -- a trial starts when issued.
    let startsAt = nowIso();
    if (req.body?.startsAt) {
      const parsed = new Date(req.body.startsAt);
      if (Number.isNaN(parsed.getTime())) { res.status(400).json({ error: 'startsAt must be an ISO date/time' }); return; }
      if (parsed.getTime() > Date.now() + 60000) { res.status(400).json({ error: 'startsAt cannot be in the future' }); return; }
      startsAt = parsed.toISOString();
    }
    const expiresAt = addCalendarMonthsUtc(startsAt, TRIAL_MONTHS);
    const state0 = await store.load();
    if (trialFor(state0, instanceId)) {
      res.status(409).json({ error: `Client "${instanceId}" already had its one free trial; re-trials are not allowed. Convert to a paid per-endpoint license, or use the master-only audited trial extension (max +${TRIAL_MAX_EXTENSION_MONTHS} calendar month total).`,
        trial: trialStatusOf(state0, instanceId) }); return;
    }
    const active = activeLicenseFor(state0, instanceId);
    if (active && active.kind !== 'trial') {
      res.status(409).json({ error: `Client "${instanceId}" already has an active paid license; a trial is not needed.` }); return;
    }
    let workspaceCreated = false;
    if (!ctx.getInstances().some((i) => i.id === instanceId)) {
      if (!clientName || !ctx.createInstance) {
        res.status(400).json({ error: `Unknown client/instance "${instanceId}". Pass clientName to create the trial workspace, or create the client first (POST /api/instances).` }); return;
      }
      const created = ctx.createInstance(clientName, instanceId, actorOf(req));
      if (!created) { res.status(409).json({ error: `Workspace "${instanceId}" could not be created (id may already exist).` }); return; }
      workspaceCreated = true;
    }
    const record = await store.mutate((st) => {
      // Re-check inside the mutation: one trial ever, even raced.
      if (trialFor(st, instanceId)) return null;
      const id = uid('lic');
      const payload = { v: 1, typ: 'license', kind: 'trial', licenseId: id, instanceId,
        clientName: clientName || instanceId, suiteId, deviceLimit,
        overagePolicy: 'refuse', overageRateUsd: 0, trialMonths: TRIAL_MONTHS,
        iat: startsAt, exp: expiresAt };
      const rec: LicenseRecord = {
        id, kind: 'trial', instanceId, clientName: payload.clientName, suiteId,
        deviceLimit, overagePolicy: 'refuse', overageRateUsd: 0,
        issuedAt: nowIso(), issuedBy: actorOf(req), expiresAt,
        trialStartedAt: startsAt, trialExtensionMonths: 0,
        convertedAt: null, convertedBy: null, convertedToLicenseId: null,
        expiryAuditedAt: null, revokedAt: null, revokedBy: null, revokeReason: '',
        token: signToken('lic', payload, st.privateKeyPem),
        history: [{ at: nowIso(), by: actorOf(req), action: 'trial_created',
          detail: `${TRIAL_MONTHS} calendar months ${startsAt} -> ${expiresAt}, limit=${deviceLimit} endpoints, overage refused, $0${workspaceCreated ? ', workspace created' : ''}` }],
      };
      st.licenses.unshift(rec);
      st.audit.push({ at: nowIso(), by: actorOf(req), action: 'trial_created',
        detail: `${id} -> ${instanceId} limit=${deviceLimit} ${startsAt} -> ${expiresAt}` });
      st.audit = st.audit.slice(-500);
      return rec;
    });
    if (!record) { res.status(409).json({ error: 'Client already had its one free trial.' }); return; }
    await auditTrialExpiries().catch(() => {});
    res.status(201).json({ license: licenseView(record, true), workspaceCreated,
      trial: trialStatusOf(await store.load(), instanceId),
      usage: await usageForAsync(ctx.getAgents(), instanceId),
      note: `Free trial for ${TRIAL_MONTHS} calendar months: ${startsAt.slice(0, 10)} to ${expiresAt.slice(0, 10)}, ${deviceLimit} endpoint(s), $0. At expiry the service stops unless converted to paid; data is preserved.` });
  }));

  // Trial status for one client (master or that client).
  app.get('/api/master/clients/:instanceId/trial', asyncRoute(async (req, res) => {
    const instanceId = String(req.params.instanceId);
    if (!canAccessInstance(req, instanceId)) {
      res.status(403).json({ error: 'Forbidden: no access to that client' }); return;
    }
    await auditTrialExpiries().catch(() => {});
    const state = await store.load();
    res.json({ instanceId, trial: trialStatusOf(state, instanceId),
      usage: await usageForAsync(ctx.getAgents(), instanceId) });
  }));

  // Convert a trial to paid in place: same workspace, same
  // endpoints/agents, paid per-endpoint license issued, trial
  // marked converted. Works during the trial or after expiry.
  app.post('/api/master/trials/:id/convert', asyncRoute(async (req, res) => {
    if (!requireSuperAdmin(req, res)) return;
    const state0 = await store.load();
    const trial = state0.licenses.find((l) => l.id === String(req.params.id) && l.kind === 'trial');
    if (!trial) { res.status(404).json({ error: 'Trial not found' }); return; }
    if (trial.convertedAt) { res.status(409).json({ error: 'Trial already converted to paid.', trial: trialStatusOf(state0, trial.instanceId) }); return; }
    if (trial.revokedAt) { res.status(409).json({ error: 'Trial was revoked; issue a paid license instead.' }); return; }
    const suiteId = (cleanStr(req.body?.suiteId, 30) || trial.suiteId || null) as SuiteId | null;
    if (suiteId && !suiteById(suiteId)) {
      res.status(400).json({ error: `suiteId must be one of: ${SUITE_CATALOG.map((x) => x.id).join(', ')}` }); return;
    }
    const suite = suiteById(suiteId);
    const deviceLimit = Math.max(1, Math.min(100000,
      Number(req.body?.deviceLimit) || trial.deviceLimit));
    const overagePolicy = req.body?.overagePolicy === 'allow_overage' ? 'allow_overage' : 'refuse';
    const overageRateUsd = Math.max(0, Number(req.body?.overageRateUsd) || suite?.overagePerEndpointUsd || 75);
    const termMonths = Math.min(60, Math.max(1, Number(req.body?.termMonths) || 12));
    const expiresAt = req.body?.expiresAt
      ? new Date(req.body.expiresAt).toISOString()
      : addCalendarMonthsUtc(nowIso(), termMonths);
    const paid = await store.mutate((st) => {
      const t = st.licenses.find((l) => l.id === trial.id);
      if (!t || t.convertedAt || t.revokedAt) return null;
      const id = uid('lic');
      const payload = { v: 1, typ: 'license', kind: 'paid', licenseId: id,
        instanceId: t.instanceId, clientName: t.clientName, suiteId, deviceLimit,
        overagePolicy, overageRateUsd, convertedFromTrialId: t.id,
        iat: nowIso(), exp: expiresAt };
      const rec: LicenseRecord = {
        id, kind: 'paid', instanceId: t.instanceId, clientName: t.clientName,
        suiteId, deviceLimit, overagePolicy, overageRateUsd,
        issuedAt: nowIso(), issuedBy: actorOf(req), expiresAt,
        revokedAt: null, revokedBy: null, revokeReason: '',
        token: signToken('lic', payload, st.privateKeyPem),
        history: [{ at: nowIso(), by: actorOf(req), action: 'issued',
          detail: `converted from trial ${t.id}; limit=${deviceLimit} policy=${overagePolicy} rate=$${overageRateUsd}` }],
      };
      st.licenses.unshift(rec);
      t.convertedAt = nowIso(); t.convertedBy = actorOf(req);
      t.convertedToLicenseId = id;
      t.history.push({ at: nowIso(), by: actorOf(req), action: 'trial_converted',
        detail: `converted to paid license ${id} limit=${deviceLimit}; workspace/endpoints preserved` });
      st.audit.push({ at: nowIso(), by: actorOf(req), action: 'trial_converted',
        detail: `${t.id} (${t.instanceId}) -> paid ${id} limit=${deviceLimit}` });
      st.audit = st.audit.slice(-500);
      return rec;
    });
    if (!paid) { res.status(409).json({ error: 'Trial already converted or revoked.' }); return; }
    // Endpoints stay enrolled; point them at the paid license.
    for (const a of ctx.getAgents() || [])
      if ((a.instanceId || 'default') === paid.instanceId) a.licenseId = paid.id;
    res.status(201).json({ license: licenseView(paid, true),
      trial: trialStatusOf(await store.load(), paid.instanceId),
      usage: await usageForAsync(ctx.getAgents(), paid.instanceId),
      note: 'Trial converted to paid in place: same workspace, endpoints and data; service continues/resumes under the paid per-endpoint license.' });
  }));

  // Master-only explicit trial extension, audited, capped at
  // +1 calendar month total so a trial cannot run indefinitely.
  app.post('/api/master/trials/:id/extend', asyncRoute(async (req, res) => {
    if (!requireSuperAdmin(req, res)) return;
    const reason = cleanStr(req.body?.reason, 500);
    if (!reason) { res.status(400).json({ error: 'reason is required for a trial extension (audited)' }); return; }
    const months = Math.max(1, Math.min(TRIAL_MAX_EXTENSION_MONTHS,
      Math.floor(Number(req.body?.months) || 1)));
    const result = await store.mutate((st) => {
      const t = st.licenses.find((l) => l.id === String(req.params.id) && l.kind === 'trial');
      if (!t) return { error: 'Trial not found', status: 404 } as const;
      if (t.convertedAt) return { error: 'Trial already converted to paid; no extension needed.', status: 409 } as const;
      if (t.revokedAt) return { error: 'Trial was revoked; it cannot be extended.', status: 409 } as const;
      const used = t.trialExtensionMonths || 0;
      if (used + months > TRIAL_MAX_EXTENSION_MONTHS)
        return { error: `Trial extension cap reached: max +${TRIAL_MAX_EXTENSION_MONTHS} calendar month total (${used} already used). Convert to paid instead.`, status: 409 } as const;
      const from = t.expiresAt && Date.parse(t.expiresAt) > Date.now() ? t.expiresAt : nowIso();
      t.expiresAt = addCalendarMonthsUtc(from, months);
      t.trialExtensionMonths = used + months;
      t.expiryAuditedAt = null;
      // Re-sign so the offline token carries the new expiry.
      t.token = signToken('lic', { v: 1, typ: 'license', kind: 'trial',
        licenseId: t.id, instanceId: t.instanceId, clientName: t.clientName,
        suiteId: t.suiteId, deviceLimit: t.deviceLimit,
        overagePolicy: 'refuse', overageRateUsd: 0, trialMonths: TRIAL_MONTHS,
        extensionMonths: t.trialExtensionMonths,
        iat: t.trialStartedAt || t.issuedAt, exp: t.expiresAt }, st.privateKeyPem);
      t.history.push({ at: nowIso(), by: actorOf(req), action: 'trial_extended',
        detail: `+${months} calendar month(s) to ${t.expiresAt}; reason: ${reason}` });
      st.audit.push({ at: nowIso(), by: actorOf(req), action: 'trial_extended',
        detail: `${t.id} (${t.instanceId}) +${months}mo to ${t.expiresAt}; reason: ${reason}` });
      st.audit = st.audit.slice(-500);
      return { record: t } as const;
    });
    if ('error' in result) { res.status(result.status).json({ error: result.error }); return; }
    // Phase 49: new expiry date re-arms notice thresholds.
    await auditTrialExpiries().catch(() => {});
    res.json({ license: licenseView(result.record, true),
      trial: trialStatusOf(await store.load(), result.record.instanceId),
      usage: await usageForAsync(ctx.getAgents(), result.record.instanceId) });
  }));

  // Usage checks/reporting: super-admin sees every client; client admin own.
  app.get('/api/master/usage', asyncRoute(async (req, res) => {
    const instances = ctx.getInstances()
      .filter((i) => canAccessInstance(req, i.id));
    res.json({
      generatedAt: nowIso(), superAdmin: isMasterAdmin(req),
      unlicensedLimit: UNLICENSED_DEVICE_LIMIT,
      clients: await Promise.all(instances.map(async (i) =>
        ({ clientName: i.name, ...await usageForAsync(ctx.getAgents(), i.id) }))),
    });
  }));
  // Current-instance license/cap state for the console UI (count vs
  // limit + honest license/integrity state, scoped to the caller).
  app.get('/api/master/license-status', asyncRoute(async (req, res) => {
    const requested = String((req as any).instanceId || 'default');
    const instanceId = requested === 'all'
      ? ((req as any).allowedInstances?.[0] ||
         (req as any).auth?.instanceIds?.[0] || 'default')
      : requested;
    if (!canAccessInstance(req, instanceId)) {
      res.status(403).json({ error: 'Forbidden: no access to that client' }); return;
    }
    res.json(await usageForAsync(ctx.getAgents(), instanceId));
  }));
  app.get('/api/master/clients/:instanceId/usage', asyncRoute(async (req, res) => {
    if (!canAccessInstance(req, String(req.params.instanceId))) {
      res.status(403).json({ error: 'Forbidden: no access to that client' }); return;
    }
    res.json(await usageForAsync(ctx.getAgents(), String(req.params.instanceId)));
  }));

  // --- Client-bound agent distribution ---
  app.post('/api/master/clients/:instanceId/agent-download', asyncRoute(async (req, res) => {
    const instanceId = String(req.params.instanceId);
    if (!canAccessInstance(req, instanceId)) {
      res.status(403).json({ error: 'Forbidden: no access to that client' }); return;
    }
    if (!ctx.getInstances().some((i) => i.id === instanceId)) {
      res.status(404).json({ error: 'Unknown client/instance' }); return;
    }
    const state0 = await store.load();
    const license = activeLicenseFor(state0, instanceId);
    const trial = trialStatusOf(state0, instanceId);
    if (!license && trial.status === 'expired') {
      res.status(403).json({ error: `${trial.message} Agent downloads are blocked until conversion.`, trial }); return;
    }
    let ttlDays = Math.min(90, Math.max(1, Number(req.body?.ttlDays) || 30));
    if (license?.kind === 'trial' && license.expiresAt)
      ttlDays = Math.max(1, Math.min(ttlDays,
        Math.ceil((Date.parse(license.expiresAt) - Date.now()) / 86400000)));
    // Phase 50 readiness: minting pre-license is intentional staging
    // (installer prepared before the master issues trial/paid), so
    // minting is not refused -- the response says plainly whether
    // enrollment will actually be admitted right now.
    const usage = await usageForAsync(ctx.getAgents(), instanceId);
    const readiness = {
      licenseStatus: usage.licenseStatus,
      licensed: usage.licensed,
      devices: { enrolled: usage.devices.enrolled, limit: usage.devices.limit,
        remaining: usage.devices.remaining, atLimit: usage.devices.atLimit },
      overagePolicy: usage.overagePolicy,
      warning: !license
        ? 'No active trial or paid per-endpoint license for this workspace yet: the installer will enroll only after the master admin issues a trial/paid license; there is no free tier.'
        : usage.devices.atLimit && usage.overagePolicy === 'refuse'
        ? `Endpoint limit reached (${usage.devices.enrolled}/${usage.devices.limit} enrolled, overage policy: refuse): this installer cannot enroll a new device until the master admin raises the paid/trial endpoint count or a device is removed.`
        : null,
    };
    const binding = await store.mutate((s) => {
      // Phase 50 bounds, checked inside the mutation so concurrent
      // mints cannot race past them. Active tokens are never evicted.
      if (!pruneBindingsForMint(s))
        return { error: `Binding token storage is full (${bindingMaxRetained()} retained, all active). Revoke a binding token or wait for one to expire, then mint again.`, status: 429 } as const;
      const activeCount = s.bindings.filter((b) =>
        b.instanceId === instanceId && bindingStatusOf(b) === 'active').length;
      if (activeCount >= bindingMaxActivePerInstance())
        return { error: `This workspace already has ${activeCount} active agent binding token(s) (limit ${bindingMaxActivePerInstance()}). Revoke one (GET /api/master/clients/${instanceId}/bindings, then POST /api/master/bindings/:jti/revoke) or wait for one to expire before minting another. Existing tokens keep working.`, status: 429 } as const;
      const jti = uid('bind');
      const expiresAt = new Date(Date.now() + ttlDays * 86400000).toISOString();
      const payload = { v: 1, typ: 'agent-bind', jti, instanceId,
        licenseId: license?.id || null, iat: nowIso(), exp: expiresAt };
      const rec: BindingRecord = { jti, instanceId, licenseId: license?.id || null,
        createdAt: nowIso(), createdBy: actorOf(req), expiresAt, revokedAt: null,
        revokedBy: null, label: cleanStr(req.body?.label, 200) };
      s.bindings.unshift(rec);
      s.audit.push({ at: nowIso(), by: actorOf(req), action: 'binding_issued',
        detail: `${jti} -> ${instanceId} ttl=${ttlDays}d` });
      s.audit = s.audit.slice(-500);
      return { rec, token: signToken('bind', payload, s.privateKeyPem) } as const;
    });
    if ('error' in binding) {
      res.status(binding.status).json({ error: binding.error, readiness }); return;
    }
    const base = publicBaseUrl(req);
    const dl = (osName: string) =>
      `${base}/api/master/agent-download/${osName}?token=${encodeURIComponent(binding.token)}`;
    res.status(201).json({
      instanceId, licenseId: license?.id || null,
      licenseStatus: licenseStatusOf(state0, instanceId),
      trial,
      readiness,
      warning: readiness.warning,
      binding: bindingView(binding.rec),
      bindingToken: binding.token, expiresAt: binding.rec.expiresAt,
      downloads: { linux: dl('linux'), macos: dl('macos'), windows: dl('windows') },
      oneLine: {
        linux: `curl -fsSL "${dl('linux')}" | sudo bash`,
        macos: `curl -fsSL "${dl('macos')}" | sudo bash`,
        windows: `irm "${dl('windows')}" | iex`,
      },
      note: 'Installer is pre-bound to this client + license; the host auto-enrolls into the right tenant. Treat the token like a credential until it expires; list/revoke it via GET /api/master/clients/:instanceId/bindings and POST /api/master/bindings/:jti/revoke.',
    });
  }));

  // Phase 50: list a workspace's binding tokens (metadata only --
  // the signed token is never stored, so it cannot leak here).
  // Master sees any workspace; a client admin only their own.
  app.get('/api/master/clients/:instanceId/bindings', asyncRoute(async (req, res) => {
    if (!isAdmin(req)) {
      res.status(403).json({ error: 'Forbidden: binding tokens are managed by workspace admins' }); return;
    }
    const instanceId = String(req.params.instanceId);
    if (!canAccessInstance(req, instanceId)) {
      res.status(403).json({ error: 'Forbidden: no access to that client' }); return;
    }
    if (!ctx.getInstances().some((i) => i.id === instanceId)) {
      res.status(404).json({ error: 'Unknown client/instance' }); return;
    }
    const state = await store.load();
    const mine = state.bindings.filter((b) => b.instanceId === instanceId);
    const counts = { active: 0, expired: 0, revoked: 0 };
    for (const b of mine) counts[bindingStatusOf(b)]++;
    res.json({ instanceId, bindings: mine.slice(0, BINDING_LIST_LIMIT).map(bindingView),
      total: mine.length, counts,
      limits: { maxActivePerInstance: bindingMaxActivePerInstance(),
        maxRetained: bindingMaxRetained(), listLimit: BINDING_LIST_LIMIT },
      note: 'Metadata only: binding tokens are shown once at mint time and never stored. Revoke with POST /api/master/bindings/:jti/revoke.' });
  }));

  // Phase 50: revoke is scoped, not master-only -- a client admin
  // can kill a leaked token in their own workspace immediately.
  // Unknown and other-tenant tokens answer the identical 404, so
  // existence across tenants is never leaked. Audited once.
  app.post('/api/master/bindings/:jti/revoke', asyncRoute(async (req, res) => {
    if (!isAdmin(req)) {
      res.status(403).json({ error: 'Forbidden: binding tokens are managed by workspace admins' }); return;
    }
    const jti = String(req.params.jti);
    const result = await store.mutate((s) => {
      const b = s.bindings.find((x) => x.jti === jti);
      if (!b || !canAccessInstance(req, b.instanceId)) return null;
      if (b.revokedAt) return { rec: b, alreadyRevoked: true };
      b.revokedAt = nowIso();
      b.revokedBy = actorOf(req);
      s.audit.push({ at: nowIso(), by: actorOf(req), action: 'binding_revoked',
        detail: `${b.jti} (${b.instanceId})` });
      s.audit = s.audit.slice(-500);
      return { rec: b, alreadyRevoked: false };
    });
    if (!result) { res.status(404).json({ error: 'Binding not found' }); return; }
    res.json({ revoked: result.rec.jti, instanceId: result.rec.instanceId,
      alreadyRevoked: result.alreadyRevoked, binding: bindingView(result.rec),
      note: 'Binding token revoked: its download links and enrollment credential no longer work. Already-enrolled devices keep working.' });
  }));

  // Direct download: token-authenticated (exempted in server.ts middleware;
  // the signed binding token IS the credential). Serves a small wrapper
  // that runs the real installer with tenant/license binding embedded.
  app.get('/api/master/agent-download/:os', asyncRoute(async (req, res) => {
    const osName = String(req.params.os || '').toLowerCase();
    if (!['linux', 'macos', 'windows'].includes(osName)) {
      res.status(400).json({ error: 'os must be linux, macos, or windows' }); return;
    }
    const token = String(req.query.token || '');
    const bound = verifyBindingTokenSync(token);
    if (!bound) { res.status(401).json({ error: 'Invalid, expired, or revoked agent binding token' }); return; }
    const base = publicBaseUrl(req);
    // Self-signed console: wrapper downloads verify the cert pin and
    // the agent inherits it (phase 23). Null over HTTP / CA cert.
    const pin = base.startsWith('https://') ? agentTlsPin() : null;
    const pinHex = (pin?.fingerprint256 || '').replace(/:/g, '');
    if (osName === 'windows') {
      res.setHeader('Content-Type', 'text/plain');
      res.setHeader('Content-Disposition', 'attachment; filename="eyeofhorus-agent-install.ps1"');
      res.send([
        '# Eyeofhorus agent installer (pre-bound to your client + license).',
        '# Auto-enrolls this host into the right tenant. Run as Administrator.',
        `$env:EOH_SERVER = "${base}"`,
        `$env:EOH_KEY = "${token}"`,
        `$env:EOH_INSTANCE_ID = "${bound.instanceId}"`,
        `$env:EOH_LICENSE_ID = "${bound.licenseId || ''}"`,
        ...(pin ? [
          `$env:EOH_TLS_PIN = "${pin.pinSha256}"`,
          `$script:EohTlsFingerprint = "${pinHex}"`,
          '[Net.ServicePointManager]::ServerCertificateValidationCallback = { param($s, $c, $ch, $e) (([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData))) -replace \'-\', \'\') -eq $script:EohTlsFingerprint }',
          '[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12',
        ] : []),
        `$tmp = Join-Path $env:TEMP "eoh-agent-installer.ps1"`,
        `Invoke-WebRequest -Uri "${base}/api/agent-installer.ps1" -Headers @{ "x-agent-key" = "${token}" } -OutFile $tmp`,
        `& $tmp -Server "${base}" -RegistrationKey "${token}"${pin ? ` -TlsPin "${pin.pinSha256}"` : ''}`,
        '',
      ].join('\r\n'));
      return;
    }
    res.setHeader('Content-Type', 'text/x-shellscript');
    res.setHeader('Content-Disposition', 'attachment; filename="eyeofhorus-agent-install.sh"');
    res.send([
      '#!/usr/bin/env bash',
      '# Eyeofhorus agent installer (pre-bound to your client + license).',
      '# Auto-enrolls this host into the right tenant.',
      'set -e',
      `export EOH_SERVER="${base}"`,
      `export EOH_KEY="${token}"`,
      `export EOH_INSTANCE_ID="${bound.instanceId}"`,
      `export EOH_LICENSE_ID="${bound.licenseId || ''}"`,
      ...(pin ? [`export EOH_TLS_PIN="${pin.pinSha256}"`] : []),
      // -k disables CA verification only; --pinnedpubkey still checks
      // the console cert public key before the key header is trusted.
      `curl -fsSL${pin ? ` -k --pinnedpubkey "sha256//${pin.pinSha256}"` : ''} -H "x-agent-key: ${token}" "${base}/api/agent-installer.sh" | bash`,
      '',
    ].join('\n'));
  }));

  // --- Auto-isolate policy ---
  app.get('/api/master/auto-isolate-policy', asyncRoute(async (req, res) => {
    if (!requireSuperAdmin(req, res)) return;
    const state = await store.load();
    res.json({ policy: state.autoIsolate,
      note: 'On a qualifying critical detection the agent is sent the isolate command automatically; the trigger is audited as an alert + case, and release is from the console (Agents > release isolation).' });
  }));
  app.put('/api/master/auto-isolate-policy', asyncRoute(async (req, res) => {
    if (!requireSuperAdmin(req, res)) return;
    const policy = await store.mutate((s) => {
      if (req.body?.enabled !== undefined) s.autoIsolate.enabled = !!req.body.enabled;
      if (req.body?.minSeverity === 'critical' || req.body?.minSeverity === 'high')
        s.autoIsolate.minSeverity = req.body.minSeverity;
      s.autoIsolate.updatedAt = nowIso();
      s.autoIsolate.updatedBy = actorOf(req);
      s.audit.push({ at: nowIso(), by: actorOf(req), action: 'auto_isolate_policy',
        detail: `enabled=${s.autoIsolate.enabled} minSeverity=${s.autoIsolate.minSeverity}` });
      s.audit = s.audit.slice(-500);
      return s.autoIsolate;
    });
    res.json({ policy });
  }));

  // --- Agent health dashboard API (scoped) ---
  app.get('/api/master/agent-health', asyncRoute(async (req, res) => {
    const cfg = await getUpdateConfig();
    const target = cfg.rollbackVersion || cfg.targetVersion;
    const rows = (ctx.getAgents() || [])
      .filter((a) => canAccessInstance(req, a.instanceId || 'default'))
      .map((a) => computeAgentHealth(a, target));
    const bands = { healthy: 0, degraded: 0, critical: 0 };
    for (const r of rows) bands[r.band as keyof typeof bands]++;
    res.json({
      generatedAt: nowIso(), targetVersion: target,
      summary: { total: rows.length, online: rows.filter((r) => r.online).length,
        isolated: rows.filter((r) => r.isolated).length,
        signatureStale: rows.filter((r) => r.signatureStale).length, bands,
        averageScore: rows.length
          ? Math.round(rows.reduce((n, r) => n + r.healthScore, 0) / rows.length) : null },
      agents: rows,
    });
  }));
  app.get('/api/master/agent-health/:id', asyncRoute(async (req, res) => {
    const agent = (ctx.getAgents() || []).find((a) => a.id === String(req.params.id) || a.name === String(req.params.id));
    if (!agent) { res.status(404).json({ error: 'Agent not found' }); return; }
    if (!canAccessInstance(req, agent.instanceId || 'default')) {
      res.status(403).json({ error: 'Forbidden: no access to that client' }); return;
    }
    const cfg = await getUpdateConfig();
    res.json(computeAgentHealth(agent, cfg.rollbackVersion || cfg.targetVersion));
  }));

  app.get('/api/master/audit', asyncRoute(async (req, res) => {
    if (!requireSuperAdmin(req, res)) return;
    const state = await store.load();
    res.json({ audit: state.audit.slice(-200).reverse() });
  }));

  registerAgentUpdateRoutes(app, ctx);
}
