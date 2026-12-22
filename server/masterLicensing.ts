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
// Phase 14 hard cap (Gustavo, 2026-12-20): WITHOUT a valid signed
// license an instance is capped at UNLICENSED_DEVICE_LIMIT (15)
// endpoints/devices total (enrolled agents + MDM devices). The 16th
// enrollment is refused with a clear message; existing devices keep
// working. Expired/revoked licenses fall back to the same 15 cap
// instead of bricking enrollment entirely. Only an Ed25519-signed
// license issued here raises the limit -- the admin-editable suite
// assignment (server/suites.ts PUT /api/suites/license) and any plain
// config/env value deliberately do NOT affect the cap, and a bundle
// that fails its integrity check (server/integrity.ts) is treated as
// unlicensed. The cap constant lives in the minified, watermarked
// bundle; there is no editable config file for it.
//
// Agent distribution: per-client signed binding tokens. The console
// mints a download (direct per-OS file or one-line script) with the
// tenant + license binding embedded; installing auto-enrolls the host
// into the right client, and the binding token doubles as the
// enrollment credential for the installer/bundle routes.
import crypto from 'crypto';
import { publicBaseUrl as proxyPublicBaseUrl } from './proxy';
import type { Express, Request, Response } from 'express';
import { KvStore, actorOf, asyncRoute, cleanStr, isAdmin, nowIso, uid } from './suitesStore';
import { SUITE_CATALOG, suiteById, type SuiteId } from './suites';
import {
  registerAgentUpdateRoutes, getUpdateConfig, compareVersions, type AgentUpdatesContext,
} from './agentUpdates';
import { verifyBundleIntegrity } from './integrity';
import { agentTlsPin } from './tls';

/** Hard cap for any instance without a valid signed license. */
export const UNLICENSED_DEVICE_LIMIT = 15;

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
interface BindingRecord {
  jti: string;
  instanceId: string;
  licenseId: string | null;
  createdAt: string;
  createdBy: string;
  expiresAt: string;
  revokedAt: string | null;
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
    .filter((l) => l.instanceId === instanceId && !l.revokedAt &&
      (!l.expiresAt || Date.parse(l.expiresAt) > now))
    .sort((a, b) => Date.parse(b.issuedAt) - Date.parse(a.issuedAt))[0] || null;
}

export function licenseStatusOf(state: MasterState, instanceId: string):
  'unconfigured' | 'active' | 'expired' | 'revoked' {
  if (activeLicenseFor(state, instanceId)) return 'active';
  const mine = state.licenses.filter((l) => l.instanceId === instanceId);
  if (!mine.length) return 'unconfigured';
  const latest = mine.sort((a, b) => Date.parse(b.issuedAt) - Date.parse(a.issuedAt))[0];
  return latest.revokedAt ? 'revoked' : 'expired';
}

/**
 * Effective device limit for an instance, from the SIGNED license only.
 * No valid license (unconfigured/expired/revoked) or a tampered bundle
 * => the 15-device hard cap. Suite assignment/config never raises this.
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
      remaining: Math.max(0, limit - enrolled), overage,
      atLimit: enrolled >= limit },
    overagePolicy: license?.overagePolicy || 'refuse',
    monthly: {
      baseUsd: suite ? suite.monthlyPriceUsd : 0,
      overageRateUsd: rate,
      overageUsd: overage * rate,
      totalUsd: (suite ? suite.monthlyPriceUsd : 0) + overage * rate,
      currency: 'USD' as const,
    },
    generatedAt: nowIso(),
  };
}

export async function usageForAsync(agents: any[], instanceId: string) {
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
 * policy. Unlicensed/expired/revoked/tampered: hard cap of 15 total
 * devices (agents + MDM), 16th refused, existing devices unaffected.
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
  const error = license
    ? `Device limit reached for this client: license allows ${license.deviceLimit} device(s) and ${counted} are enrolled. Enrollment refused (overage policy: refuse). Raise the limit or switch the license to allow_overage in the master console. Existing devices keep working.`
    : usage.licenseStatus === 'tampered'
      ? `Device limit reached: this Eyeofhorus bundle failed its integrity check, so it is treated as unlicensed and capped at ${UNLICENSED_DEVICE_LIMIT} devices (${counted} enrolled). New enrollment refused; existing devices keep working. Install a genuine, unmodified bundle and a valid signed license to raise the limit.`
      : `Device limit reached: without a valid signed license this instance is limited to ${UNLICENSED_DEVICE_LIMIT} endpoints/devices and ${counted} are already enrolled (license status: ${usage.licenseStatus}). The next enrollment is refused; existing devices keep working. Issue/activate a signed license in the master console to raise the limit.`;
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
// Routes
// ---------------------------------------------------------------------------
export interface MasterContext extends AgentUpdatesContext {
  getInstances: () => any[];
}

function allowedInstances(req: Request): string[] | 'all' {
  if (isAdmin(req)) return 'all';
  return (req as any).auth?.instanceIds?.length ? (req as any).auth.instanceIds : ['default'];
}
function canAccessInstance(req: Request, instanceId: string): boolean {
  const allowed = allowedInstances(req);
  return allowed === 'all' || allowed.includes(instanceId);
}
function requireSuperAdmin(req: Request, res: Response): boolean {
  if (!isAdmin(req)) {
    res.status(403).json({ error: 'Forbidden: master licensing is super-admin only (Gustavo\'s main instance). Client admins can view their own license/usage.' });
    return false;
  }
  return true;
}
function licenseView(l: LicenseRecord, includeToken = false) {
  const { token, ...rest } = l;
  return includeToken ? l : { ...rest, tokenPreview: `${token.slice(0, 18)}…` };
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
  // Warm the cache (binding-token sync verify, auto-isolate policy) and
  // persist generated signing keys so issued tokens survive restarts.
  store.load().then(() => store.save()).catch((e) =>
    console.error('[Eyeofhorus] master licensing store init failed:', e));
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
      .map(async (l) => ({ ...licenseView(l), status: l.revokedAt ? 'revoked'
        : l.expiresAt && Date.parse(l.expiresAt) <= Date.now() ? 'expired' : 'active',
        usage: await usageForAsync(ctx.getAgents(), l.instanceId) })));
    res.json({ licenses: rows, superAdmin: isAdmin(req) });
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
      const payload = { v: 1, typ: 'license', licenseId: id, instanceId,
        clientName: cleanStr(req.body?.clientName, 200), suiteId, deviceLimit,
        overagePolicy, overageRateUsd, iat: nowIso(), exp: expiresAt };
      const rec: LicenseRecord = {
        id, instanceId, clientName: payload.clientName, suiteId, deviceLimit,
        overagePolicy, overageRateUsd, issuedAt: nowIso(), issuedBy: actorOf(req),
        expiresAt, revokedAt: null, revokedBy: null, revokeReason: '',
        token: signToken('lic', payload, s.privateKeyPem),
        history: [{ at: nowIso(), by: actorOf(req), action: 'issued',
          detail: `${suiteId || 'custom'} limit=${deviceLimit} policy=${overagePolicy} rate=$${overageRateUsd}` }],
      };
      s.licenses.unshift(rec);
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
      note: `License revoked: this client falls back to the unlicensed ${UNLICENSED_DEVICE_LIMIT}-device hard cap for new enrollments; already-enrolled agents keep reporting until removed.` });
  }));

  // Usage checks/reporting: super-admin sees every client; client admin own.
  app.get('/api/master/usage', asyncRoute(async (req, res) => {
    const instances = ctx.getInstances()
      .filter((i) => canAccessInstance(req, i.id));
    res.json({
      generatedAt: nowIso(), superAdmin: isAdmin(req),
      unlicensedLimit: UNLICENSED_DEVICE_LIMIT,
      clients: await Promise.all(instances.map(async (i) =>
        ({ clientName: i.name, ...await usageForAsync(ctx.getAgents(), i.id) }))),
    });
  }));
  // Current-instance license/cap state for the console UI (count vs
  // limit + honest license/integrity state, scoped to the caller).
  app.get('/api/master/license-status', asyncRoute(async (req, res) => {
    const requested = String((req as any).instanceId || 'default');
    const instanceId = requested === 'all' ? 'default' : requested;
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
    const ttlDays = Math.min(90, Math.max(1, Number(req.body?.ttlDays) || 30));
    const binding = await store.mutate((s) => {
      const jti = uid('bind');
      const expiresAt = new Date(Date.now() + ttlDays * 86400000).toISOString();
      const payload = { v: 1, typ: 'agent-bind', jti, instanceId,
        licenseId: license?.id || null, iat: nowIso(), exp: expiresAt };
      const rec: BindingRecord = { jti, instanceId, licenseId: license?.id || null,
        createdAt: nowIso(), createdBy: actorOf(req), expiresAt, revokedAt: null,
        label: cleanStr(req.body?.label, 200) };
      s.bindings.unshift(rec);
      s.audit.push({ at: nowIso(), by: actorOf(req), action: 'binding_issued',
        detail: `${jti} -> ${instanceId} ttl=${ttlDays}d` });
      s.audit = s.audit.slice(-500);
      return { rec, token: signToken('bind', payload, s.privateKeyPem) };
    });
    const base = publicBaseUrl(req);
    const dl = (osName: string) => `${base}/api/master/agent-download/${osName}?token=${binding.token}`;
    res.status(201).json({
      instanceId, licenseId: license?.id || null,
      licenseStatus: licenseStatusOf(state0, instanceId),
      bindingToken: binding.token, expiresAt: binding.rec.expiresAt,
      downloads: { linux: dl('linux'), macos: dl('macos'), windows: dl('windows') },
      oneLine: {
        linux: `curl -fsSL "${dl('linux')}" | sudo bash`,
        macos: `curl -fsSL "${dl('macos')}" | sudo bash`,
        windows: `irm "${dl('windows')}" | iex`,
      },
      note: 'Installer is pre-bound to this client + license; the host auto-enrolls into the right tenant. Treat the token like a credential until it expires.',
    });
  }));

  app.post('/api/master/bindings/:jti/revoke', asyncRoute(async (req, res) => {
    if (!requireSuperAdmin(req, res)) return;
    const rec = await store.mutate((s) => {
      const b = s.bindings.find((x) => x.jti === String(req.params.jti));
      if (b) b.revokedAt = nowIso();
      return b || null;
    });
    if (!rec) { res.status(404).json({ error: 'Binding not found' }); return; }
    res.json({ revoked: rec.jti });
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
  app.get('/api/master/auto-isolate-policy', asyncRoute(async (_req, res) => {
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
