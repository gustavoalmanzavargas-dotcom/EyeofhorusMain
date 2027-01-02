import type { Express, Request, Response } from 'express';
import {
  KvStore, actorOf, asyncRoute, cleanStr, nowIso, requireMasterAdmin,
  timingSafeEqualStr, uid,
} from './suitesStore';
import { safeFetch, readBodyCapped } from './security';
import { createSchedulerGuard } from './schedulerGuard';
import { applyBackupS3Preset, testBackupS3Connection } from './backup';
import { NOVA_ENGINE_PIN, NOVA_ADAPTER_VERSION } from './nova/adapter';

// ---------------------------------------------------------------------------
// Cyverax Nova integrations (Workstream C): connection-ready surfaces for
// the other Cyverax Solutions products Cyverax Horus Shield (Horus) works with:
//
//   - Horus Support  — customer support tickets created inside Horus,
//                      synced to Horus Support over its API, status synced
//                      back (polling + signed webhook receiver), with a
//                      persistent queue + retry/backoff when unreachable.
//   - Nexus RMM      — generic REST connector (devices / monitoring /
//                      actions sync + health). The exact Nexus RMM API is
//                      not confirmed yet; paths/auth are configurable and
//                      docs/INTEGRATIONS.md lists the spec Gustavo must
//                      provide to finalize it.
//   - LightNas       — Tier 3 backup target preset (S3-compatible endpoint
//                      applied to the existing backup module) + connection
//                      test, and a hypervisor/NAS inventory hook.
//   - NovaCloud      — deployment surface (instance list / provisioning API
//                      client + health) and the Horus-on-NovaCloud deploy
//                      manifest (deploy/novacloud/, OVH bare-metal runbook).
//
// Honest-status rules (no fake data): a connector with no URL/key reports
// "not_configured" and names what is missing; an unreachable or
// auth-rejecting upstream is reported as such, never as success; tickets
// created while Horus Support is unreachable stay visibly queued.
// Reliability depth (Phase 10C): ticket sync dead-letters after a bounded
// number of attempts (manual/forced sync or a new customer update
// re-drives it) instead of retrying forever; creates carry an
// Idempotency-Key; pending events are cleared by id so an update that
// lands mid-sync is never dropped; the webhook receiver de-duplicates
// comments, ignores stale (out-of-order) events, and never overwrites a
// pending local status change. Idempotent connector GETs retry transient
// failures; Nexus actions / NovaCloud provisioning accept a client
// idempotencyKey so a double-submit cannot double-execute. Health checks
// keep a capped history with consecutive-failure counts.
// Secrets (API keys, webhook secret, S3 credentials) come from the
// environment only and are never stored in the database or returned.
// Non-secret config (URLs, paths, auth style) is admin-configurable via
// PUT /api/integrations/cyverax-nova/config and persisted in app_state.
// No UI/design changes: this is a backend/API module (minimal hooks).
// ---------------------------------------------------------------------------

export const CYVERAX_NOVA_BRANDING = {
  company: 'Cyverax Solutions',
  stack: 'Cyverax Nova',
  product: 'Cyverax Horus Shield',
  note: 'Cyverax Horus Shield is the SOC/XDR/SIEM backbone of the Cyverax Nova stack ' +
    '(Horus Support, Nexus RMM, NovaMDM, Nexus CRM, NovaCloud, LightNas, ' +
    'Nexus Workspace, Nova Engine, Nova Horizon) by Cyverax Solutions.',
};

export interface IntegrationsContext {
  getAgents: () => any[];
  getCases: () => any[];
  getAlerts: () => any[];
  getInstances: () => any[];
}

type ConnectorKey = 'horusSupport' | 'nexusRmm' | 'lightnas' | 'novacloud'
  | 'novaMdm' | 'nexusCrm' | 'nexusWorkspace' | 'novaEngine' | 'novaHorizon';

interface ConnectorConfig {
  enabled: boolean;
  baseUrl: string;
  healthPath: string;
  authHeader: 'bearer' | 'x-api-key';
  timeoutMs: number;
  paths: Record<string, string>;
}

interface TicketComment { id: string; at: string; author: string; body: string; source: string }
interface SupportTicket {
  id: string;
  instanceId: string; // the client/tenant this ticket belongs to
  subject: string;
  description: string;
  category: string;
  priority: 'low' | 'normal' | 'high' | 'urgent';
  status: string;
  deviceId: string | null;
  deviceName: string | null;
  incidentId: string | null;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  assignee: string | null;
  remoteId: string | null;
  syncStatus: 'queued' | 'synced' | 'not_configured' | 'failed' | 'dead_letter';
  syncAttempts: number;
  lastSyncAttemptAt: string | null;
  lastSyncedAt: string | null;
  lastSyncError: string;
  nextRetryAt: string | null;
  pendingEvents: Array<Record<string, any>>;
  /** Newest Horus Support event timestamp applied (stale-webhook guard). */
  lastRemoteEventAt: string | null;
  comments: TicketComment[];
  history: Array<{ at: string; actor: string; action: string; detail: string }>;
}

interface IntegrationsState {
  config: Record<ConnectorKey, ConnectorConfig>;
  tickets: SupportTicket[];
  webhookEventIds: string[];
  actionLog: Array<Record<string, any>>;
  deploymentLog: Array<Record<string, any>>;
  lastHealth: Partial<Record<ConnectorKey, Record<string, any>>>;
  healthHistory: Partial<Record<ConnectorKey, Array<Record<string, any>>>>;
  lastSync: Partial<Record<ConnectorKey, Record<string, any>>>;
  lightnasBackupPreset: Record<string, any> | null;
}

const CONNECTOR_META: Record<ConnectorKey, {
  label: string; envUrl: string; envKey: string; defaultPaths: Record<string, string>;
  needsFromGustavo: string[];
}> = {
  horusSupport: {
    label: 'Horus Support',
    envUrl: 'HORUS_SUPPORT_URL', envKey: 'HORUS_SUPPORT_API_KEY',
    defaultPaths: { tickets: '/api/tickets', health: '/api/health' },
    needsFromGustavo: [
      'Horus Support base URL (HORUS_SUPPORT_URL) once Ceyeberkepp/HorusSupport is deployed',
      'Horus Support API key (HORUS_SUPPORT_API_KEY) and confirmation it accepts the ticket contract in docs/INTEGRATIONS.md',
      'Webhook secret (HORUS_SUPPORT_WEBHOOK_SECRET) shared with Horus Support for status callbacks',
    ],
  },
  nexusRmm: {
    label: 'Nexus RMM',
    envUrl: 'NEXUS_RMM_URL', envKey: 'NEXUS_RMM_API_KEY',
    defaultPaths: {
      devices: '/api/devices', monitoring: '/api/monitoring',
      actions: '/api/actions', health: '/api/health',
    },
    needsFromGustavo: [
      'Nexus RMM base URL (NEXUS_RMM_URL) and API key (NEXUS_RMM_API_KEY)',
      'The exact Nexus RMM API spec: device/monitoring/action endpoint paths, auth scheme, device ID/hostname fields, and the action vocabulary (see docs/INTEGRATIONS.md)',
    ],
  },
  lightnas: {
    label: 'LightNas',
    envUrl: 'LIGHTNAS_URL', envKey: 'LIGHTNAS_API_KEY',
    defaultPaths: { inventory: '/api/inventory', health: '/api/health' },
    needsFromGustavo: [
      'LightNas S3-compatible endpoint URL + bucket, and S3 access/secret keys (BACKUP_S3_ACCESS_KEY / BACKUP_S3_SECRET_KEY)',
      'LightNas API base URL (LIGHTNAS_URL) + key (LIGHTNAS_API_KEY) and its inventory endpoint shape, for the hypervisor/NAS inventory hook',
    ],
  },
  novacloud: {
    label: 'NovaCloud',
    envUrl: 'NOVACLOUD_URL', envKey: 'NOVACLOUD_API_KEY',
    defaultPaths: { instances: '/api/instances', health: '/api/health' },
    needsFromGustavo: [
      'NovaCloud API base URL (NOVACLOUD_URL) and API key (NOVACLOUD_API_KEY)',
      'NovaCloud provisioning API spec (instance create/list payloads, plans/regions/images) and the OVH bare-metal hosts NovaCloud will run on',
    ],
  },
  novaMdm: {
    label: 'NovaMDM',
    envUrl: 'NOVAMDM_URL', envKey: 'NOVAMDM_API_KEY',
    defaultPaths: { devices: '/api/devices', state: '/api/state', health: '/api/health' },
    needsFromGustavo: [
      'NovaMDM base URL (NOVAMDM_URL) and API key (NOVAMDM_API_KEY) once deployed',
    ],
  },
  nexusCrm: {
    label: 'Nexus CRM',
    envUrl: 'NEXUS_CRM_URL', envKey: 'NEXUS_CRM_API_KEY',
    defaultPaths: {
      contacts: '/api/contacts', companies: '/api/companies',
      deals: '/api/deals', health: '/api/health',
    },
    needsFromGustavo: [
      'Nexus CRM base URL (NEXUS_CRM_URL) and API key (NEXUS_CRM_API_KEY) once deployed; paths are configurable if its routes differ',
    ],
  },
  nexusWorkspace: {
    label: 'Nexus Workspace',
    envUrl: 'NEXUS_WORKSPACE_URL', envKey: 'NEXUS_WORKSPACE_API_KEY',
    defaultPaths: { health: '/api/health' },
    needsFromGustavo: [
      'Nexus Workspace base URL (NEXUS_WORKSPACE_URL) and API key (NEXUS_WORKSPACE_API_KEY) once deployed (health/status connector; Workspace keeps its own engine)',
    ],
  },
  novaHorizon: {
    label: 'Nova Horizon',
    envUrl: 'NOVA_HORIZON_URL', envKey: 'NOVA_HORIZON_API_KEY',
    // Health/status only: Nova Horizon is the suite entrance (one
    // login, app launcher) on NovaCloud; Horus reports its status
    // and protects it. No write vocabulary is guessed here.
    defaultPaths: { health: '/api/health', suite: '/api/suite/status' },
    needsFromGustavo: [
      'Nova Horizon base URL (NOVA_HORIZON_URL) and API key (NOVA_HORIZON_API_KEY) once deployed',
    ],
  },
  novaEngine: {
    label: 'Nova Engine',
    // In-process library, not a remote service: no URL/key exists.
    envUrl: '', envKey: '',
    defaultPaths: { health: '/api/health' },
    needsFromGustavo: [],
  },
};

function defaultConfig(key: ConnectorKey): ConnectorConfig {
  const meta = CONNECTOR_META[key];
  return {
    enabled: true,
    baseUrl: meta.envUrl ? process.env[meta.envUrl] || '' : '',
    healthPath: meta.defaultPaths.health || '/api/health',
    authHeader: 'bearer',
    timeoutMs: 5000,
    paths: { ...meta.defaultPaths },
  };
}

const store = new KvStore<IntegrationsState>('cyveraxNova.integrations.v1', () => ({
  config: {
    horusSupport: defaultConfig('horusSupport'),
    nexusRmm: defaultConfig('nexusRmm'),
    lightnas: defaultConfig('lightnas'),
    novacloud: defaultConfig('novacloud'),
    novaMdm: defaultConfig('novaMdm'),
    nexusCrm: defaultConfig('nexusCrm'),
    nexusWorkspace: defaultConfig('nexusWorkspace'),
    novaEngine: defaultConfig('novaEngine'),
    novaHorizon: defaultConfig('novaHorizon'),
  },
  tickets: [], webhookEventIds: [], actionLog: [], deploymentLog: [],
  lastHealth: {}, healthHistory: {}, lastSync: {}, lightnasBackupPreset: null,
}));

/** Fill in any fields a stored state from an older shape might lack. */
async function loadState(): Promise<IntegrationsState> {
  const state = await store.load();
  for (const key of Object.keys(CONNECTOR_META) as ConnectorKey[]) {
    const base = defaultConfig(key);
    const cfg = (state.config[key] ||= base);
    cfg.enabled = cfg.enabled !== false;
    if (!cfg.baseUrl) cfg.baseUrl = base.baseUrl;
    cfg.healthPath = cfg.healthPath || base.healthPath;
    cfg.authHeader = cfg.authHeader === 'x-api-key' ? 'x-api-key' : 'bearer';
    cfg.timeoutMs = Math.min(Math.max(Number(cfg.timeoutMs) || 5000, 500), 60000);
    cfg.paths = { ...base.paths, ...(cfg.paths || {}) };
  }
  state.tickets ||= []; state.webhookEventIds ||= [];
  state.actionLog ||= []; state.deploymentLog ||= [];
  state.lastHealth ||= {}; state.healthHistory ||= {}; state.lastSync ||= {};
  return state;
}

interface ResolvedConnector {
  key: ConnectorKey; label: string; enabled: boolean;
  baseUrl: string; apiKey: string; configured: boolean; missing: string[];
  config: ConnectorConfig;
}

function resolve(state: IntegrationsState, key: ConnectorKey): ResolvedConnector {
  const meta = CONNECTOR_META[key];
  const config = state.config[key];
  if (key === 'novaEngine') {
    // Honest in_tree state: report the real pin/adapter, never fake a
    // remote connection. Disabled-by-admin is the only missing state.
    return {
      key, label: meta.label, enabled: config.enabled, baseUrl: '',
      apiKey: '', configured: config.enabled,
      missing: config.enabled ? [] : ['connector disabled by admin'],
      config,
    };
  }
  const baseUrl = (config.baseUrl || process.env[meta.envUrl] || '').replace(/\/+$/, '');
  const apiKey = process.env[meta.envKey] || '';
  const missing: string[] = [];
  if (!config.enabled) missing.push('connector disabled by admin');
  if (!baseUrl) missing.push(`${meta.envUrl} (base URL)`);
  if (!apiKey) missing.push(`${meta.envKey} (API key, environment only)`);
  return {
    key, label: meta.label, enabled: config.enabled, baseUrl, apiKey,
    configured: missing.length === 0, missing, config,
  };
}

function connectorStatus(state: IntegrationsState, key: ConnectorKey) {
  const r = resolve(state, key);
  const meta = CONNECTOR_META[key];
  return {
    connector: key, label: r.label, ...CYVERAX_NOVA_BRANDING,
    status: key === 'novaEngine'
      ? (r.enabled ? 'in_tree' : 'not_configured')
      : r.configured ? 'configured' : 'not_configured',
    ...(key === 'novaEngine' ? {
      novaEnginePin: NOVA_ENGINE_PIN,
      novaAdapterVersion: NOVA_ADAPTER_VERSION,
      note: 'Nova Engine is an in-process library pinned at ' +
        `${NOVA_ENGINE_PIN} (adapter v${NOVA_ADAPTER_VERSION}), not a ` +
        'remote service; there is no URL or API key to configure.',
    } : {}),
    enabled: r.enabled,
    baseUrl: r.baseUrl || null,
    apiKeyConfigured: !!r.apiKey,
    missing: r.missing,
    healthPath: r.config.healthPath,
    paths: r.config.paths,
    authHeader: r.config.authHeader,
    lastHealth: state.lastHealth[key] || null,
    health: healthSummary(state, key),
    lastSync: state.lastSync[key] || null,
    needsFromGustavo: r.configured ? [] : meta.needsFromGustavo,
  };
}

function healthSummary(state: IntegrationsState, key: ConnectorKey) {
  const history = state.healthHistory[key] || [];
  // not_configured checks sent no request; they are not upstream
  // failures and must not inflate the consecutive-failure count.
  const probed = history.filter((h) => h.status !== 'not_configured');
  let consecutiveFailures = 0;
  for (let i = probed.length - 1; i >= 0; i--) {
    if (probed[i].ok) break;
    consecutiveFailures += 1;
  }
  const lastOk = [...probed].reverse().find((h) => h.ok);
  const lastBad = [...probed].reverse().find((h) => !h.ok);
  return {
    checksRecorded: history.length,
    consecutiveFailures,
    lastSuccessAt: lastOk?.checkedAt || null,
    lastFailureAt: lastBad?.checkedAt || null,
    // A connector never health-checked says so; it does not imply health.
    detail: history.length
      ? `Last check ${history[history.length - 1].checkedAt}: ` +
        `${history[history.length - 1].status}.`
      : 'No health check has run yet for this connector.',
  };
}

// --- Generic REST client -----------------------------------------------------

interface ConnectorResult {
  ok: boolean; status: number | null; data: any; latencyMs: number;
  attempts: number;
  errorKind: 'not_configured' | 'unreachable' | 'auth_failed' | 'http_error' |
    'invalid_response' | null;
  error: string;
}

async function connectorRequestOnce(
  r: ResolvedConnector, method: string, pathSuffix: string, body?: any,
  extraHeaders: Record<string, string> = {},
): Promise<ConnectorResult> {
  const started = Date.now();
  const done = (partial: Partial<ConnectorResult>): ConnectorResult => ({
    ok: false, status: null, data: null, errorKind: null, error: '', attempts: 1,
    ...partial, latencyMs: Date.now() - started,
  });
  if (!r.baseUrl) {
    return done({ errorKind: 'not_configured', error: `${r.label} base URL is not configured.` });
  }
  let url: URL;
  try {
    url = new URL(`${r.baseUrl}${pathSuffix.startsWith('/') ? pathSuffix : `/${pathSuffix}`}`);
    if (!['http:', 'https:'].includes(url.protocol)) throw new Error('protocol');
  } catch {
    return done({ errorKind: 'not_configured', error: `${r.label} base URL is not a valid http(s) URL.` });
  }
  const headers: Record<string, string> = { accept: 'application/json', ...extraHeaders };
  if (r.apiKey) {
    if (r.config.authHeader === 'x-api-key') headers['x-api-key'] = r.apiKey;
    else headers.authorization = `Bearer ${r.apiKey}`;
  }
  if (body !== undefined) headers['content-type'] = 'application/json';
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), r.config.timeoutMs);
  try {
    const res = await safeFetch(url.toString(), {
      method, headers, signal: controller.signal,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await readBodyCapped(res, 2_000_000);
    let data: any = null;
    if (text) { try { data = JSON.parse(text); } catch { data = text.slice(0, 2000); } }
    if (res.status === 401 || res.status === 403) {
      return done({
        status: res.status, data, errorKind: 'auth_failed',
        error: `${r.label} rejected the configured API key (HTTP ${res.status}).`,
      });
    }
    if (!res.ok) {
      return done({
        status: res.status, data, errorKind: 'http_error',
        error: `${r.label} returned HTTP ${res.status}.`,
      });
    }
    return done({ ok: true, status: res.status, data });
  } catch (e: any) {
    const timedOut = e?.name === 'AbortError';
    return done({
      errorKind: 'unreachable',
      error: timedOut
        ? `${r.label} did not answer within ${r.config.timeoutMs}ms.`
        : `${r.label} unreachable: ${e?.cause?.code || e?.message || 'network error'}.`,
    });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Connector request with bounded retry for idempotent reads only.
 * GETs retry transient failures (unreachable, HTTP 408/429/5xx) with
 * exponential backoff + jitter; writes (POST/PATCH) are never auto-
 * retried here -- the ticket queue owns ticket retries, and Nexus
 * actions / NovaCloud provisioning use client idempotency keys instead,
 * so a lost response cannot silently double-execute upstream.
 */
async function connectorRequest(
  r: ResolvedConnector, method: string, pathSuffix: string, body?: any,
  extraHeaders: Record<string, string> = {},
): Promise<ConnectorResult> {
  const maxAttempts = method.toUpperCase() === 'GET'
    ? Math.min(Math.max(Number(process.env.INTEGRATIONS_GET_MAX_ATTEMPTS) || 3, 1), 4)
    : 1;
  const baseMs = Math.min(
    Math.max(Number(process.env.INTEGRATIONS_RETRY_BASE_MS) || 250, 10), 5000);
  let result = await connectorRequestOnce(r, method, pathSuffix, body, extraHeaders);
  let attempts = 1;
  while (!result.ok && attempts < maxAttempts) {
    const transient = result.errorKind === 'unreachable' ||
      result.status === 408 || result.status === 429 ||
      (result.status !== null && result.status >= 500);
    if (!transient) break;
    const delay = Math.round(baseMs * 2 ** (attempts - 1) * (0.5 + Math.random() * 0.5));
    await new Promise((resolveDelay) => setTimeout(resolveDelay, delay));
    attempts += 1;
    const next = await connectorRequestOnce(r, method, pathSuffix, body, extraHeaders);
    result = { ...next, latencyMs: result.latencyMs + delay + next.latencyMs };
  }
  return { ...result, attempts };
}

async function healthCheck(state: IntegrationsState, key: ConnectorKey) {
  const r = resolve(state, key);
  let result: Record<string, any>;
  if (key === 'novaEngine') {
    result = {
      connector: key, ok: r.enabled, status: r.enabled ? 'in_tree' : 'not_configured',
      missing: r.missing, configured: r.configured, attempts: 0,
      checkedAt: nowIso(), novaEnginePin: NOVA_ENGINE_PIN,
      novaAdapterVersion: NOVA_ADAPTER_VERSION,
      detail: r.enabled
        ? `Nova Engine is in-process (pin ${NOVA_ENGINE_PIN}, adapter ` +
          `v${NOVA_ADAPTER_VERSION}); no request was sent because it is ` +
          'a library, not a remote service.'
        : 'Nova Engine connector disabled by admin; no request was sent.',
    };
  } else
  if (!r.baseUrl || !r.enabled) {
    result = {
      connector: key, ok: false, status: 'not_configured', missing: r.missing,
      configured: false, attempts: 0,
      checkedAt: nowIso(), detail: `${r.label} is not configured; no request was sent.`,
    };
  } else {
    const res = await connectorRequest(r, 'GET', r.config.healthPath);
    result = {
      connector: key, ok: res.ok, checkedAt: nowIso(), httpStatus: res.status,
      latencyMs: res.latencyMs, attempts: res.attempts,
      // A reachable health endpoint without an API key is not a fully
      // configured connector; report both facts instead of conflating.
      configured: r.configured, missing: r.missing,
      status: res.ok ? 'healthy' : res.errorKind || 'unreachable',
      detail: res.ok
        ? `${r.label} answered its health endpoint (HTTP ${res.status})` +
          (r.configured ? '.' : `, but the connector is still not fully ` +
            `configured (missing: ${r.missing.join(', ')}).`)
        : res.error,
      upstream: res.ok ? res.data : undefined,
    };
  }
  const history = await store.mutate((st) => {
    st.lastHealth[key] = result;
    const entries = [...(st.healthHistory[key] || []),
      { ...result, upstream: undefined }].slice(-20);
    st.healthHistory[key] = entries;
    return entries;
  });
  const probe: IntegrationsState = { ...state, healthHistory: { [key]: history } };
  return { ...result, health: healthSummary(probe, key) };
}

/** Send a proxy result honestly: 501 not-configured, 502 upstream failure. */
function sendProxy(res: Response, r: ResolvedConnector, result: ConnectorResult) {
  if (result.ok) { res.json(result.data ?? { ok: true }); return; }
  const code = result.errorKind === 'not_configured' ? 501 : 502;
  res.status(code).json({
    error: result.error, connector: r.key, status: result.errorKind,
    httpStatus: result.status, missing: r.missing,
    needsFromGustavo: CONNECTOR_META[r.key].needsFromGustavo,
  });
}

/** Data/action routes refuse (501) until URL + key are both configured. */
function requireConfigured(res: Response, r: ResolvedConnector): boolean {
  if (r.configured) return true;
  res.status(501).json({
    error: `${r.label} is not configured (missing: ${r.missing.join(', ')}). ` +
      'No request was sent.',
    connector: r.key, status: 'not_configured', missing: r.missing,
    needsFromGustavo: CONNECTOR_META[r.key].needsFromGustavo,
  });
  return false;
}

function extractList(data: any, keys: string[]): any[] {
  if (Array.isArray(data)) return data;
  for (const k of keys) if (Array.isArray(data?.[k])) return data[k];
  return [];
}

// --- Horus Support tickets ---------------------------------------------------

const TICKET_STATUSES = ['open', 'in_progress', 'pending_customer', 'resolved', 'closed'];
// Phase 45: ticket-store bounds. Tickets, per-ticket history/comments
// and the pending-event outbox all grew by push/unshift with no cap,
// and a remote comment pull iterated the whole upstream list. History
// and comments retain the most recent entries; new tickets and new
// pending events fail closed (429) at the cap instead of silently
// dropping customer records or queued sync events.
export const MAX_TICKETS = 5000;
export const TICKET_HISTORY_CAP = 500;
export const TICKET_COMMENTS_CAP = 2000;
export const TICKET_PENDING_EVENTS_CAP = 1000;
export const REMOTE_COMMENTS_PER_PULL_CAP = 500;
function trimTicket(t: SupportTicket): void {
  if (t.history.length > TICKET_HISTORY_CAP)
    t.history = t.history.slice(-TICKET_HISTORY_CAP);
  if (t.comments.length > TICKET_COMMENTS_CAP)
    t.comments = t.comments.slice(-TICKET_COMMENTS_CAP);
}
function trimTickets(tickets: SupportTicket[]): void {
  for (const t of tickets) trimTicket(t);
}
function normalizeTicketStatus(raw: unknown): string | null {
  const s = cleanStr(raw, 50).toLowerCase().replace(/[\s-]+/g, '_');
  const map: Record<string, string> = {
    new: 'open', open: 'open', in_progress: 'in_progress', working: 'in_progress',
    pending: 'pending_customer', pending_customer: 'pending_customer',
    waiting_customer: 'pending_customer', resolved: 'resolved',
    closed: 'closed', done: 'closed',
  };
  return map[s] || null;
}

function ticketInScope(req: Request, t: SupportTicket): boolean {
  const instanceId = (req as any).instanceId || 'default';
  if (instanceId === 'all') {
    const allowed = (req as any).allowedInstances;
    return !allowed || allowed.includes(t.instanceId);
  }
  return t.instanceId === instanceId;
}

function backoffMs(attempts: number): number {
  const base = Math.min(
    Math.max(Number(process.env.HORUS_SUPPORT_SYNC_RETRY_BASE_MS) || 30_000, 10),
    30_000);
  const capped = Math.min(base * 2 ** Math.min(attempts, 6), 30 * 60_000);
  // Jitter (50-100% of the cap) so many queued tickets do not retry in
  // lockstep against a recovering Horus Support.
  return Math.round(capped * (0.5 + Math.random() * 0.5));
}

/** Bounded retries: after this many failed attempts a ticket dead-letters
 *  (visible, manually re-drivable) instead of retrying forever. */
function maxSyncAttempts(): number {
  return Math.min(
    Math.max(Number(process.env.HORUS_SUPPORT_SYNC_MAX_ATTEMPTS) || 8, 1), 50);
}

/**
 * Push one ticket to Horus Support (create if no remoteId, else pending
 * status/comment events), then pull its current remote status back.
 * Mutates the ticket; caller persists. Never throws.
 */
async function syncTicket(state: IntegrationsState, ticket: SupportTicket): Promise<void> {
  const r = resolve(state, 'horusSupport');
  ticket.lastSyncAttemptAt = nowIso();
  if (!r.configured) {
    ticket.syncStatus = 'not_configured';
    ticket.lastSyncError = `Horus Support not configured (missing: ${r.missing.join(', ')}). ` +
      'Ticket is stored in Horus and will sync once configured.';
    ticket.nextRetryAt = null;
    return;
  }
  ticket.syncAttempts += 1;
  const ticketsPath = r.config.paths.tickets || '/api/tickets';
  // Snapshot the events this attempt carries; only these are cleared on
  // success, so an update landing mid-sync stays queued for the next one.
  const sentEvents = new Set(ticket.pendingEvents);
  const sentEventIds = new Set(ticket.pendingEvents.map((e) => e.id).filter(Boolean));
  const clearSentEvents = () => {
    ticket.pendingEvents = ticket.pendingEvents.filter((e) => !sentEvents.has(e));
  };
  let result: ConnectorResult;
  if (!ticket.remoteId) {
    result = await connectorRequest(r, 'POST', ticketsPath, {
      externalId: ticket.id, source: 'eyeofhorus', company: CYVERAX_NOVA_BRANDING.company,
      stack: CYVERAX_NOVA_BRANDING.stack,
      clientId: ticket.instanceId, instanceId: ticket.instanceId,
      subject: ticket.subject, description: ticket.description,
      category: ticket.category, priority: ticket.priority, status: ticket.status,
      deviceId: ticket.deviceId, deviceName: ticket.deviceName,
      incidentId: ticket.incidentId, requester: ticket.createdBy,
      createdAt: ticket.createdAt,
      comments: ticket.comments,
    }, { 'idempotency-key': ticket.id });
    if (result.ok) {
      const remoteId = result.data?.id || result.data?.ticket?.id || result.data?.remoteId;
      if (!remoteId) {
        result = {
          ...result, ok: false, errorKind: 'invalid_response',
          error: 'Horus Support accepted the ticket but returned no ticket id; ' +
            'the contract in docs/INTEGRATIONS.md requires { id } in the response.',
        };
      } else {
        ticket.remoteId = String(remoteId);
        clearSentEvents();
        const remoteStatus = normalizeTicketStatus(result.data?.status || result.data?.ticket?.status);
        if (remoteStatus) ticket.status = remoteStatus;
      }
    }
  } else if (ticket.pendingEvents.length) {
    result = await connectorRequest(r, 'PATCH', `${ticketsPath}/${encodeURIComponent(ticket.remoteId)}`, {
      externalId: ticket.id, status: ticket.status, events: ticket.pendingEvents,
      comments: ticket.pendingEvents.filter((e) => e.type === 'comment'),
    }, {
      'idempotency-key': `${ticket.id}:${[...sentEventIds].join(',') || 'status'}`,
    });
    if (result.ok) clearSentEvents();
  } else {
    result = { ok: true, status: 200, data: null, latencyMs: 0, attempts: 0, errorKind: null, error: '' };
  }

  if (!result.ok) {
    ticket.lastSyncError = result.error;
    if (ticket.syncAttempts >= maxSyncAttempts()) {
      ticket.syncStatus = 'dead_letter';
      ticket.nextRetryAt = null;
      ticket.history.push({
        at: nowIso(), actor: 'system', action: 'sync-dead-letter',
        detail: `Gave up after ${ticket.syncAttempts} attempts: ${result.error} ` +
          'Re-drive with POST /api/support/tickets/:id/sync or a forced ' +
          'POST /api/support/sync once Horus Support is reachable.',
      });
    } else {
      ticket.syncStatus = 'queued';
      ticket.nextRetryAt = new Date(Date.now() + backoffMs(ticket.syncAttempts)).toISOString();
    }
    ticket.updatedAt = nowIso();
    return;
  }

  // Pull current status back (both-ways sync; webhook is the fast path,
  // this poll is the fallback so status still flows without a webhook).
  if (ticket.remoteId) {
    const pull = await connectorRequest(
      r, 'GET', `${ticketsPath}/${encodeURIComponent(ticket.remoteId)}`);
    if (pull.ok) {
      const remote = pull.data?.ticket || pull.data || {};
      const remoteStatus = normalizeTicketStatus(remote.status);
      const remoteUpdatedAt = cleanStr(remote.updatedAt || remote.occurredAt, 100);
      if (remoteUpdatedAt && !Number.isNaN(Date.parse(remoteUpdatedAt)) &&
          (!ticket.lastRemoteEventAt ||
            Date.parse(remoteUpdatedAt) > Date.parse(ticket.lastRemoteEventAt))) {
        ticket.lastRemoteEventAt = new Date(Date.parse(remoteUpdatedAt)).toISOString();
      }
      // A local status change queued while this sync was in flight wins
      // over the pulled status; it pushes on the next sync instead of
      // being silently overwritten here.
      const pendingStatus = [...ticket.pendingEvents].reverse()
        .find((e) => e.type === 'status');
      if (remoteStatus && pendingStatus && pendingStatus.status !== remoteStatus) {
        ticket.history.push({
          at: nowIso(), actor: 'system', action: 'sync-conflict',
          detail: `Horus Support reports ${remoteStatus} but a local change ` +
            `to ${pendingStatus.status} is still pending; keeping the local ` +
            'status and pushing it on the next sync.',
        });
      } else if (remoteStatus && remoteStatus !== ticket.status) {
        ticket.history.push({
          at: nowIso(), actor: 'horus-support', action: 'status',
          detail: `${ticket.status} -> ${remoteStatus} (polled from Horus Support)`,
        });
        ticket.status = remoteStatus;
      }
      if (remote.assignee !== undefined) ticket.assignee = remote.assignee || null;
      for (const c of extractList(remote, ['comments']).slice(0, REMOTE_COMMENTS_PER_PULL_CAP)) {
        const cid = String(c?.id || '');
        if (cid && !ticket.comments.some((x) => x.id === cid)) {
          ticket.comments.push({
            id: cid, at: c.at || c.createdAt || nowIso(),
            author: cleanStr(c.author, 200) || 'horus-support',
            body: cleanStr(c.body, 5000), source: 'horus-support',
          });
        }
      }
    } else if (pull.errorKind !== 'http_error' || pull.status !== 404) {
      // Push succeeded; a failed pull is recorded but does not re-queue.
      ticket.lastSyncError = `Pushed to Horus Support; status pull failed: ${pull.error}`;
    }
  }
  // syncAttempts counts *consecutive* failures: a successful push
  // resets the dead-letter budget, so a ticket that recovered does not
  // dead-letter on its next single failure.
  ticket.syncAttempts = 0;
  ticket.syncStatus = ticket.pendingEvents.length ? 'queued' : 'synced';
  if (!ticket.lastSyncError.startsWith('Pushed')) ticket.lastSyncError = '';
  ticket.lastSyncedAt = nowIso();
  ticket.nextRetryAt = ticket.pendingEvents.length
    ? new Date(Date.now() + backoffMs(0)).toISOString() : null;
  ticket.updatedAt = nowIso();
}

/** Process the ticket outbox: due queued tickets + status pull for open ones. */
const ticketQueueGuard = createSchedulerGuard();
async function processTicketQueue(
  force: boolean, opts?: { skipIfBusy?: boolean },
): Promise<any> {
  // Phase 43: the 30s timer and the manual sync endpoint share this queue;
  // overlapping runs pushed the same pending events twice and the later
  // store.mutate clobbered the earlier run's ticket updates wholesale.
  return ticketQueueGuard.run(() => processTicketQueueOnce(force),
    { skipIfBusy: !!opts?.skipIfBusy });
}
async function processTicketQueueOnce(force: boolean) {
  const state = await loadState();
  const r = resolve(state, 'horusSupport');
  const summary = { configured: r.configured, attempted: 0, synced: 0, queued: 0,
    skipped: 0, deadLetter: 0 };
  if (!r.configured) {
    summary.queued = state.tickets.filter((t) => t.syncStatus !== 'synced').length;
    return summary;
  }
  for (const ticket of state.tickets) {
    // Dead letters stay put on the timer; only a forced (admin) sync or
    // a manual per-ticket sync / new customer update re-drives them.
    if (ticket.syncStatus === 'dead_letter') {
      if (!force) { summary.deadLetter += 1; summary.skipped += 1; continue; }
      ticket.syncAttempts = 0;
      ticket.syncStatus = 'queued';
      ticket.nextRetryAt = null;
    }
    const needsPush = !ticket.remoteId || ticket.pendingEvents.length > 0;
    const due = force || !ticket.nextRetryAt || Date.parse(ticket.nextRetryAt) <= Date.now();
    const openSynced = ticket.remoteId && !['resolved', 'closed'].includes(ticket.status);
    if ((!needsPush && !openSynced) || (needsPush && !due && !force)) {
      summary.skipped += 1; continue;
    }
    summary.attempted += 1;
    await syncTicket(state, ticket);
    const statusAfter: string = ticket.syncStatus;
    if (statusAfter === 'synced') summary.synced += 1;
    else if (statusAfter === 'dead_letter') summary.deadLetter += 1;
    else summary.queued += 1;
  }
  await store.mutate((s) => {
    trimTickets(state.tickets); s.tickets = state.tickets;
    s.lastSync.horusSupport = { at: nowIso(), ...summary };
  });
  return summary;
}

let queueTimerStarted = false;
function startTicketQueueTimer(): void {
  if (queueTimerStarted) return;
  queueTimerStarted = true;
  const intervalMs = Math.max(
    5000, Number(process.env.INTEGRATIONS_SYNC_INTERVAL_MS) || 30_000);
  const timer = setInterval(() => {
    processTicketQueue(false, { skipIfBusy: true }).catch((e) =>
      console.error('[Cyverax Horus Shield] Horus Support ticket sync failed:', e));
  }, intervalMs);
  timer.unref?.();
}

// --- NovaCloud deploy manifest (mirrors deploy/novacloud/manifest.json) -----

export const NOVACLOUD_DEPLOY_MANIFEST = {
  name: 'eyeofhorus-on-novacloud',
  company: CYVERAX_NOVA_BRANDING.company,
  stack: CYVERAX_NOVA_BRANDING.stack,
  description: 'Cyverax Horus Shield (Horus) instance deployed through NovaCloud on ' +
    'rented bare metal (OVHcloud first). NovaCloud provisions the instance; ' +
    'the compose stack below is what runs inside it.',
  target: { platform: 'novacloud', host: 'ovh-bare-metal', os: 'linux-x64' },
  services: [
    {
      name: 'eyeofhorus', image: 'eyeofhorus:local', build: '.',
      ports: ['3000:3000'], restart: 'unless-stopped',
      dependsOn: ['postgres'], healthcheck: 'GET /api/ready',
      volumes: ['eyeofhorus-data:/app/data'],
    },
    {
      name: 'postgres', image: 'postgres:16-alpine',
      ports: ['127.0.0.1:5432:5432'], restart: 'unless-stopped',
      volumes: ['eyeofhorus-postgres:/var/lib/postgresql/data'],
      healthcheck: 'pg_isready -U eyeofhorus -d eyeofhorus',
    },
  ],
  requiredEnv: [
    'JWT_SECRET', 'ADMIN_EMAIL', 'ADMIN_PASSWORD', 'POSTGRES_PASSWORD',
    'DATABASE_URL',
  ],
  optionalEnv: [
    'GEMINI_API_KEY', 'AGENT_ENROLLMENT_KEY', 'CORS_ORIGINS', 'TRUST_PROXY',
    'HORUS_SUPPORT_URL', 'HORUS_SUPPORT_API_KEY', 'HORUS_SUPPORT_WEBHOOK_SECRET',
    'NEXUS_RMM_URL', 'NEXUS_RMM_API_KEY', 'LIGHTNAS_URL', 'LIGHTNAS_API_KEY',
    'BACKUP_S3_ACCESS_KEY', 'BACKUP_S3_SECRET_KEY', 'EYEOFHORUS_BACKUP_KEY',
    'NOVACLOUD_URL', 'NOVACLOUD_API_KEY',
  ],
  networking: {
    publicPorts: [443],
    notes: 'Terminate TLS at a reverse proxy in front of port 3000; ' +
      'PostgreSQL stays on localhost/compose network only; set ' +
      'TRUST_PROXY=1 only behind that proxy.',
  },
  backup: {
    tier: 3, target: 'lightnas-s3',
    notes: 'Apply the LightNas S3 preset (POST ' +
      '/api/integrations/lightnas/backup-preset) and escrow ' +
      'EYEOFHORUS_BACKUP_KEY outside the host.',
  },
  files: [
    'deploy/novacloud/docker-compose.yml',
    'deploy/novacloud/manifest.json',
    'deploy/novacloud/README.md',
  ],
};

// --- Routes ------------------------------------------------------------------

export function registerCyveraxNovaIntegrations(
  app: Express, ctx: IntegrationsContext,
): void {
  startTicketQueueTimer();

  // Aggregate + per-connector status (configured / not_configured, honest).
  app.get('/api/integrations/cyverax-nova/status', asyncRoute(async (req, res) => {
    const state = await loadState();
    const tickets = state.tickets.filter((t) => ticketInScope(req, t));
    res.json({
      ...CYVERAX_NOVA_BRANDING,
      connectors: (Object.keys(CONNECTOR_META) as ConnectorKey[])
        .map((k) => connectorStatus(state, k)),
      supportTickets: {
        total: tickets.length,
        queued: tickets.filter((t) => t.syncStatus === 'queued').length,
        notConfigured: tickets.filter((t) => t.syncStatus === 'not_configured').length,
        synced: tickets.filter((t) => t.syncStatus === 'synced').length,
        deadLetter: tickets.filter((t) => t.syncStatus === 'dead_letter').length,
      },
      lightnasBackupPreset: state.lightnasBackupPreset,
      generatedAt: nowIso(),
    });
  }));

  // Admin config for non-secret fields. API keys are env-only by design.
  app.put('/api/integrations/cyverax-nova/config', requireMasterAdmin, asyncRoute(async (req, res) => {
    const body = req.body || {};
    for (const key of Object.keys(CONNECTOR_META) as ConnectorKey[]) {
      const incoming = body[key];
      if (!incoming || typeof incoming !== 'object') continue;
      if (key === 'novaEngine') continue; // in-process: nothing to configure
      if (incoming.apiKey !== undefined || incoming.api_key !== undefined) {
        res.status(400).json({
          error: `API keys are environment-only and are never stored. Set ` +
            `${CONNECTOR_META[key].envKey} in the server environment instead.`,
        });
        return;
      }
      if (incoming.baseUrl) {
        try {
          const u = new URL(cleanStr(incoming.baseUrl, 500));
          if (!['http:', 'https:'].includes(u.protocol)) throw new Error('protocol');
        } catch {
          res.status(400).json({ error: `${key}.baseUrl must be a valid http(s) URL.` });
          return;
        }
      }
    }
    const state = await loadState();
    await store.mutate((s) => {
      for (const key of Object.keys(CONNECTOR_META) as ConnectorKey[]) {
        const incoming = body[key];
        if (!incoming || typeof incoming !== 'object') continue;
        const cfg = s.config[key];
        if (key === 'novaEngine') {
          if (incoming.enabled !== undefined) cfg.enabled = incoming.enabled === true;
          continue;
        }
        if (incoming.enabled !== undefined) cfg.enabled = incoming.enabled === true;
        if (incoming.baseUrl !== undefined) cfg.baseUrl = cleanStr(incoming.baseUrl, 500);
        if (incoming.healthPath !== undefined && cleanStr(incoming.healthPath, 200).startsWith('/')) {
          cfg.healthPath = cleanStr(incoming.healthPath, 200);
        }
        if (incoming.authHeader === 'bearer' || incoming.authHeader === 'x-api-key') {
          cfg.authHeader = incoming.authHeader;
        }
        if (incoming.timeoutMs !== undefined) {
          cfg.timeoutMs = Math.min(Math.max(Number(incoming.timeoutMs) || 5000, 500), 60000);
        }
        if (incoming.paths && typeof incoming.paths === 'object') {
          for (const [name, value] of Object.entries(incoming.paths)) {
            const p = cleanStr(value, 200);
            if (p.startsWith('/')) cfg.paths[name] = p;
          }
        }
      }
    });
    const fresh = await loadState();
    void state;
    res.json({
      connectors: (Object.keys(CONNECTOR_META) as ConnectorKey[])
        .map((k) => connectorStatus(fresh, k)),
    });
  }));

  for (const key of Object.keys(CONNECTOR_META) as ConnectorKey[]) {
    const slug = { horusSupport: 'horus-support', nexusRmm: 'nexus-rmm',
      lightnas: 'lightnas', novacloud: 'novacloud', novaMdm: 'nova-mdm',
      nexusCrm: 'nexus-crm', nexusWorkspace: 'nexus-workspace', novaHorizon: 'nova-horizon',
      novaEngine: 'nova-engine' }[key];
    app.get(`/api/integrations/${slug}/status`, asyncRoute(async (_req, res) => {
      res.json(connectorStatus(await loadState(), key));
    }));
    app.post(`/api/integrations/${slug}/health-check`, requireMasterAdmin,
      asyncRoute(async (_req, res) => {
        res.json(await healthCheck(await loadState(), key));
      }));
  }

  // --- Horus Support tickets (customers only: instance-scoped) ---
  app.post('/api/support/tickets', asyncRoute(async (req, res) => {
    const subject = cleanStr(req.body?.subject, 300);
    const description = cleanStr(req.body?.description, 10000);
    if (!subject || !description) {
      res.status(400).json({ error: 'subject and description are required.' });
      return;
    }
    const reqInstance = (req as any).instanceId || 'default';
    const instanceId = reqInstance !== 'all'
      ? reqInstance : cleanStr(req.body?.instanceId, 100) || 'default';
    if ((req as any).auth?.masterAdmin !== true && req.body?.instanceId &&
        !(((req as any).auth?.instanceIds?.length ? (req as any).auth.instanceIds : ['default'])
          .includes(req.body.instanceId))) {
      res.status(403).json({ error: 'Forbidden: tickets belong to your own client instance.' });
      return;
    }
    if (!ctx.getInstances().some((i) => i.id === instanceId)) {
      res.status(400).json({ error: `Unknown client instance: ${instanceId}` });
      return;
    }
    const deviceId = cleanStr(req.body?.deviceId || req.body?.agentId, 200) || null;
    let deviceName: string | null = null;
    if (deviceId) {
      const agent = ctx.getAgents().find((a) =>
        (a.id === deviceId || a.name === deviceId) &&
        (a.instanceId || 'default') === instanceId);
      if (!agent) {
        res.status(400).json({ error: 'deviceId does not match a device in your client instance.' });
        return;
      }
      deviceName = agent.name || agent.hostname || null;
    }
    const incidentId = cleanStr(req.body?.incidentId || req.body?.caseId, 200) || null;
    if (incidentId) {
      const known = [...ctx.getCases(), ...ctx.getAlerts()].some((c) =>
        c.id === incidentId && (c.instanceId || 'default') === instanceId);
      if (!known) {
        res.status(400).json({ error: 'incidentId does not match a case/alert in your client instance.' });
        return;
      }
    }
    const priorityRaw = cleanStr(req.body?.priority, 20).toLowerCase();
    const ticket: SupportTicket = {
      id: uid('tkt'), instanceId, subject, description,
      category: cleanStr(req.body?.category, 100) || 'general',
      priority: (['low', 'normal', 'high', 'urgent'].includes(priorityRaw)
        ? priorityRaw : 'normal') as SupportTicket['priority'],
      status: 'open', deviceId, deviceName, incidentId,
      createdBy: actorOf(req), createdAt: nowIso(), updatedAt: nowIso(),
      assignee: null, remoteId: null, syncStatus: 'queued', syncAttempts: 0,
      lastSyncAttemptAt: null, lastSyncedAt: null, lastSyncError: '',
      nextRetryAt: null, pendingEvents: [], lastRemoteEventAt: null, comments: [],
      history: [{ at: nowIso(), actor: actorOf(req), action: 'created',
        detail: `client=${instanceId}${deviceId ? ` device=${deviceId}` : ''}` +
          `${incidentId ? ` incident=${incidentId}` : ''}` }],
    };
    const state = await loadState();
    if (state.tickets.length >= MAX_TICKETS) {
      res.status(429).json({ error: `Ticket store is at its ${MAX_TICKETS}-ticket cap; resolve/close and archive old tickets before creating more.` });
      return;
    }
    state.tickets.unshift(ticket);
    await syncTicket(state, ticket); // immediate attempt; queues on failure
    await store.mutate((s) => { trimTickets(state.tickets); s.tickets = state.tickets; });
    res.status(201).json(ticket);
  }));

  app.get('/api/support/tickets', asyncRoute(async (req, res) => {
    const state = await loadState();
    const statusFilter = cleanStr(req.query.status, 50);
    res.json(state.tickets.filter((t) => ticketInScope(req, t))
      .filter((t) => !statusFilter || t.status === statusFilter));
  }));

  app.get('/api/support/tickets/:id', asyncRoute(async (req, res) => {
    const state = await loadState();
    const ticket = state.tickets.find((t) => t.id === req.params.id && ticketInScope(req, t));
    if (!ticket) { res.status(404).json({ error: 'Ticket not found.' }); return; }
    res.json(ticket);
  }));

  // Customer-side status change / comment; synced to Horus Support.
  const updateTicket = asyncRoute(async (req, res) => {
    const state = await loadState();
    const ticket = state.tickets.find((t) => t.id === req.params.id && ticketInScope(req, t));
    if (!ticket) { res.status(404).json({ error: 'Ticket not found.' }); return; }
    if (ticket.pendingEvents.length >= TICKET_PENDING_EVENTS_CAP) {
      res.status(429).json({ error: `Ticket has ${TICKET_PENDING_EVENTS_CAP} unsynced events queued; fix Horus Support sync before adding more.` });
      return;
    }
    let changed = false;
    if (req.body?.status !== undefined) {
      const next = normalizeTicketStatus(req.body.status);
      if (!next || !TICKET_STATUSES.includes(next)) {
        res.status(400).json({ error: `status must be one of: ${TICKET_STATUSES.join(', ')}` });
        return;
      }
      if (next !== ticket.status) {
        ticket.history.push({ at: nowIso(), actor: actorOf(req), action: 'status',
          detail: `${ticket.status} -> ${next}` });
        ticket.status = next;
        ticket.pendingEvents.push({ id: uid('evt'), type: 'status', status: next, at: nowIso(), by: actorOf(req) });
        changed = true;
      }
    }
    const commentBody = cleanStr(req.body?.comment || req.body?.body, 5000);
    if (commentBody) {
      const comment: TicketComment = {
        id: uid('cmt'), at: nowIso(), author: actorOf(req),
        body: commentBody, source: 'eyeofhorus',
      };
      ticket.comments.push(comment);
      ticket.pendingEvents.push({ id: uid('evt'), type: 'comment', ...comment });
      ticket.history.push({ at: nowIso(), actor: actorOf(req), action: 'comment', detail: '' });
      changed = true;
    }
    if (!changed) {
      res.status(400).json({ error: 'Provide status and/or comment to update the ticket.' });
      return;
    }
    ticket.updatedAt = nowIso();
    if (ticket.syncStatus === 'dead_letter') {
      // New customer information re-drives a dead letter with a fresh
      // attempt budget instead of leaving it parked forever.
      ticket.syncAttempts = 0;
      ticket.history.push({ at: nowIso(), actor: actorOf(req),
        action: 'sync-redrive', detail: 'Dead letter re-driven by a ticket update.' });
    }
    if (ticket.syncStatus === 'synced' || ticket.syncStatus === 'dead_letter') {
      ticket.syncStatus = 'queued';
    }
    await syncTicket(state, ticket);
    await store.mutate((s) => { trimTickets(state.tickets); s.tickets = state.tickets; });
    res.json(ticket);
  });
  app.patch('/api/support/tickets/:id', updateTicket);
  app.put('/api/support/tickets/:id', updateTicket);
  app.post('/api/support/tickets/:id/comments', updateTicket);

  app.post('/api/support/tickets/:id/sync', asyncRoute(async (req, res) => {
    const state = await loadState();
    const ticket = state.tickets.find((t) => t.id === req.params.id && ticketInScope(req, t));
    if (!ticket) { res.status(404).json({ error: 'Ticket not found.' }); return; }
    ticket.nextRetryAt = null;
    if (ticket.syncStatus === 'dead_letter') {
      ticket.syncAttempts = 0;
      ticket.syncStatus = 'queued';
      ticket.history.push({ at: nowIso(), actor: actorOf(req),
        action: 'sync-redrive', detail: 'Dead letter manually re-driven.' });
    }
    await syncTicket(state, ticket);
    await store.mutate((s) => { trimTickets(state.tickets); s.tickets = state.tickets; });
    res.json(ticket);
  }));

  app.post('/api/support/sync', requireMasterAdmin, asyncRoute(async (_req, res) => {
    res.json(await processTicketQueue(true));
  }));

  // Webhook receiver: Horus Support pushes status/comment updates back.
  // Own secret auth (auth middleware exempts this path); fails closed when
  // HORUS_SUPPORT_WEBHOOK_SECRET is unset. Idempotent on eventId.
  app.post('/api/support/webhook', asyncRoute(async (req, res) => {
    const secret = process.env.HORUS_SUPPORT_WEBHOOK_SECRET || '';
    if (!secret) {
      res.status(501).json({
        error: 'Horus Support webhook is not configured: set ' +
          'HORUS_SUPPORT_WEBHOOK_SECRET in the server environment.',
        status: 'not_configured',
      });
      return;
    }
    const presented = String(req.get('x-horus-support-secret') ||
      req.get('x-webhook-secret') || '');
    if (!timingSafeEqualStr(presented, secret)) {
      res.status(401).json({ error: 'Unauthorized: invalid webhook secret.' });
      return;
    }
    const state = await loadState();
    const eventId = cleanStr(req.body?.eventId || req.body?.id, 200);
    if (eventId && state.webhookEventIds.includes(eventId)) {
      res.json({ ok: true, duplicate: true });
      return;
    }
    const externalId = cleanStr(req.body?.externalId, 200);
    const remoteId = cleanStr(req.body?.remoteId || req.body?.ticketId, 200);
    const ticket = state.tickets.find((t) =>
      (externalId && t.id === externalId) || (remoteId && t.remoteId === remoteId));
    if (!ticket) {
      res.status(404).json({ error: 'No Horus ticket matches externalId/remoteId.' });
      return;
    }
    const nextStatus = req.body?.status !== undefined
      ? normalizeTicketStatus(req.body.status) : null;
    if (req.body?.status !== undefined && !nextStatus) {
      res.status(400).json({ error: `Unknown ticket status: ${cleanStr(req.body.status, 50)}` });
      return;
    }
    // Stale / out-of-order guard: a delayed retry of an older Horus
    // Support event must not roll the ticket back. Events without a
    // timestamp keep the previous apply-in-arrival-order behavior.
    const occurredRaw = cleanStr(
      req.body?.occurredAt || req.body?.updatedAt || req.body?.at, 100);
    const occurredMs = occurredRaw ? Date.parse(occurredRaw) : NaN;
    if (!Number.isNaN(occurredMs) && ticket.lastRemoteEventAt &&
        occurredMs <= Date.parse(ticket.lastRemoteEventAt)) {
      if (eventId) {
        state.webhookEventIds = [...state.webhookEventIds.slice(-999), eventId];
        await store.mutate((st) => { st.webhookEventIds = state.webhookEventIds; });
      }
      res.json({ ok: true, stale: true, ticketId: ticket.id, status: ticket.status });
      return;
    }
    // Conflict guard: a pending local status change (not yet pushed)
    // is not silently overwritten by a webhook; it pushes on the next
    // sync and the conflict is recorded in the ticket history.
    const pendingStatus = [...ticket.pendingEvents].reverse()
      .find((e) => e.type === 'status');
    const conflict = !!(nextStatus && pendingStatus &&
      pendingStatus.status !== nextStatus);
    if (conflict) {
      ticket.history.push({ at: nowIso(), actor: 'system', action: 'sync-conflict',
        detail: `Horus Support webhook reports ${nextStatus} but a local ` +
          `change to ${pendingStatus.status} is still pending; keeping the ` +
          'local status and pushing it on the next sync.' });
    } else if (nextStatus && nextStatus !== ticket.status) {
      ticket.history.push({ at: nowIso(), actor: 'horus-support', action: 'status',
        detail: `${ticket.status} -> ${nextStatus} (webhook)` });
      ticket.status = nextStatus;
    }
    if (req.body?.assignee !== undefined) ticket.assignee = req.body.assignee || null;
    const commentBody = cleanStr(req.body?.comment?.body || req.body?.comment, 5000);
    const commentId = cleanStr(req.body?.comment?.id, 200);
    // Comment de-duplication by stable id, independent of eventId: a
    // re-delivered webhook without an eventId must not double-post.
    const duplicateComment = !!(commentBody && commentId &&
      ticket.comments.some((c) => c.id === commentId));
    if (commentBody && !duplicateComment) {
      ticket.comments.push({
        id: commentId || uid('cmt'), at: nowIso(),
        author: cleanStr(req.body?.comment?.author, 200) || 'horus-support',
        body: commentBody, source: 'horus-support',
      });
    }
    if (!Number.isNaN(occurredMs)) {
      ticket.lastRemoteEventAt = new Date(occurredMs).toISOString();
    }
    // Pending local events still owe Horus Support a push; a webhook
    // must not mark the ticket synced while they are outstanding.
    if (!ticket.pendingEvents.length && ticket.syncStatus !== 'dead_letter') {
      ticket.syncStatus = 'synced';
    }
    ticket.lastSyncedAt = nowIso();
    ticket.updatedAt = nowIso();
    if (eventId) state.webhookEventIds = [...state.webhookEventIds.slice(-999), eventId];
    await store.mutate((st) => {
      trimTickets(state.tickets); st.tickets = state.tickets; st.webhookEventIds = state.webhookEventIds;
    });
    res.json({
      ok: true, ticketId: ticket.id, status: ticket.status,
      ...(conflict ? { conflict: true } : {}),
      ...(duplicateComment ? { duplicateComment: true } : {}),
    });
  }));

  // --- Nexus RMM connector surface ---
  app.get('/api/integrations/nexus-rmm/devices', asyncRoute(async (_req, res) => {
    const state = await loadState();
    const r = resolve(state, 'nexusRmm');
    if (!requireConfigured(res, r)) return;
    sendProxy(res, r, await connectorRequest(r, 'GET', r.config.paths.devices));
  }));
  app.get('/api/integrations/nexus-rmm/monitoring', asyncRoute(async (_req, res) => {
    const state = await loadState();
    const r = resolve(state, 'nexusRmm');
    if (!requireConfigured(res, r)) return;
    sendProxy(res, r, await connectorRequest(r, 'GET', r.config.paths.monitoring));
  }));
  app.post('/api/integrations/nexus-rmm/sync', requireMasterAdmin, asyncRoute(async (_req, res) => {
    const state = await loadState();
    const r = resolve(state, 'nexusRmm');
    if (!requireConfigured(res, r)) return;
    const result = await connectorRequest(r, 'GET', r.config.paths.devices);
    if (!result.ok) { sendProxy(res, r, result); return; }
    const devices = extractList(result.data, ['devices', 'items', 'results']);
    const agents = ctx.getAgents();
    const matches = devices.map((d: any) => {
      const host = cleanStr(d?.hostname || d?.name, 300).toLowerCase();
      const agent = agents.find((a) =>
        (d?.id && (a.id === d.id || a.externalId === d.id)) ||
        (host && [a.name, a.hostname].some((n) => cleanStr(n, 300).toLowerCase() === host)));
      return {
        rmmDeviceId: d?.id ?? null, hostname: d?.hostname || d?.name || null,
        horusAgentId: agent?.id || null, matched: !!agent,
      };
    });
    const summary = {
      at: nowIso(), rmmDevices: devices.length,
      matched: matches.filter((m) => m.matched).length,
      unmatched: matches.filter((m) => !m.matched).length, matches,
      note: 'Read-only sync: Nexus RMM devices are matched to Horus agents ' +
        'by id/hostname; nothing in Horus is created or overwritten.',
    };
    await store.mutate((s) => { s.lastSync.nexusRmm = summary; });
    res.json(summary);
  }));
  app.post('/api/integrations/nexus-rmm/actions', requireMasterAdmin, asyncRoute(async (req, res) => {
    const deviceId = cleanStr(req.body?.deviceId, 200);
    const action = cleanStr(req.body?.action, 100);
    if (!deviceId || !action) {
      res.status(400).json({ error: 'deviceId and action are required.' });
      return;
    }
    const state = await loadState();
    const r = resolve(state, 'nexusRmm');
    if (!requireConfigured(res, r)) return;
    // Client idempotency: a double-submit (or a retry after a lost
    // response) with the same key returns the original successful
    // action instead of executing it twice on the device. A prior
    // *failed* attempt does not block a retry with the same key.
    const idempotencyKey = cleanStr(req.body?.idempotencyKey, 200) || null;
    if (idempotencyKey) {
      const prior = [...state.actionLog].reverse().find((entry) =>
        entry.idempotencyKey === idempotencyKey && entry.ok);
      if (prior) { res.status(200).json({ ...prior, duplicate: true }); return; }
    }
    const result = await connectorRequest(r, 'POST', r.config.paths.actions, {
      deviceId, action, params: req.body?.params || {},
      requestedBy: actorOf(req), source: 'eyeofhorus',
      ...(idempotencyKey ? { idempotencyKey } : {}),
    }, idempotencyKey ? { 'idempotency-key': idempotencyKey } : {});
    const log = {
      id: uid('rmm'), at: nowIso(), deviceId, action, by: actorOf(req),
      idempotencyKey,
      ok: result.ok, httpStatus: result.status,
      error: result.ok ? '' : result.error, upstream: result.data,
    };
    await store.mutate((s) => { s.actionLog = [...s.actionLog.slice(-499), log]; });
    if (!result.ok) { sendProxy(res, r, result); return; }
    res.status(202).json(log);
  }));

  // --- NovaMDM / Nexus CRM read-only proxies (phase 55) ---
  // Read-only only: no guessed write/command vocabulary for MDM/CRM.
  app.get('/api/integrations/nova-mdm/devices', asyncRoute(async (_req, res) => {
    const state = await loadState();
    const r = resolve(state, 'novaMdm');
    if (!requireConfigured(res, r)) return;
    sendProxy(res, r, await connectorRequest(r, 'GET', r.config.paths.devices));
  }));
  for (const resource of ['contacts', 'companies', 'deals'] as const) {
    app.get(`/api/integrations/nexus-crm/${resource}`,
      asyncRoute(async (_req, res) => {
        const state = await loadState();
        const r = resolve(state, 'nexusCrm');
        if (!requireConfigured(res, r)) return;
        sendProxy(res, r,
          await connectorRequest(r, 'GET', r.config.paths[resource]));
      }));
  }

  // --- LightNas: Tier 3 backup preset + inventory hook ---
  app.post('/api/integrations/lightnas/backup-preset', requireMasterAdmin,
    asyncRoute(async (req, res) => {
      const endpoint = cleanStr(req.body?.endpoint, 500);
      const bucket = cleanStr(req.body?.bucket, 200);
      if (!endpoint || !bucket) {
        res.status(400).json({ error: 'endpoint (LightNas S3 URL) and bucket are required.' });
        return;
      }
      try {
        const u = new URL(endpoint);
        if (!['http:', 'https:'].includes(u.protocol)) throw new Error('protocol');
      } catch {
        res.status(400).json({ error: 'endpoint must be a valid http(s) S3-compatible URL.' });
        return;
      }
      const preset = {
        endpoint, bucket,
        region: cleanStr(req.body?.region, 100) || 'us-east-1',
        prefix: cleanStr(req.body?.prefix, 200) || 'eyeofhorus/',
      };
      let applied;
      try {
        applied = await applyBackupS3Preset(preset);
      } catch (e: any) {
        res.status(e?.status || 400).json({ error: e?.message || 'Preset refused.' });
        return;
      }
      const record = { ...preset, appliedAt: nowIso(), appliedBy: actorOf(req),
        target: 'lightnas-s3', credentialsConfigured: applied.credentialsConfigured };
      await store.mutate((s) => { s.lightnasBackupPreset = record; });
      res.json({
        ok: true, preset: record, backupConfig: applied.config,
        credentialsConfigured: applied.credentialsConfigured,
        offsite: applied.offsite,
        note: applied.credentialsConfigured
          ? 'Tier 3 backup now targets this LightNas S3 endpoint. Run ' +
            'POST /api/integrations/lightnas/backup-test, then POST /api/backup/run.'
          : 'Preset applied, but BACKUP_S3_ACCESS_KEY / BACKUP_S3_SECRET_KEY ' +
            'are not set in the environment, so uploads will fail until they are.',
      });
    }));
  app.post('/api/integrations/lightnas/backup-test', requireMasterAdmin,
    asyncRoute(async (_req, res) => {
      const result = await testBackupS3Connection();
      res.status(result.ok ? 200 : result.status === 'not_configured' ? 501 : 502)
        .json({ connector: 'lightnas', ...result });
    }));
  app.get('/api/integrations/lightnas/inventory', asyncRoute(async (_req, res) => {
    const state = await loadState();
    const r = resolve(state, 'lightnas');
    if (!requireConfigured(res, r)) return;
    const result = await connectorRequest(r, 'GET', r.config.paths.inventory);
    if (!result.ok) { sendProxy(res, r, result); return; }
    const data = result.data || {};
    const summary = {
      at: nowIso(),
      vms: extractList(data, ['vms', 'virtualMachines']).length,
      containers: extractList(data, ['containers']).length,
      shares: extractList(data, ['shares', 'datasets', 'pools']).length,
      hosts: extractList(data, ['hosts', 'nodes']).length,
      inventory: data,
      note: 'Live inventory as reported by LightNas; Horus stores only this ' +
        'last-sync summary, it does not invent hypervisor/NAS records.',
    };
    await store.mutate((s) => { s.lastSync.lightnas = { ...summary, inventory: undefined }; });
    res.json(summary);
  }));

  // --- NovaCloud deployment surface ---
  app.get('/api/integrations/novacloud/deploy-manifest', (_req, res) => {
    res.json(NOVACLOUD_DEPLOY_MANIFEST);
  });
  app.get('/api/integrations/novacloud/instances', asyncRoute(async (_req, res) => {
    const state = await loadState();
    const r = resolve(state, 'novacloud');
    if (!requireConfigured(res, r)) return;
    sendProxy(res, r, await connectorRequest(r, 'GET', r.config.paths.instances));
  }));
  app.post('/api/integrations/novacloud/provision', requireMasterAdmin,
    asyncRoute(async (req, res) => {
      const name = cleanStr(req.body?.name, 200);
      if (!name) {
        res.status(400).json({ error: 'name is required for the NovaCloud instance.' });
        return;
      }
      const state = await loadState();
      const r = resolve(state, 'novacloud');
      if (!requireConfigured(res, r)) return;
      // Client idempotency: same key + prior success returns the
      // original provisioning instead of creating a second instance.
      const idempotencyKey = cleanStr(req.body?.idempotencyKey, 200) || null;
      if (idempotencyKey) {
        const prior = [...state.deploymentLog].reverse().find((entry) =>
          entry.idempotencyKey === idempotencyKey && entry.ok);
        if (prior) { res.status(200).json({ ...prior, duplicate: true }); return; }
      }
      const payload = {
        name,
        plan: cleanStr(req.body?.plan, 100) || undefined,
        region: cleanStr(req.body?.region, 100) || undefined,
        image: cleanStr(req.body?.image, 200) || 'eyeofhorus',
        manifest: NOVACLOUD_DEPLOY_MANIFEST.name,
        company: CYVERAX_NOVA_BRANDING.company, stack: CYVERAX_NOVA_BRANDING.stack,
        requestedBy: actorOf(req),
        ...(idempotencyKey ? { idempotencyKey } : {}),
      };
      const result = await connectorRequest(r, 'POST', r.config.paths.instances, payload,
        idempotencyKey ? { 'idempotency-key': idempotencyKey } : {});
      const log = {
        id: uid('deploy'), at: nowIso(), name, by: actorOf(req), idempotencyKey,
        ok: result.ok, httpStatus: result.status,
        error: result.ok ? '' : result.error, upstream: result.data,
        manifest: NOVACLOUD_DEPLOY_MANIFEST.name,
      };
      await store.mutate((s) => {
        s.deploymentLog = [...s.deploymentLog.slice(-499), log];
        s.lastSync.novacloud = { at: nowIso(), lastProvision: log };
      });
      if (!result.ok) { sendProxy(res, r, result); return; }
      res.status(202).json(log);
    }));
}
