import express from 'express';
import cors from 'cors';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { GoogleGenAI } from '@google/genai';
import {
  hscEvents,
  hqlSavedQueries,
  evaluateHqlQuery,
  timelineItems,
  entityProfiles,
  detectionRules,
  suppressionRules,
  securityExceptions,
  eventFilters,
  liveQueryPacks,
  attackDiscoveryStories,
  mlAnomalies,
  logSourceHealth,
  dataLifecycles,
  securityContentPacks
} from './services/elasticSecurityService';
import { realThreatFeedService } from './services/realThreatFeedService';
import { initDb } from './server/db/index';
import { loadState, persistState, type StateSnapshot } from './server/db/stateStore';
import {
  verifyCredentials,
  createAuthUser,
  findAuthUserByEmail,
  findAuthUserById,
  issueToken,
  verifyToken,
  seedAdminFromEnv,
} from './server/auth';
import {
  validateProductionEnv,
  installHardening,
  readinessHandler,
  apiNotFound,
  errorHandler,
  installGracefulShutdown,
} from './server/hardening';
import {
  registerComplianceRoutes, getComplianceState, setComplianceState,
  clearComplianceState, getPasswordMinLength,
} from './server/compliance';

const portFromEnv = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;
const PORT = isNaN(portFromEnv) ? 3000 : portFromEnv;

// ---------------------------------------------------------------------------
// API authentication, CORS, and secret handling
//
// Every /api/* route requires a server-issued session token
// (Authorization: Bearer <JWT> from POST /api/auth/login; local accounts
// with argon2-hashed passwords in the database -- see server/auth.ts),
// except:
//   - GET /api/health (public liveness probe, no data),
//   - POST /api/auth/login and /api/auth/register (register is gated:
//     off unless ALLOW_PUBLIC_SIGNUP=true or the email is allowlisted), and
//   - agent endpoints (enroll / heartbeat / inventory / installer scripts),
//     which accept the existing per-agent registration key via the
//     `x-agent-key` header (enroll also accepts the legacy body `key` field
//     the installer scripts already send). A shared enrollment key can be
//     configured with AGENT_ENROLLMENT_KEY for hosts that were not
//     pre-registered in the UI; without a matching per-agent key or that
//     env var, enrollment fails closed with 401.
// CORS is same-origin by default; cross-origin browser access must be
// allowlisted explicitly via CORS_ORIGINS (comma-separated origins).
// ---------------------------------------------------------------------------
const AGENT_ENROLLMENT_KEY = process.env.AGENT_ENROLLMENT_KEY || '';
// Optional operator allowlist. When set, only these accounts may use the
// API (and may self-register). ALLOWED_USER_UIDS matches local account IDs.
const ALLOWED_USER_EMAILS = (process.env.ALLOWED_USER_EMAILS || '')
  .split(',').map((e) => e.trim().toLowerCase()).filter(Boolean);
const ALLOWED_USER_UIDS = (process.env.ALLOWED_USER_UIDS || '')
  .split(',').map((u) => u.trim()).filter(Boolean);
const ALLOW_PUBLIC_SIGNUP = /^(1|true|yes)$/i.test(process.env.ALLOW_PUBLIC_SIGNUP || '');
const CORS_ORIGINS = (process.env.CORS_ORIGINS || '')
  .split(',').map((o) => o.trim()).filter(Boolean);
if (process.env.NODE_ENV !== 'production') {
  CORS_ORIGINS.push('http://localhost:3000', 'http://localhost:5173');
}
const SECRET_MASK = '••••••••';

function generateSecret(prefix: string, bytes = 24): string {
  return `${prefix}${crypto.randomBytes(bytes).toString('base64url')}`;
}

function timingSafeEqualStr(a: unknown, b: unknown): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function maskSecret(value: unknown): string {
  return typeof value === 'string' && value ? SECRET_MASK : '';
}

// Agents: never expose the registration key in list/read responses. The full
// key is returned exactly once, when an authenticated user creates the agent.
function sanitizeAgent(agent: any): any {
  if (!agent || typeof agent !== 'object') return agent;
  const { key, ...rest } = agent;
  return { ...rest, key: key ? `${String(key).substring(0, 8)}…` : '' };
}

// API keys: only a SHA-256 hash is stored; list responses are masked. The
// plaintext token is returned exactly once, at creation time.
function sanitizeApiKey(record: any): any {
  if (!record || typeof record !== 'object') return record;
  const { token, tokenHash, ...rest } = record;
  return { ...rest, token: maskSecret(token || tokenHash) };
}

const INTEGRATION_SECRET_FIELDS: Record<string, string[]> = {
  ldaps: ['bindPassword'],
  saml: ['certificate'],
  jira: ['apiToken'],
  chat: ['slackWebhook', 'teamsWebhook', 'pagerdutyKey'],
};

function sanitizeIntegrations(config: any): any {
  const copy = JSON.parse(JSON.stringify(config || {}));
  for (const [section, fields] of Object.entries(INTEGRATION_SECRET_FIELDS)) {
    if (!copy[section]) continue;
    for (const field of fields) copy[section][field] = maskSecret(copy[section][field]);
  }
  return copy;
}

// Merge an integrations update without letting the masked/empty values the
// UI round-trips overwrite a stored secret. A non-empty, unmasked value is
// treated as a deliberate replacement.
function mergeIntegrations(current: any, update: any): any {
  const merged: any = { ...current };
  for (const [section, values] of Object.entries(update || {})) {
    if (!values || typeof values !== 'object') { merged[section] = values; continue; }
    merged[section] = { ...(current?.[section] || {}), ...(values as any) };
    for (const field of INTEGRATION_SECRET_FIELDS[section] || []) {
      const incoming = (values as any)[field];
      if (!incoming || incoming === SECRET_MASK || /^•+$/.test(String(incoming))) {
        merged[section][field] = current?.[section]?.[field] || '';
      }
    }
  }
  return merged;
}

function sanitizeSystemConfig(config: any): any {
  return { ...config, webhookUrl: maskSecret(config?.webhookUrl) };
}

// Lazy initialize Gemini API client
let aiClient: GoogleGenAI | null = null;
function getAiClient(): GoogleGenAI | null {
  if (!aiClient) {
    const key = process.env.GEMINI_API_KEY;
    if (key) {
      aiClient = new GoogleGenAI({ apiKey: key });
    }
  }
  return aiClient;
}

// Active state storage (Clean initial state)
let stats = {
  totalAlerts: 0,
  level12Alerts: 0,
  authFailure: 0
};

let alertsEvolution: Array<{ name: string; count: number }> = [];

let mitreAttck: Array<{ name: string; value: number }> = [];

let topAgents: Array<{ name: string; value: number }> = [];

let topAgentsEvolution: Array<Record<string, any>> = [];

let securityAlerts: any[] = [];

let agents: any[] = [];

// Persistent storage configuration
const PERSISTENCE_DIR = path.join(process.cwd(), 'data');
const AGENTS_PERSISTENCE_FILE = path.join(PERSISTENCE_DIR, 'persisted_agents.json');
const INVENTORIES_PERSISTENCE_FILE = path.join(PERSISTENCE_DIR, 'persisted_inventories.json');

// One-time import of the pre-database JSON persistence files
// (data/persisted_agents.json / persisted_inventories.json), used only when
// the database has no state yet. After that the database is authoritative.
function importLegacyJsonState() {
  try {
    if (fs.existsSync(AGENTS_PERSISTENCE_FILE)) {
      const loaded = JSON.parse(fs.readFileSync(AGENTS_PERSISTENCE_FILE, 'utf8'));
      if (Array.isArray(loaded) && loaded.length > 0) {
        agents = loaded;
        // Rotate the well-known placeholder keys that shipped in the repo so
        // they can no longer be used to enroll/heartbeat as a seeded agent.
        const placeholderKeys = new Set([
          'eoh_reg_prod_web01', 'eoh_reg_dc_prod02', 'eoh_reg_macos_03', 'eoh_reg_default'
        ]);
        for (const a of agents) {
          if (placeholderKeys.has(a.key)) a.key = generateSecret('eoh_reg_');
        }
      }
    }
    if (fs.existsSync(INVENTORIES_PERSISTENCE_FILE)) {
      inventories = JSON.parse(fs.readFileSync(INVENTORIES_PERSISTENCE_FILE, 'utf8')) || {};
    }
  } catch (e) {
    console.warn('Error importing legacy persisted agents file:', e);
  }
}

let vulnerabilities: any[] = [];

let fimEvents: any[] = [];

let mitreItems: any[] = [];

let cases: any[] = [];

let soarPlaybooks: any[] = [];

let users: any[] = [];

let roles = [
  { id: 'r1', name: 'Administrator', description: 'Full access to all modules and settings', policyIds: ['p1', 'p2', 'p3', 'p4'] },
  { id: 'r2', name: 'Security Analyst', description: 'Access to security events and dashboards', policyIds: ['p1', 'p2'] },
  { id: 'r3', name: 'Auditor', description: 'Read-only access to logs and reports', policyIds: ['p1'] },
];

let policies = [
  { id: 'p1', resource: 'read:events', description: 'Allows reading security events' },
  { id: 'p2', resource: 'write:remediation', description: 'Allows executing remediation actions' },
  { id: 'p3', resource: 'read:users', description: 'Allows viewing user lists' },
  { id: 'p4', resource: 'admin:system', description: 'Full system administration' },
];

let rules: any[] = [];

let decoders: any[] = [];

let cdbLists: any[] = [];

let ipLists = {
  blacklist: [] as string[],
  whitelist: [] as string[]
};

// Wazuh SCA CIS Compliance Data
let scaPolicies: any[] = [];

// Huntress Persistent Footholds Data
let persistentFootholds: any[] = [];

// Huntress Ransomware Canary Honeypot Traps
let ransomwareCanaries: any[] = [];

// Webroot Web Threat Shield & DNS Filter Logs
let dnsQueryLogs: any[] = [];

// Webroot / Eye of Horus Global Threat Intelligence Hash Database
let threatIntelHashes: any[] = [];


let systemConfig = {
  serverName: '',
  alertThresholdLevel: 7,
  autoAcknowledgeLowLevel: false,
  logRetentionDays: 90,
  syslogPort: 514,
  webhookUrl: process.env.WEBHOOK_URL || '',
  webhookEnabled: false,
  emailNotifications: false,
  adminEmail: ''
};

let apiKeys: any[] = [];

let integrationsConfig = {
  ldaps: {
    serverUrl: '',
    port: '636',
    bindDn: '',
    bindPassword: process.env.LDAPS_BIND_PASSWORD || '',
    baseDn: '',
    userSearchFilter: '(&(objectClass=user)(sAMAccountName={0}))',
    groupSearchFilter: '(&(objectClass=group)(member={0}))',
    sslMode: 'require_tls',
    syncSchedule: 'every_30m',
    enabled: false
  },
  saml: {
    idpEntityId: '',
    ssoUrl: '',
    issuer: '',
    certificate: process.env.SAML_IDP_CERTIFICATE || '',
    scimEnabled: false,
    enabled: false
  },
  jira: {
    siteUrl: '',
    userEmail: '',
    apiToken: process.env.JIRA_API_TOKEN || '',
    projectKey: '',
    issueType: '',
    minAlertLevel: '12',
    autoTicket: false
  },
  chat: {
    slackWebhook: process.env.SLACK_WEBHOOK_URL || '',
    teamsWebhook: process.env.TEAMS_WEBHOOK_URL || '',
    pagerdutyKey: process.env.PAGERDUTY_KEY || '',
    minAlertLevel: '10',
    enabled: false
  },
  syslog: {
    forwardHost: '',
    port: '514',
    protocol: 'TLS',
    format: 'RFC5424',
    enabled: false
  }
};

let inventories: Record<string, any> = {};

// ---------------------------------------------------------------------------
// Database-backed state (PostgreSQL primary; SQL Server / MySQL / SQLite
// supported -- see server/db/). In-memory collections stay the read model;
// every mutation is written through to the DB and reloaded on boot.
// ---------------------------------------------------------------------------
function replaceArrayContents(target: any[], items: any[] | undefined) {
  if (!Array.isArray(items)) return;
  target.length = 0;
  target.push(...items);
}

function snapshotState(): StateSnapshot {
  return {
    collections: {
      agents,
      securityAlerts,
      vulnerabilities,
      fimEvents,
      mitreItems,
      cases,
      soarPlaybooks,
      users,
      roles,
      policies,
      rules,
      decoders,
      cdbLists,
      scaPolicies,
      persistentFootholds,
      ransomwareCanaries,
      dnsQueryLogs,
      threatIntelHashes,
      apiKeys,
      hscEvents,
      hqlSavedQueries,
      timelineItems,
      entityProfiles,
      detectionRules,
      suppressionRules,
      securityExceptions,
      eventFilters,
      liveQueryPacks,
      attackDiscoveryStories,
      mlAnomalies,
      logSourceHealth,
      dataLifecycles,
      securityContentPacks,
    },
    kv: {
      dashboard: { stats, alertsEvolution, mitreAttck, topAgents, topAgentsEvolution },
      ipLists,
      systemConfig,
      integrationsConfig,
      inventories,
      compliance: getComplianceState(),
    },
  };
}

// Records seeded by older builds (demo events/profiles/rules/packs) must not
// survive in an existing database now that seed data is removed. Only the
// exact well-known seed IDs are dropped; operator-created records are kept.
const LEGACY_SEED_IDS = new Set([
  'hsc-evt-101', 'hsc-evt-102', 'hsc-evt-103', 'hsc-evt-104', 'hsc-evt-105',
  'hsc-evt-106', 'hsc-evt-107', 'hsc-evt-108',
  'hql-q1', 'hql-q2', 'hql-q3', 'hql-q4',
  'tl-1', 'tl-2', 'tl-3', 'tl-4', 'tl-5', 'tl-6', 'tl-7', 'tl-8',
  'ent-usr-1', 'ent-usr-2', 'ent-hst-1', 'ent-hst-2',
  'hr-101', 'hr-102', 'hr-103', 'hr-104',
  'sup-1', 'sup-2', 'sup-3', 'exc-1', 'exc-2', 'ef-1', 'ef-2', 'ef-3',
  'lqp-1', 'lqp-2', 'lqp-3', 'HD-9831',
  'mla-1', 'mla-2', 'mla-3', 'mla-4',
  'src-1', 'src-2', 'src-3', 'src-4',
  'pack-win', 'pack-m365', 'pack-aws', 'pack-ransom', 'pack-linux', 'pack-hipaa',
]);
function withoutLegacySeeds(items: any[] | undefined): any[] | undefined {
  if (!Array.isArray(items)) return items;
  return items.filter((item) => !LEGACY_SEED_IDS.has(item?.id));
}

function applyState(snapshot: StateSnapshot) {
  const c = snapshot.collections || {};
  for (const key of Object.keys(c)) c[key] = withoutLegacySeeds(c[key]) as any;
  // Collections with no creation/ingestion path in the current API could
  // only have been populated by seed/demo data in older builds.
  for (const key of ['mitreItems', 'soarPlaybooks', 'scaPolicies', 'persistentFootholds',
    'ransomwareCanaries', 'dnsQueryLogs', 'threatIntelHashes', 'hscEvents', 'entityProfiles',
    'eventFilters', 'liveQueryPacks', 'attackDiscoveryStories', 'mlAnomalies',
    'logSourceHealth', 'dataLifecycles', 'securityContentPacks']) {
    if (Array.isArray(c[key])) c[key] = [];
  }
  if (Array.isArray(c.agents)) agents = c.agents;
  if (Array.isArray(c.securityAlerts)) securityAlerts = c.securityAlerts;
  if (Array.isArray(c.vulnerabilities)) vulnerabilities = c.vulnerabilities;
  if (Array.isArray(c.fimEvents)) fimEvents = c.fimEvents;
  if (Array.isArray(c.mitreItems)) mitreItems = c.mitreItems;
  if (Array.isArray(c.cases)) cases = c.cases;
  if (Array.isArray(c.soarPlaybooks)) soarPlaybooks = c.soarPlaybooks;
  if (Array.isArray(c.users)) users = c.users;
  if (Array.isArray(c.roles)) roles = c.roles;
  if (Array.isArray(c.policies)) policies = c.policies;
  if (Array.isArray(c.rules)) rules = c.rules;
  if (Array.isArray(c.decoders)) decoders = c.decoders;
  if (Array.isArray(c.cdbLists)) cdbLists = c.cdbLists;
  if (Array.isArray(c.scaPolicies)) scaPolicies = c.scaPolicies;
  if (Array.isArray(c.persistentFootholds)) persistentFootholds = c.persistentFootholds;
  if (Array.isArray(c.ransomwareCanaries)) ransomwareCanaries = c.ransomwareCanaries;
  if (Array.isArray(c.dnsQueryLogs)) dnsQueryLogs = c.dnsQueryLogs;
  if (Array.isArray(c.threatIntelHashes)) threatIntelHashes = c.threatIntelHashes;
  if (Array.isArray(c.apiKeys)) apiKeys = c.apiKeys;
  replaceArrayContents(hscEvents, c.hscEvents);
  replaceArrayContents(hqlSavedQueries, c.hqlSavedQueries);
  replaceArrayContents(timelineItems, c.timelineItems);
  replaceArrayContents(entityProfiles, c.entityProfiles);
  replaceArrayContents(detectionRules, c.detectionRules);
  replaceArrayContents(suppressionRules, c.suppressionRules);
  replaceArrayContents(securityExceptions, c.securityExceptions);
  replaceArrayContents(eventFilters, c.eventFilters);
  replaceArrayContents(liveQueryPacks, c.liveQueryPacks);
  replaceArrayContents(attackDiscoveryStories, c.attackDiscoveryStories);
  replaceArrayContents(mlAnomalies, c.mlAnomalies);
  replaceArrayContents(logSourceHealth, c.logSourceHealth);
  replaceArrayContents(dataLifecycles, c.dataLifecycles);
  replaceArrayContents(securityContentPacks, c.securityContentPacks);

  const kv = snapshot.kv || {};
  if (kv.dashboard) {
    stats = kv.dashboard.stats || stats;
    alertsEvolution = kv.dashboard.alertsEvolution || [];
    mitreAttck = kv.dashboard.mitreAttck || [];
    topAgents = kv.dashboard.topAgents || [];
    topAgentsEvolution = kv.dashboard.topAgentsEvolution || [];
  }
  if (kv.ipLists) ipLists = kv.ipLists;
  if (kv.systemConfig) systemConfig = { ...systemConfig, ...kv.systemConfig };
  if (kv.integrationsConfig) integrationsConfig = kv.integrationsConfig;
  // Scrub the exact invented defaults older builds persisted, so an
  // existing database does not keep presenting them as configuration.
  const inventedDefaults = new Set([
    'EyeOfHorus-Primary-01', 'admin@cyverax.com', 'ldaps://dc01.cyverax.internal',
    'CN=SIEM-Service,OU=ServiceAccounts,DC=cyverax,DC=com', 'OU=Employees,DC=cyverax,DC=com',
    'https://okta.cyverax.com/app/exk1293847/sso/saml',
    'https://okta.cyverax.com/app/exk1293847/sso/saml/login',
    'urn:eyeofhorus:siem:cyverax-prod', 'https://cyverax-sec.atlassian.net',
    'security-ops@cyverax.com', 'syslog.cyverax.internal'
  ]);
  const scrubInvented = (obj: any) => {
    if (!obj || typeof obj !== 'object') return;
    for (const key of Object.keys(obj)) {
      if (typeof obj[key] === 'string' && inventedDefaults.has(obj[key])) obj[key] = '';
      else scrubInvented(obj[key]);
    }
  };
  scrubInvented(systemConfig);
  scrubInvented(integrationsConfig);
  if (kv.compliance) setComplianceState(kv.compliance);
  if (kv.inventories) {
    inventories = kv.inventories;
    // securityPosture/registry were only ever written by the removed
    // fabricated agent scan; they are not real inventory.
    for (const inv of Object.values(inventories)) {
      if (inv && typeof inv === 'object') {
        delete (inv as any).securityPosture;
        delete (inv as any).registry;
      }
    }
  }
}

/** Write the current in-memory state through to the database. */
function saveState(): Promise<void> {
  return persistState(snapshotState());
}

async function initStateFromDb() {
  await initDb();
  const stored = await loadState();
  if (stored) {
    applyState(stored);
    console.log('[Eyeofhorus] State loaded from database.');
  } else {
    importLegacyJsonState();
    await saveState();
    console.log('[Eyeofhorus] Database initialized with current state.');
  }
  const seededAdmin = await seedAdminFromEnv();
  if (seededAdmin) ensureDirectoryUser(seededAdmin, 'r1');
}

// Keep the Users directory (Admin > Users) in step with auth accounts.
function ensureDirectoryUser(account: { id: string; email: string; name: string }, roleId: string) {
  if (!users.some((u) => String(u.email || '').toLowerCase() === account.email.toLowerCase())) {
    users.push({ id: account.id, name: account.name, email: account.email, roleId });
    saveState();
  }
}

async function startServer() {
  validateProductionEnv();
  await initStateFromDb();
  const app = express();
  // Security headers, structured logging, rate limiting, body size limits
  // (includes the JSON/urlencoded parsers) -- see server/hardening.ts.
  installHardening(app);
  app.use(cors({
    origin: (origin, callback) => {
      // Same-origin / non-browser requests send no Origin (or one the
      // browser does not gate on CORS); cross-origin browser access must
      // be allowlisted via CORS_ORIGINS.
      if (!origin || CORS_ORIGINS.includes(origin)) return callback(null, true);
      return callback(null, false);
    },
    credentials: false,
  }));

  // Write-through persistence: after any successful mutating /api request,
  // store the full state snapshot in the database before the response is
  // flushed, so a restart never loses acknowledged changes.
  app.use('/api', (req: any, res: any, next: any) => {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
    const originalEnd = res.end.bind(res);
    let persisted = false;
    res.end = (...args: any[]) => {
      if (persisted || res.statusCode >= 400) return originalEnd(...args);
      persisted = true;
      saveState()
        .catch((e) => console.error('[Eyeofhorus] State persistence failed:', e))
        .finally(() => originalEnd(...args));
    };
    return next();
  });

  // Authentication for every /api/* route (see notes at top of file).
  app.use('/api', async (req: any, res: any, next: any) => {
    if (req.method === 'GET' && (req.path === '/health' || req.path === '/ready')) return next();
    if (req.method === 'POST' && (req.path === '/auth/login' || req.path === '/auth/register')) return next();

    const agentKey = req.get('x-agent-key') || '';
    const isAgentRoute =
      (req.method === 'POST' && req.path === '/agents/enroll') ||
      (req.method === 'POST' && /^\/agents\/[^/]+\/heartbeat$/.test(req.path)) ||
      (/^\/agents\/[^/]+\/inventory$/.test(req.path)) ||
      (req.method === 'GET' && (req.path === '/agent-installer.sh' || req.path === '/agent-installer.ps1'));

    if (isAgentRoute) {
      const presented = agentKey || (req.path === '/agents/enroll' ? req.body?.key : '') || '';
      const inventoryOrHeartbeatId = /^\/agents\/([^/]+)\/(?:heartbeat|inventory)$/.exec(req.path)?.[1];
      const matchesGlobal = !!AGENT_ENROLLMENT_KEY && timingSafeEqualStr(presented, AGENT_ENROLLMENT_KEY);
      const matchesAgent = inventoryOrHeartbeatId
        ? agents.some((a) => (a.id === inventoryOrHeartbeatId || a.name === inventoryOrHeartbeatId) && timingSafeEqualStr(presented, a.key))
        : agents.some((a) => timingSafeEqualStr(presented, a.key));
      if (matchesGlobal || matchesAgent) {
        req.auth = { agent: true, viaGlobalKey: matchesGlobal && !matchesAgent };
        return next();
      }
      // Fall through to Bearer auth so a signed-in operator (and the UI's
      // inventory calls) can use these routes too.
    }

    const authHeader = req.get('authorization') || '';
    const bearer = /^Bearer\s+(.+)$/i.exec(authHeader)?.[1];
    if (!bearer) {
      res.setHeader('WWW-Authenticate', 'Bearer');
      return res.status(401).json({ error: 'Unauthorized: session token required' });
    }
    try {
      const payload = await verifyToken(bearer.trim());
      const account = await findAuthUserById(payload.sub);
      if (!account || account.disabled) throw new Error('Account no longer active');
      if ((ALLOWED_USER_EMAILS.length || ALLOWED_USER_UIDS.length) &&
          !ALLOWED_USER_UIDS.includes(account.id) &&
          !ALLOWED_USER_EMAILS.includes(account.email.toLowerCase())) {
        return res.status(403).json({ error: 'Forbidden: account is not an authorized operator' });
      }
      req.auth = { uid: account.id, email: account.email, role: account.role };
      return next();
    } catch {
      res.setHeader('WWW-Authenticate', 'Bearer');
      return res.status(401).json({ error: 'Unauthorized: invalid or expired token' });
    }
  });

  // REST API Routes

  // Reset / Clear Data
  app.post('/api/reset-data', (req, res) => {
    stats = { totalAlerts: 0, level12Alerts: 0, authFailure: 0 };
    alertsEvolution = [];
    mitreAttck = [];
    topAgents = [];
    topAgentsEvolution = [];
    securityAlerts = [];
    agents = [];
    vulnerabilities = [];
    fimEvents = [];
    mitreItems = [];
    cases = [];
    soarPlaybooks = [];
    users = [];
    rules = [];
    decoders = [];
    cdbLists = [];
    ipLists = { blacklist: [], whitelist: [] };
    scaPolicies = [];
    persistentFootholds = [];
    ransomwareCanaries = [];
    dnsQueryLogs = [];
    threatIntelHashes = [];
    inventories = {};
    clearComplianceState();
    for (const collection of [hscEvents, hqlSavedQueries, timelineItems, entityProfiles,
      detectionRules, suppressionRules, securityExceptions, eventFilters, liveQueryPacks,
      attackDiscoveryStories, mlAnomalies, logSourceHealth, dataLifecycles, securityContentPacks]) {
      collection.length = 0;
    }
    res.json({ success: true, message: 'All telemetry logs and runtime events reset successfully.' });
  });

  // Health
  app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', time: new Date().toISOString(), server: systemConfig.serverName });
  });

  // Readiness: process is up AND the database answers (see hardening.ts).
  app.get('/api/ready', readinessHandler);

  // --- Local operator authentication ---
  const loginAttempts = new Map<string, { count: number; resetAt: number }>();
  function loginRateLimited(key: string): boolean {
    const now = Date.now();
    const entry = loginAttempts.get(key);
    if (!entry || entry.resetAt < now) {
      loginAttempts.set(key, { count: 1, resetAt: now + 15 * 60 * 1000 });
      return false;
    }
    entry.count += 1;
    return entry.count > 20;
  }

  app.post('/api/auth/login', async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }
    if (loginRateLimited(`${req.ip}:${email}`)) {
      return res.status(429).json({ error: 'Too many failed attempts. Please wait a moment and try again.' });
    }
    const account = await verifyCredentials(email, password);
    if (!account) {
      return res.status(401).json({ error: 'Invalid security credentials. Please check your email and password.' });
    }
    if ((ALLOWED_USER_EMAILS.length || ALLOWED_USER_UIDS.length) &&
        !ALLOWED_USER_UIDS.includes(account.id) &&
        !ALLOWED_USER_EMAILS.includes(account.email.toLowerCase())) {
      return res.status(403).json({ error: 'Forbidden: account is not an authorized operator' });
    }
    const token = await issueToken(account);
    res.json({ token, user: { email: account.email, name: account.name, uid: account.id, role: account.role } });
  });

  app.post('/api/auth/register', async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const name = String(req.body?.name || '').trim();
    if (!ALLOW_PUBLIC_SIGNUP && !ALLOWED_USER_EMAILS.includes(email)) {
      return res.status(403).json({
        error: 'Registration is disabled. Please contact your administrator for an operator account.',
      });
    }
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    if (password.length < getPasswordMinLength()) {
      return res.status(400).json({ error: `Password must be at least ${getPasswordMinLength()} characters long.` });
    }
    if (await findAuthUserByEmail(email)) {
      return res.status(409).json({ error: 'An operator account with this email address already exists.' });
    }
    const account = await createAuthUser({ email, password, name: name || undefined, role: 'operator' });
    ensureDirectoryUser(account, 'r2');
    const token = await issueToken(account);
    res.status(201).json({ token, user: { email: account.email, name: account.name, uid: account.id, role: account.role } });
  });

  app.get('/api/auth/me', async (req: any, res) => {
    const account = await findAuthUserById(req.auth?.uid || '');
    if (!account) return res.status(401).json({ error: 'Unauthorized: invalid or expired token' });
    res.json({ user: { email: account.email, name: account.name, uid: account.id, role: account.role } });
  });

  app.post('/api/auth/logout', (req, res) => {
    // Stateless JWT session: the client discards the token.
    res.json({ success: true });
  });

  // Dashboard: every figure is derived from alerts actually stored;
  // there are no seeded or extrapolated counters.
  app.get('/api/dashboard', (req, res) => {
    const byTactic = new Map<string, number>();
    const byAgent = new Map<string, number>();
    const byMonth = new Map<string, number>();
    for (const alert of securityAlerts) {
      if (alert.tactic) byTactic.set(alert.tactic, (byTactic.get(alert.tactic) || 0) + 1);
      const agentName = alert.agentName || alert.agent;
      if (agentName) byAgent.set(agentName, (byAgent.get(agentName) || 0) + 1);
      const when = alert.timestamp ? new Date(String(alert.timestamp).replace(' ', 'T')) : null;
      if (when && !isNaN(when.getTime())) {
        const month = when.toLocaleString('en-US', { month: 'short' });
        byMonth.set(month, (byMonth.get(month) || 0) + 1);
      }
    }
    res.json({
      stats: {
        totalAlerts: securityAlerts.length,
        level12Alerts: securityAlerts.filter(a => Number(a.level) >= 12).length,
        authFailure: securityAlerts.filter(a =>
          String(a.technique || '').startsWith('T1110') ||
          /failed (password|login|logon)|authentication_failed/i.test(`${a.description || ''} ${a.rule || ''}`)
        ).length
      },
      alertsEvolution: Array.from(byMonth, ([name, count]) => ({ name, count })),
      mitreAttck: Array.from(byTactic, ([name, value]) => ({ name, value })),
      topAgents: Array.from(byAgent, ([name, value]) => ({ name, value }))
        .sort((a, b) => b.value - a.value),
      topAgentsEvolution: [],
      securityAlerts
    });
  });

  // Security Events
  app.get('/api/security-events', (req, res) => {
    const { level, agent, search } = req.query;
    let filtered = [...securityAlerts];
    if (level) {
      filtered = filtered.filter(a => a.level >= Number(level));
    }
    if (agent) {
      filtered = filtered.filter(a => a.agentName?.toLowerCase().includes(String(agent).toLowerCase()) || a.agentId === agent);
    }
    if (search) {
      const q = String(search).toLowerCase();
      filtered = filtered.filter(a => 
        a.description.toLowerCase().includes(q) || 
        a.rule.toLowerCase().includes(q) || 
        a.technique.toLowerCase().includes(q) ||
        a.tactic.toLowerCase().includes(q)
      );
    }
    res.json(filtered);
  });

  app.post('/api/security-events', (req, res) => {
    const newAlert = {
      id: String(Date.now()),
      time: new Date().toTimeString().split(' ')[0],
      timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
      agentId: req.body.agentId || '',
      agentName: req.body.agentName || '',
      technique: req.body.technique || '',
      tactic: req.body.tactic || '',
      description: req.body.description || '',
      level: Number(req.body.level) || 0,
      ruleId: req.body.ruleId || '',
      rule: req.body.rule || '',
      agent: req.body.agentName || '',
      Mitre: req.body.technique || ''
    };
    securityAlerts.unshift(newAlert);
    stats.totalAlerts += 1;
    if (newAlert.level >= 12) stats.level12Alerts += 1;
    res.status(201).json(newAlert);
  });

  app.delete('/api/security-events/:id', (req, res) => {
    securityAlerts = securityAlerts.filter(a => a.id !== req.params.id);
    res.json({ success: true });
  });

  // Vulnerabilities
  app.get('/api/vulnerabilities', (req, res) => {
    res.json(vulnerabilities);
  });

  app.post('/api/vulnerabilities', (req, res) => {
    if (!req.body.cve) {
      return res.status(400).json({ error: 'cve is required; vulnerability records are not generated.' });
    }
    const newVuln = {
      id: String(Date.now()),
      cve: req.body.cve,
      severity: req.body.severity || '',
      package: req.body.package || '',
      affected_agents: Number(req.body.affected_agents) || 0,
      status: req.body.status || ''
    };
    vulnerabilities.unshift(newVuln);
    res.status(201).json(newVuln);
  });

  app.put('/api/vulnerabilities/:id', (req, res) => {
    const index = vulnerabilities.findIndex(v => v.id === req.params.id);
    if (index !== -1) {
      vulnerabilities[index] = { ...vulnerabilities[index], ...req.body };
      res.json(vulnerabilities[index]);
    } else {
      res.status(404).json({ error: 'Vulnerability not found' });
    }
  });

  // FIM
  app.get('/api/fim', (req, res) => {
    res.json(fimEvents);
  });

  app.post('/api/fim', (req, res) => {
    const newFim = {
      id: String(Date.now()),
      timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
      agent: req.body.agent || '',
      type: req.body.type || '',
      path: req.body.path || ''
    };
    fimEvents.unshift(newFim);
    res.status(201).json(newFim);
  });

  // MITRE: derived from alerts actually stored, grouped by tactic/technique.
  app.get('/api/mitre', (req, res) => {
    const grouped = new Map<string, any>();
    for (const alert of securityAlerts) {
      if (!alert.tactic && !alert.technique) continue;
      const key = `${alert.tactic || ''}|${alert.technique || ''}`;
      const existing = grouped.get(key);
      if (existing) existing.alerts += 1;
      else grouped.set(key, {
        id: key,
        tactic: alert.tactic || '',
        technique: alert.technique || '',
        alerts: 1
      });
    }
    res.json(Array.from(grouped.values()));
  });

  // There is no agent-side scanner: the server cannot inspect endpoints,
  // so scan requests are answered honestly instead of fabricating events,
  // vulnerabilities, FIM entries, scores, or inventory.
  function agentScanNotImplemented(res: any) {
    return res.status(501).json({
      success: false,
      configured: false,
      source: 'none',
      scanResult: null,
      error: 'Agent scanning is not implemented: no agent-side scanner is connected, so no scan results exist.'
    });
  }

  // Actions with no real execution path (no agent command channel, no
  // third-party integration connected) fail honestly instead of flipping
  // a flag and claiming the endpoint was acted on.
  function notImplemented(res: any, feature: string) {
    return res.status(501).json({
      success: false,
      configured: false,
      source: 'none',
      error: `${feature} is not implemented: no connected integration or agent command channel can perform it.`
    });
  }

  // Agents

  app.get('/api/agents', (req, res) => {
    res.json(agents.map(sanitizeAgent));
  });

  // Live Agent Enrollment from Bash / PowerShell script
  app.post('/api/agents/enroll', (req, res) => {
    const { name, hostname, ip, os, key, hardware, version } = req.body;
    const resolvedName = name || hostname || '';
    if (!resolvedName) {
      return res.status(400).json({ error: 'name or hostname is required for enrollment.' });
    }
    // Only what the enrolling host reported (or its real source address).
    const resolvedIp = ip || req.ip || '';
    const resolvedOs = os || '';
    // Auth middleware already verified the presented key. If the shared
    // enrollment key was used, mint a fresh per-agent key instead of
    // storing the shared secret on the agent record.
    const presentedKey = (req as any).auth?.viaGlobalKey ? '' : (key || req.get('x-agent-key') || '');
    const resolvedKey = presentedKey || generateSecret('eoh_reg_');

    // Check if agent with same name or key already exists
    let existingIndex = agents.findIndex(a => 
      (a.name && a.name.toLowerCase() === resolvedName.toLowerCase()) || 
      (a.key && a.key === resolvedKey)
    );

    let assignedAgent: any;

    if (existingIndex !== -1) {
      agents[existingIndex] = {
        ...agents[existingIndex],
        ip: resolvedIp,
        os: resolvedOs,
        status: 'Active',
        version: version || agents[existingIndex].version || '',
        lastSeen: new Date().toISOString()
      };
      assignedAgent = agents[existingIndex];
    } else {
      const newId = `00${agents.length + 1}`;
      assignedAgent = {
        id: newId,
        name: resolvedName,
        ip: resolvedIp,
        os: resolvedOs,
        version: version || '',
        status: 'Active',
        dateAdded: new Date().toISOString().split('T')[0],
        key: resolvedKey,
        lastSeen: new Date().toISOString()
      };
      agents.unshift(assignedAgent);
    }

    // Inventory contains only what the enrolling host reported; unknown
    // categories stay empty until the agent posts real inventory.
    const reportedHardware: any[] = [];
    if (hardware?.cpuName || hardware?.cores) {
      reportedHardware.push({
        type: 'CPU',
        name: hardware?.cpuName || '',
        cores: hardware?.cores || '',
        threads: hardware?.threads || '',
        total: hardware?.cores ? `${hardware.cores} Cores` : '',
        used: ''
      });
    }
    if (hardware?.ram) {
      reportedHardware.push({ type: 'RAM', name: '', cores: '', threads: '', total: hardware.ram, used: '' });
    }
    if (hardware?.disk) {
      reportedHardware.push({ type: 'Disk', name: '', cores: '', threads: '', total: hardware.disk, used: '' });
    }
    inventories[assignedAgent.id] = {
      hardware: reportedHardware,
      network: resolvedIp
        ? [{ interface: '', type: '', address: resolvedIp, mac: '', gateway: '' }]
        : [],
      packages: Array.isArray(req.body.packages) ? req.body.packages : [],
      processes: Array.isArray(req.body.processes) ? req.body.processes : []
    };
    saveState();

    // Add security alert for new enrollment
    const alertTime = new Date().toTimeString().split(' ')[0];
    securityAlerts.unshift({
      id: String(Date.now()),
      time: alertTime,
      timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
      agentId: assignedAgent.id,
      agentName: assignedAgent.name,
      technique: '',
      tactic: 'Agent Enrollment',
      description: `Endpoint "${assignedAgent.name}"${assignedAgent.ip ? ` (${assignedAgent.ip})` : ''} enrolled.`,
      level: 3,
      ruleId: '80100',
      rule: 'Endpoint Agent Registration Succeeded',
      agent: assignedAgent.name,
      Mitre: ''
    });

    res.status(201).json({
      success: true,
      agent: sanitizeAgent(assignedAgent),
      agentId: assignedAgent.id,
      message: 'Agent successfully enrolled',
      scanResult: null
    });
  });

  // Heartbeat ping from live agent
  app.post('/api/agents/:id/heartbeat', (req, res) => {
    const agent = agents.find(a => a.id === req.params.id || a.name === req.params.id);
    if (!agent) {
      return res.status(404).json({ error: 'Agent not registered' });
    }
    agent.lastSeen = new Date().toISOString();
    agent.status = 'Active';
    saveState();
    res.json({ success: true, status: 'Active', lastSeen: agent.lastSeen });
  });

  app.post('/api/agents', (req, res) => {
    if (!req.body.name) {
      return res.status(400).json({ error: 'name is required to register an agent.' });
    }
    const registrationKey = generateSecret('eoh_reg_');
    const newAgent = {
      id: `00${agents.length + 1}`,
      name: req.body.name,
      ip: req.body.ip || '',
      os: req.body.os || '',
      version: req.body.version || '',
      // Pre-registered only: it has not connected yet.
      status: 'Never connected',
      dateAdded: new Date().toISOString().split('T')[0],
      key: registrationKey,
      lastSeen: null as string | null
    };
    agents.unshift(newAgent);
    inventories[newAgent.id] = { hardware: [], network: [], packages: [], processes: [] };
    saveState();
    res.status(201).json({ ...newAgent, scanResult: null });
  });

  app.post('/api/agents/:id/scan', (req, res) => {
    const agent = agents.find(a => a.id === req.params.id);
    if (!agent) {
      return res.status(404).json({ error: 'Agent not found' });
    }
    return agentScanNotImplemented(res);
  });

  app.put('/api/agents/:id', (req, res) => {
    const idx = agents.findIndex(a => a.id === req.params.id);
    if (idx !== -1) {
      const { key: _ignoredKey, id: _ignoredId, ...updates } = req.body || {};
      agents[idx] = { ...agents[idx], ...updates };
      saveState();
      res.json(sanitizeAgent(agents[idx]));
    } else {
      res.status(404).json({ error: 'Agent not found' });
    }
  });

  app.post('/api/agents/:id/isolate', (req, res) => {
    const agent = agents.find(a => a.id === req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    return notImplemented(res, 'Endpoint isolation');
  });

  app.post('/api/agents/:id/xdr-action', (req, res) => {
    const agent = agents.find(a => a.id === req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    const { action, target } = req.body;

    if (action !== 'block_ip') {
      // kill_process / quarantine_file / flush_dns would have to run on
      // the endpoint; there is no agent command channel to run them.
      return notImplemented(res, `XDR action '${action || ''}'`);
    }
    if (!target) {
      return res.status(400).json({ error: 'target IP is required for block_ip.' });
    }
    if (!ipLists.blacklist.includes(target)) {
      ipLists.blacklist.unshift(target);
      const blacklistCdb = cdbLists.find(c => c.id === 'cdb-1' || c.name === 'blacklisted-ips');
      if (blacklistCdb) {
        blacklistCdb.entries = ipLists.blacklist;
        blacklistCdb.entriesCount = ipLists.blacklist.length;
      }
    }
    const alert = {
      id: String(Date.now()),
      time: new Date().toTimeString().split(' ')[0],
      timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
      agentId: agent.id,
      agentName: agent.name,
      technique: '',
      tactic: 'XDR Active Response',
      description: `IP '${target}' added to the server blacklist. No endpoint firewall push is configured.`,
      level: 12,
      ruleId: '90300',
      rule: 'IP Added to Server Blacklist',
      agent: agent.name,
      Mitre: ''
    };
    securityAlerts.unshift(alert);
    res.json({ success: true, action, target, agent: sanitizeAgent(agent), alert });
  });

  // IP Blacklist & Whitelist Routes
  app.get('/api/ip-lists', (req, res) => {
    res.json(ipLists);
  });

  app.post('/api/ip-lists/blacklist', (req, res) => {
    const { ip } = req.body;
    if (ip && !ipLists.blacklist.includes(ip)) {
      ipLists.blacklist.unshift(ip);
      const blacklistCdb = cdbLists.find(c => c.id === 'cdb-1' || c.name === 'blacklisted-ips');
      if (blacklistCdb) {
        blacklistCdb.entries = ipLists.blacklist;
        blacklistCdb.entriesCount = ipLists.blacklist.length;
      }
      // Add SIEM Alert
      securityAlerts.unshift({
        id: String(Date.now()),
        time: new Date().toTimeString().split(' ')[0],
        timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
        agentId: '',
        agentName: '',
        technique: '',
        tactic: 'IP Blacklist',
        description: `IP ${ip} added to the server blacklist.`,
        level: 10,
        ruleId: '80100',
        rule: 'IP Blacklisted',
        agent: '',
        Mitre: ''
      });
      stats.totalAlerts += 1;
    }
    res.json(ipLists);
  });

  app.delete('/api/ip-lists/blacklist/:ip', (req, res) => {
    const ip = req.params.ip;
    ipLists.blacklist = ipLists.blacklist.filter(item => item !== ip);
    const blacklistCdb = cdbLists.find(c => c.id === 'cdb-1' || c.name === 'blacklisted-ips');
    if (blacklistCdb) {
      blacklistCdb.entries = ipLists.blacklist;
      blacklistCdb.entriesCount = ipLists.blacklist.length;
    }
    res.json(ipLists);
  });

  app.post('/api/ip-lists/whitelist', (req, res) => {
    const { ip } = req.body;
    if (ip && !ipLists.whitelist.includes(ip)) {
      ipLists.whitelist.unshift(ip);
    }
    res.json(ipLists);
  });

  app.delete('/api/ip-lists/whitelist/:ip', (req, res) => {
    const ip = req.params.ip;
    ipLists.whitelist = ipLists.whitelist.filter(item => item !== ip);
    res.json(ipLists);
  });

  // =========================================================================
  // WAZUH INTEROPERABILITY: SCA CIS BENCHMARKS, LOG INGESTION & XML RULES
  // =========================================================================
  app.get('/api/wazuh/sca', (req, res) => {
    res.json(scaPolicies);
  });

  app.post('/api/wazuh/sca/scan', (req, res) => {
    return res.status(501).json({
      success: false,
      configured: false,
      source: 'none',
      scaPolicies,
      error: 'SCA scanning is not implemented: no Wazuh manager is connected.'
    });
  });

  app.post('/api/wazuh/ingest', (req, res) => {
    const { rawLog, agentName, level, ruleId, ruleDescription } = req.body;
    const nowTime = new Date().toTimeString().split(' ')[0];
    const timestamp = new Date().toISOString().replace('T', ' ').substring(0, 19);

    const alert = {
      id: String(Date.now()),
      time: nowTime,
      timestamp,
      agentId: req.body.agentId || '',
      agentName: agentName || '',
      technique: req.body.technique || '',
      tactic: req.body.tactic || '',
      description: rawLog || ruleDescription || '',
      level: Number(level) || 0,
      ruleId: ruleId || '',
      rule: ruleDescription || '',
      agent: agentName || '',
      Mitre: req.body.technique || ''
    };

    securityAlerts.unshift(alert);
    stats.totalAlerts += 1;
    if (alert.level >= 12) stats.level12Alerts += 1;

    res.json({ success: true, alert, totalAlerts: securityAlerts.length });
  });

  app.get('/api/wazuh/rules/export', (req, res) => {
    let xml = '<!-- Eye of Horus / Wazuh Interoperability Ruleset Export -->\n<group name="eyeofhorus,syslog,active_response">\n';
    for (const r of rules) {
      xml += `  <rule id="${r.id}" level="${r.level}">\n`;
      xml += `    <category>${r.category}</category>\n`;
      xml += `    <description>${r.description}</description>\n`;
      xml += `    <group>${r.group}</group>\n`;
      xml += `  </rule>\n`;
    }
    xml += '</group>\n';
    res.setHeader('Content-Type', 'application/xml');
    res.send(xml);
  });

  // =========================================================================
  // HUNTRESS INTEROPERABILITY: PERSISTENT FOOTHOLDS & RANSOMWARE CANARY TRAPS
  // =========================================================================
  app.get('/api/huntress/footholds', (req, res) => {
    res.json(persistentFootholds);
  });

  app.post('/api/huntress/footholds/:id/quarantine', (req, res) => {
    return notImplemented(res, 'Huntress foothold quarantine');
  });

  app.get('/api/huntress/canaries', (req, res) => {
    res.json(ransomwareCanaries);
  });

  app.post('/api/huntress/canaries/:id/trigger-test', (req, res) => {
    return notImplemented(res, 'Ransomware canary testing');
  });

  // =========================================================================
  // WEBROOT INTEROPERABILITY: WEB THREAT SHIELD, DNS FILTERING & THREAT INTEL HASHES
  // =========================================================================
  app.get('/api/webroot/dns-logs', (req, res) => {
    res.json(dnsQueryLogs);
  });

  app.post('/api/webroot/dns-block', (req, res) => {
    return notImplemented(res, 'Webroot DNS blocking');
  });

  app.get('/api/webroot/threat-intel/hashes', (req, res) => {
    res.json(threatIntelHashes);
  });

  app.post('/api/webroot/threat-intel/lookup', (req, res) => {
    const { hash } = req.body;
    if (!hash) return res.status(400).json({ error: 'Hash required' });

    const query = hash.trim().toLowerCase();
    const match = threatIntelHashes.find(h => h.md5.toLowerCase() === query || h.sha256.toLowerCase() === query);

    if (match) {
      res.json({ matchFound: true, threatData: match, source: 'local-database' });
    } else {
      // No external reputation service is connected; an unknown hash is
      // unknown, not "clean" or "suspect".
      res.json({ matchFound: false, threatData: null, configured: false, source: 'none' });
    }
  });


  app.delete('/api/agents/:id', (req, res) => {
    agents = agents.filter(a => a.id !== req.params.id);
    delete inventories[req.params.id];
    saveState();
    res.json({ success: true });
  });

  // Agent Installer Scripts
  app.get('/api/agent-installer.sh', (req, res) => {
    res.setHeader('Content-Type', 'text/x-shellscript');
    res.send(`#!/usr/bin/env bash
# Eye of Horus Security Agent Live Installer for Linux & macOS
set -e

echo "========================================================"
echo "       👁️ EYE OF HORUS DEFENSE PLATFORM AGENT          "
echo "========================================================"

SERVER_URL="\${EOH_SERVER:-http://localhost:3000}"
REG_KEY="\${EOH_KEY:-}"

# Strip trailing slashes
SERVER_URL="\${SERVER_URL%/}"

echo "[+] Contacting Manager: \$SERVER_URL"
echo "[+] Registration Key: \$REG_KEY"

# Detect Host Details
HOSTNAME="\$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo "linux-host-\$(date +%s)")"
OS_NAME="\$(uname -s)"
KERNEL="\$(uname -r)"
ARCH="\$(uname -m)"

if [ -f /etc/os-release ]; then
  . /etc/os-release
  OS_PRETTY="\${PRETTY_NAME:-\$NAME \$VERSION}"
elif [ "\$OS_NAME" = "Darwin" ]; then
  OS_PRETTY="macOS \$(sw_vers -productVersion 2>/dev/null || echo "") (\$ARCH)"
else
  OS_PRETTY="\$OS_NAME \$KERNEL (\$ARCH)"
fi

# Detect Local IP
IP_ADDR="\$(hostname -I 2>/dev/null | awk '{print \$1}' || echo "")"
if [ -z "\$IP_ADDR" ]; then
  IP_ADDR="\$(ip route get 1.1.1.1 2>/dev/null | awk '{print \$7}' || echo "")"
fi

# Hardware stats
CPU_CORES="\$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo "")"
RAM_TOTAL="\$(free -h 2>/dev/null | awk '/^Mem:/ {print \$2}' || echo "")"

echo "[+] Hostname: \$HOSTNAME"
echo "[+] Operating System: \$OS_PRETTY"
echo "[+] Network Address: \$IP_ADDR"
echo "[+] Hardware Specs: \$CPU_CORES Cores | \$RAM_TOTAL RAM"

echo "[+] Enrolling agent into Eye of Horus Manager..."

PAYLOAD=\$(cat <<EOF
{
  "name": "\$HOSTNAME",
  "hostname": "\$HOSTNAME",
  "ip": "\$IP_ADDR",
  "os": "\$OS_PRETTY",
  "key": "\$REG_KEY",
  "version": "",
  "status": "Active",
  "hardware": {
    "cores": "\$CPU_CORES",
    "ram": "\$RAM_TOTAL"
  }
}
EOF
)

RESPONSE=\$(curl -s -X POST "\$SERVER_URL/api/agents/enroll" \\
  -H "Content-Type: application/json" \\
  -H "x-agent-key: \$REG_KEY" \\
  -d "\$PAYLOAD" || echo "")

AGENT_ID=\$(echo "\$RESPONSE" | grep -o '"agentId":"[^"]*' | cut -d'"' -f4 || echo "")
if [ -z "\$AGENT_ID" ]; then
  AGENT_ID=\$(echo "\$RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4 || echo "")
fi

mkdir -p /etc/eyeofhorus 2>/dev/null || sudo mkdir -p /etc/eyeofhorus 2>/dev/null || true
CONF_FILE="/etc/eyeofhorus/agent.conf"
cat <<EOF > /tmp/eoh_agent.conf
SERVER=\$SERVER_URL
KEY=\$REG_KEY
AGENT_ID=\$AGENT_ID
HOSTNAME=\$HOSTNAME
EOF
sudo cp /tmp/eoh_agent.conf "\$CONF_FILE" 2>/dev/null || cp /tmp/eoh_agent.conf "\$HOME/.eoh_agent.conf" 2>/dev/null || true

echo ""
echo "========================================================"
echo " [✓] EYE OF HORUS AGENT ENROLLMENT RECORDED            "
echo " [✓] Assigned Agent ID: \$AGENT_ID                      "
echo " [!] No persistent agent daemon was installed by this   "
echo "     script; heartbeat/inventory require a real agent.  "
echo "========================================================"
echo ""
`);
  });

  app.get('/api/agent-installer.ps1', (req, res) => {
    res.setHeader('Content-Type', 'text/plain');
    res.send(`# Eye of Horus Security Agent Live Installer for Windows PowerShell
Param(
    [string]$Server = "http://localhost:3000",
    [string]$RegistrationKey = ""
)

$Server = $Server.TrimEnd('/')
Write-Host "========================================================" -ForegroundColor Cyan
Write-Host "       👁️ EYE OF HORUS DEFENSE PLATFORM AGENT          " -ForegroundColor Yellow
Write-Host "========================================================" -ForegroundColor Cyan
Write-Host "[+] Contacting Manager: $Server" -ForegroundColor Cyan
Write-Host "[+] Registration Key: $RegistrationKey" -ForegroundColor DarkCyan

# Host details
$hostname = $env:COMPUTERNAME
$osInfo = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue)
$osName = if ($osInfo) { "$($osInfo.Caption) (Build $($osInfo.BuildNumber))" } else { "Microsoft Windows" }

$ipAddress = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | 
    Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } | 
    Select-Object -First 1).IPAddress
if (-not $ipAddress) { $ipAddress = "" }

$cpu = (Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1)
$cores = if ($cpu) { $cpu.NumberOfCores } else { "" }
$ramBytes = if ($osInfo) { $osInfo.TotalVisibleMemorySize * 1024 } else { 0 }
$ramGB = [math]::Round($ramBytes / 1GB, 1)

Write-Host "[+] Hostname: $hostname" -ForegroundColor White
Write-Host "[+] OS: $osName" -ForegroundColor White
Write-Host "[+] IP Address: $ipAddress" -ForegroundColor White
Write-Host "[+] CPU: $cores Cores | RAM: $ramGB GB" -ForegroundColor White

Write-Host "[+] Enrolling Windows Agent into Eye of Horus Manager..." -ForegroundColor Yellow

$payload = @{
    name = $hostname
    hostname = $hostname
    ip = $ipAddress
    os = $osName
    key = $RegistrationKey
    version = ""
    status = "Active"
    hardware = @{
        cores = $cores
        ram = "$ramGB GB"
    }
} | ConvertTo-Json -Depth 4

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $response = Invoke-RestMethod -Uri "$Server/api/agents/enroll" -Method Post -Body $payload -ContentType "application/json" -Headers @{ "x-agent-key" = $RegistrationKey }
    $agentId = if ($response.agentId) { $response.agentId } elseif ($response.agent.id) { $response.agent.id } else { "" }

    $installDir = "C:\\Program Files\\EyeOfHorus"
    if (-not (Test-Path $installDir)) {
        New-Item -ItemType Directory -Force -Path $installDir | Out-Null
    }
    $confContent = "SERVER=$Server\`nKEY=$RegistrationKey\`nAGENT_ID=$agentId\`nHOSTNAME=$hostname"
    Set-Content -Path "$installDir\\agent.conf" -Value $confContent

    Write-Host ""
    Write-Host "========================================================" -ForegroundColor Green
    Write-Host " [✓] EYE OF HORUS WINDOWS AGENT ENROLLMENT RECORDED    " -ForegroundColor Green
    Write-Host " [✓] Assigned Agent ID: $agentId                       " -ForegroundColor White
    Write-Host " [!] No persistent agent daemon was installed by this   " -ForegroundColor Yellow
    Write-Host "     script; heartbeat/inventory require a real agent.  " -ForegroundColor Yellow
    Write-Host "========================================================" -ForegroundColor Green
    Write-Host ""
} catch {
    Write-Host "[!] Failed to enroll with server: $_" -ForegroundColor Red
    Write-Host "[*] Check server connectivity at: $Server" -ForegroundColor Yellow
}
`);
  });

  // Inventory
  app.get('/api/agents/:id/inventory', (req, res) => {
    res.json(inventories[req.params.id] || { hardware: [], network: [], packages: [], processes: [] });
  });

  app.post('/api/agents/:id/inventory', (req, res) => {
    const id = req.params.id;
    const { category, item } = req.body; // category: 'hardware'|'network'|'packages'|'processes'
    if (!inventories[id]) {
      inventories[id] = { hardware: [], network: [], packages: [], processes: [] };
    }
    if (category && Array.isArray(inventories[id][category])) {
      inventories[id][category].unshift(item);
      res.status(201).json(inventories[id]);
    } else {
      res.status(400).json({ error: 'Invalid inventory category' });
    }
  });

  // User Management
  app.get('/api/users', (req, res) => res.json(users));
  app.post('/api/users', (req, res) => {
    const newUser = { id: `u${Date.now()}`, name: req.body.name, email: req.body.email, roleId: req.body.roleId || 'r2' };
    users.push(newUser);
    res.status(201).json(newUser);
  });
  app.delete('/api/users/:id', (req, res) => {
    users = users.filter(u => u.id !== req.params.id);
    res.json({ success: true });
  });

  // Roles
  app.get('/api/roles', (req, res) => res.json(roles));
  app.post('/api/roles', (req, res) => {
    const newRole = { id: `r${Date.now()}`, name: req.body.name, description: req.body.description, policyIds: req.body.policyIds || [] };
    roles.push(newRole);
    res.status(201).json(newRole);
  });

  // Policies
  app.get('/api/policies', (req, res) => res.json(policies));
  app.post('/api/policies', (req, res) => {
    const newPolicy = { id: req.body.id || `p${Date.now()}`, resource: req.body.resource, description: req.body.description };
    policies.push(newPolicy);
    res.status(201).json(newPolicy);
  });

  // Rules
  app.get('/api/rules', (req, res) => res.json(rules));
  app.post('/api/rules', (req, res) => {
    const newRule = {
      id: req.body.id || `rule-${Date.now()}`,
      level: Number(req.body.level) || 0,
      description: req.body.description || '',
      group: req.body.group || '',
      status: req.body.status || 'Enabled',
      category: req.body.category || ''
    };
    rules.unshift(newRule);
    res.status(201).json(newRule);
  });
  app.put('/api/rules/:id', (req, res) => {
    const idx = rules.findIndex(r => r.id === req.params.id);
    if (idx !== -1) {
      rules[idx] = { ...rules[idx], ...req.body };
      res.json(rules[idx]);
    } else {
      res.status(404).json({ error: 'Rule not found' });
    }
  });

  // Decoders
  app.get('/api/decoders', (req, res) => res.json(decoders));
  app.post('/api/decoders', (req, res) => {
    const newDecoder = {
      id: `dec-${Date.now()}`,
      name: req.body.name || '',
      type: req.body.type || '',
      parent: req.body.parent || '',
      description: req.body.description || '',
      status: req.body.status || 'Active'
    };
    decoders.push(newDecoder);
    res.status(201).json(newDecoder);
  });

  // CDB Lists
  app.get('/api/cdb', (req, res) => res.json(cdbLists));
  app.post('/api/cdb', (req, res) => {
    const newList = {
      id: `cdb-${Date.now()}`,
      name: req.body.name || '',
      entriesCount: req.body.entries ? req.body.entries.length : 0,
      description: req.body.description || '',
      entries: req.body.entries || []
    };
    cdbLists.push(newList);
    res.status(201).json(newList);
  });

  // DevTools / Testing / Threat Simulation
  app.post('/api/devtools/test-log', (req, res) => {
    const { logLine } = req.body;
    const line = String(logLine || '');
    // Fields are extracted from the supplied line itself; there is no
    // decoder/rule engine, so nothing is claimed to have matched.
    const extractedFields: Record<string, any> = {};
    const ipMatch = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    if (ipMatch) extractedFields.srcip = ipMatch[0];
    const userMatch = line.match(/for (?:invalid user )?(\S+)/) || line.match(/user[= ]([^\s]+)/i);
    if (userMatch) extractedFields.user = userMatch[1];
    const portMatch = line.match(/\bport (\d+)\b/i);
    if (portMatch) extractedFields.port = Number(portMatch[1]);
    res.json({
      timestamp: new Date().toISOString(),
      rawLog: logLine,
      configured: false,
      source: 'none',
      decoderMatched: null,
      extractedFields,
      ruleMatched: null,
      triggeredAlert: false
    });
  });

  app.post('/api/devtools/simulate-threat', (req, res) => {
    return notImplemented(res, 'Threat simulation');
  });

  // Configuration
  app.get('/api/config', (req, res) => res.json(sanitizeSystemConfig(systemConfig)));
  app.put('/api/config', (req, res) => {
    const { webhookUrl, ...rest } = req.body || {};
    systemConfig = { ...systemConfig, ...rest };
    if (webhookUrl && webhookUrl !== SECRET_MASK && !/^•+$/.test(String(webhookUrl))) {
      systemConfig.webhookUrl = webhookUrl;
    }
    res.json(sanitizeSystemConfig(systemConfig));
  });

  // Enterprise Integrations (LDAPS, SAML, Jira, Webhooks, Syslog)
  app.get('/api/integrations', (req, res) => res.json(sanitizeIntegrations(integrationsConfig)));
  app.put('/api/integrations', (req, res) => {
    integrationsConfig = mergeIntegrations(integrationsConfig, req.body);
    res.json(sanitizeIntegrations(integrationsConfig));
  });

  // API Keys
  app.get('/api/api-keys', (req, res) => res.json(apiKeys.map(sanitizeApiKey)));
  app.post('/api/api-keys', (req, res) => {
    const rawToken = generateSecret('eoh_live_', 32);
    const newKey = {
      id: `key-${crypto.randomUUID()}`,
      name: req.body.name || 'New API Key',
      prefix: `${rawToken.substring(0, 12)}...`,
      created: new Date().toISOString().split('T')[0],
      lastUsed: 'Never',
      status: 'Active',
      // Only the hash is stored; the plaintext below is shown once.
      tokenHash: crypto.createHash('sha256').update(rawToken).digest('hex')
    };
    apiKeys.unshift(newKey);
    res.status(201).json({ ...sanitizeApiKey(newKey), token: rawToken });
  });

  app.delete('/api/api-keys/:id', (req, res) => {
    apiKeys = apiKeys.filter(k => k.id !== req.params.id);
    res.json({ success: true });
  });

  // Global Search
  app.get('/api/search', (req, res) => {
    const q = String(req.query.q || '').toLowerCase();
    if (!q) return res.json({ agents: [], alerts: [], rules: [], vulnerabilities: [] });

    const matchedAgents = agents.filter(a => a.name.toLowerCase().includes(q) || a.ip.includes(q) || a.id.includes(q)).map(sanitizeAgent);
    const matchedAlerts = securityAlerts.filter(a => a.description.toLowerCase().includes(q) || a.rule.toLowerCase().includes(q) || a.ruleId.includes(q));
    const matchedRules = rules.filter(r => r.id.includes(q) || r.description.toLowerCase().includes(q) || r.category.toLowerCase().includes(q));
    const matchedVulns = vulnerabilities.filter(v => v.cve.toLowerCase().includes(q) || v.package.toLowerCase().includes(q));

    res.json({
      agents: matchedAgents,
      alerts: matchedAlerts,
      rules: matchedRules,
      vulnerabilities: matchedVulns
    });
  });

  // SOC Cases Management
  app.get('/api/cases', (req, res) => res.json(cases));

  app.post('/api/cases', (req, res) => {
    const newCase = {
      id: `CASE-${Date.now()}`,
      title: req.body.title || '',
      priority: req.body.priority || '',
      status: req.body.status || 'OPEN',
      owner: req.body.owner || (req as any).auth?.email || '',
      slaTimer: req.body.slaTimer || '',
      description: req.body.description || ''
    };
    cases.unshift(newCase);
    res.status(201).json(newCase);
  });

  app.put('/api/cases/:id', (req, res) => {
    const idx = cases.findIndex(c => c.id === req.params.id);
    if (idx !== -1) {
      cases[idx] = { ...cases[idx], ...req.body };
      res.json(cases[idx]);
    } else {
      res.status(404).json({ error: 'Case not found' });
    }
  });

  app.delete('/api/cases/:id', (req, res) => {
    cases = cases.filter(c => c.id !== req.params.id);
    res.json({ success: true });
  });

  // SOAR Playbooks
  app.get('/api/soar/playbooks', (req, res) => res.json(soarPlaybooks));

  app.post('/api/soar/playbooks/:id/execute', (req, res) => {
    const pb = soarPlaybooks.find(p => p.id === req.params.id);
    if (!pb) return res.status(404).json({ error: 'Playbook not found' });
    return notImplemented(res, 'SOAR playbook execution');
  });

  // Oracle AI Assistant: answered by Gemini when GEMINI_API_KEY is set.
  // Without a key (or if the call fails) it says so -- it never invents
  // an analysis, hosts, scores, or actions taken.
  app.post('/api/oracle/chat', async (req, res) => {
    const { query } = req.body;
    if (!query) return res.status(400).json({ error: 'Query is required' });

    const ai = getAiClient();
    if (!ai) {
      return res.json({
        reply: 'Horus Oracle is not configured: set GEMINI_API_KEY on the server to enable AI answers. No analysis was generated.',
        configured: false,
        source: 'none'
      });
    }
    try {
      const systemPrompt = `You are Horus Oracle, an AI security assistant for the Eye of Horus platform.
Current platform status (only data actually stored):
- Total Alerts: ${securityAlerts.length}
- Critical Level 12+ Alerts: ${securityAlerts.filter(a => Number(a.level) >= 12).length}
- Registered Agents: ${agents.length ? agents.map(a => `${a.name} (${a.ip || 'no IP reported'}, ${a.os || 'OS not reported'})`).join(', ') : 'none'}
- Most recent alerts: ${securityAlerts.slice(0, 3).map(a => `${a.rule}: ${a.description}`).join('; ') || 'none'}

Do not claim integrations, scans, blocks, or containment that are not in the data above. Provide concise cybersecurity guidance for the operator.`;
      const response = await ai.models.generateContent({
        model: 'gemini-2.5-flash',
        contents: `${systemPrompt}\n\nOperator Query: ${query}`
      });
      if (!response.text) {
        return res.status(502).json({ error: 'Gemini returned an empty response.', configured: true, source: 'gemini' });
      }
      return res.json({ reply: response.text, configured: true, source: 'gemini' });
    } catch (err) {
      console.warn('Gemini API call failed:', err);
      return res.status(502).json({ error: 'Gemini API call failed; no analysis was generated.', configured: true, source: 'gemini' });
    }
  });

  // =========================================================================
  // 54, 55, 56. HORUS SEARCH ENGINE, HQL & DISCOVER
  // =========================================================================
  app.post('/api/horus-search/hql', (req, res) => {
    const { query } = req.body;
    if (!query) {
      return res.status(400).json({ error: 'Query string is required' });
    }
    const result = evaluateHqlQuery(query);
    res.json(result);
  });

  app.get('/api/horus-search/events', (req, res) => {
    const { search, category, severity, limit } = req.query;
    let list = [...hscEvents];

    if (category) {
      list = list.filter(e => e.event.category === category);
    }
    if (severity) {
      list = list.filter(e => e.risk?.severity === severity);
    }
    if (search) {
      const q = String(search).toLowerCase();
      list = list.filter(e => 
        e.event.action.toLowerCase().includes(q) ||
        (e.host?.name && e.host.name.toLowerCase().includes(q)) ||
        (e.user?.name && e.user.name.toLowerCase().includes(q)) ||
        (e.threat?.indicator && e.threat.indicator.toLowerCase().includes(q)) ||
        (e.threat?.technique && e.threat.technique.toLowerCase().includes(q))
      );
    }
    const lim = limit ? parseInt(String(limit), 10) : 100;
    res.json(list.slice(0, lim));
  });

  app.get('/api/horus-search/saved-queries', (req, res) => {
    res.json(hqlSavedQueries);
  });

  app.post('/api/horus-search/saved-queries', (req, res) => {
    const newQ = {
      id: `hql-q${Date.now()}`,
      name: req.body.name || '',
      description: req.body.description || '',
      query: req.body.query || '',
      category: req.body.category || '',
      author: req.body.author || (req as any).auth?.email || '',
      lastRun: ''
    };
    hqlSavedQueries.unshift(newQ);
    res.status(201).json(newQ);
  });

  // =========================================================================
  // 57. HORUS TIMELINE INVESTIGATION WORKSPACE
  // =========================================================================
  app.get('/api/timeline', (req, res) => {
    res.json(timelineItems);
  });

  app.post('/api/timeline', (req, res) => {
    const item = {
      id: `tl-${Date.now()}`,
      timestamp: req.body.timestamp || new Date().toTimeString().split(' ')[0],
      source: req.body.source || '',
      summary: req.body.summary || '',
      entity: req.body.entity || '',
      mitreTactic: req.body.mitreTactic || '',
      mitreTechnique: req.body.mitreTechnique || '',
      severity: req.body.severity || '',
      pinned: req.body.pinned !== false,
      notes: req.body.notes || ''
    };
    timelineItems.unshift(item);
    res.status(201).json(item);
  });

  app.put('/api/timeline/:id', (req, res) => {
    const idx = timelineItems.findIndex(t => t.id === req.params.id);
    if (idx !== -1) {
      timelineItems[idx] = { ...timelineItems[idx], ...req.body };
      res.json(timelineItems[idx]);
    } else {
      res.status(404).json({ error: 'Timeline item not found' });
    }
  });

  // =========================================================================
  // 58. ENTITY ANALYTICS / UEBA
  // =========================================================================
  app.get('/api/entity-analytics', (req, res) => {
    res.json(entityProfiles);
  });

  // =========================================================================
  // 59, 60, 84. DETECTION RULE LIBRARY & DETECTION-AS-CODE
  // =========================================================================
  app.get('/api/horus-detections', (req, res) => {
    res.json(detectionRules);
  });

  app.post('/api/horus-detections', (req, res) => {
    const newRule = {
      id: `hr-${Date.now()}`,
      ruleId: req.body.ruleId || `HORUS-CUST-${Date.now()}`,
      version: req.body.version || '1.0.0',
      name: req.body.name || '',
      author: req.body.author || (req as any).auth?.email || '',
      description: req.body.description || '',
      ruleType: req.body.ruleType || '',
      severity: req.body.severity || '',
      riskScore: req.body.riskScore ?? null,
      confidence: req.body.confidence ?? null,
      status: req.body.status || 'Development',
      enabled: req.body.enabled !== false,
      mitre: req.body.mitre || { tactic: '', technique: '' },
      query: req.body.query || '',
      schedule: req.body.schedule || '',
      lookback: req.body.lookback || '',
      investigationGuide: req.body.investigationGuide || [],
      responseActions: req.body.responseActions || [],
      yamlCode: req.body.yamlCode || '',
      lastModified: new Date().toISOString().split('T')[0]
    };
    detectionRules.unshift(newRule);
    res.status(201).json(newRule);
  });

  app.put('/api/horus-detections/:id', (req, res) => {
    const idx = detectionRules.findIndex(r => r.id === req.params.id);
    if (idx !== -1) {
      detectionRules[idx] = { ...detectionRules[idx], ...req.body, lastModified: new Date().toISOString().split('T')[0] };
      res.json(detectionRules[idx]);
    } else {
      res.status(404).json({ error: 'Detection rule not found' });
    }
  });

  app.post('/api/horus-detections/:id/test', (req, res) => {
    const rule = detectionRules.find(r => r.id === req.params.id);
    if (!rule) return res.status(404).json({ error: 'Rule not found' });
    const matchRes = evaluateHqlQuery(rule.query);
    res.json({
      matchedEvents: matchRes.totalHits,
      sampleMatches: matchRes.rows.slice(0, 5)
    });
  });

  // =========================================================================
  // 61, 62, 63. SUPPRESSION, EXCEPTIONS & EVENT FILTERING
  // =========================================================================
  app.get('/api/suppression-rules', (req, res) => res.json(suppressionRules));
  app.post('/api/suppression-rules', (req, res) => {
    const newSup = {
      id: `sup-${Date.now()}`,
      name: req.body.name || '',
      field: req.body.field || '',
      value: req.body.value || '',
      active: true,
      suppressedEventsCount: 0,
      lastSuppressed: 'Never'
    };
    suppressionRules.unshift(newSup);
    res.status(201).json(newSup);
  });

  app.get('/api/exceptions', (req, res) => res.json(securityExceptions));
  app.post('/api/exceptions', (req, res) => {
    const newExc = {
      id: `exc-${Date.now()}`,
      title: req.body.title || '',
      scope: req.body.scope || '',
      targetValue: req.body.targetValue || '',
      owner: req.body.owner || (req as any).auth?.email || '',
      reason: req.body.reason || '',
      createdTime: new Date().toISOString().split('T')[0],
      expiration: req.body.expiration || '',
      status: ((req.body.status || 'Active') as 'Active' | 'Revoked' | 'Expired')
    };
    securityExceptions.unshift(newExc);
    res.status(201).json(newExc);
  });

  app.get('/api/event-filters', (req, res) => res.json(eventFilters));

  // =========================================================================
  // 64. HORUS LIVE QUERY (OSQUERY ENDPOINT INTERROGATION)
  // =========================================================================
  app.get('/api/live-query/packs', (req, res) => res.json(liveQueryPacks));

  app.post('/api/live-query/execute', (req, res) => {
    return res.status(501).json({
      success: false,
      configured: false,
      source: 'none',
      id: null,
      query: req.body.query || '',
      targetAgents: Array.isArray(req.body.targetAgents) ? req.body.targetAgents : [],
      executedAt: null,
      status: 'Not executed',
      rows: [],
      error: 'Live query is not implemented: no osquery/agent query channel is connected.'
    });
  });

  // =========================================================================
  // 66. ATTACK DISCOVERY & 67. ML SECURITY ANALYTICS
  // =========================================================================
  app.get('/api/attack-discovery', (req, res) => res.json(attackDiscoveryStories));

  app.post('/api/attack-discovery/:id/contain', (req, res) => {
    const story = attackDiscoveryStories.find(s => s.id === req.params.id);
    if (!story) return res.status(404).json({ error: 'Story not found' });
    return notImplemented(res, 'Attack containment');
  });

  app.get('/api/ml-anomalies', (req, res) => res.json(mlAnomalies));

  // =========================================================================
  // 73. DATA INGESTION HEALTH, 74. LIFECYCLE & 72. AI LOG PARSER
  // =========================================================================
  app.get('/api/data-health', (req, res) => {
    res.json({
      sources: logSourceHealth,
      configured: logSourceHealth.length > 0,
      source: logSourceHealth.length > 0 ? 'local-database' : 'none',
      summary: {
        totalEventsPerSec: 0,
        totalGbPerDay: 0,
        activeConnectors: logSourceHealth.filter((s: any) => s.status === 'HEALTHY').length,
        failingConnectors: logSourceHealth.filter((s: any) => s.status && s.status !== 'HEALTHY').length,
        avgPipelineLatencyMs: 0
      }
    });
  });

  app.get('/api/data-lifecycle', (req, res) => res.json(dataLifecycles));

  app.post('/api/schema/parse-log', async (req, res) => {
    const { rawLog } = req.body;
    if (!rawLog) return res.status(400).json({ error: 'rawLog string is required' });

    const ai = getAiClient();
    if (!ai) {
      return res.status(501).json({
        success: false,
        configured: false,
        source: 'none',
        parsedHsc: null,
        error: 'AI log parsing is not configured: set GEMINI_API_KEY on the server. No fields were invented.'
      });
    }
    try {
      const prompt = `You are a cybersecurity log parsing engine. Parse the following raw security log and map it into the Horus Security Common Schema (HSC) JSON format.
Only include fields and values actually present in the log; omit anything not present instead of guessing.
HSC fields to extract when present:
- event: { category, action, outcome, dataset, severity }
- host: { name, ip, os }
- user: { name, domain, role }
- process: { name, command_line, id }
- source: { ip, port }
- destination: { ip, port }
- threat: { indicator, technique, tactic }

Raw log:
${rawLog}

Return strictly a valid JSON object representing the HSC mapping.`;
      const response = await ai.models.generateContent({
        model: 'gemini-2.5-flash',
        contents: prompt
      });
      const text = response.text?.replace(/```json|```/g, '').trim();
      if (!text) {
        return res.status(502).json({ success: false, configured: true, source: 'gemini', parsedHsc: null, error: 'Gemini returned an empty response.' });
      }
      return res.json({ success: true, configured: true, source: 'gemini', parsedHsc: JSON.parse(text) });
    } catch (err) {
      console.warn('AI log parsing failed:', err);
      return res.status(502).json({ success: false, configured: true, source: 'gemini', parsedHsc: null, error: 'Gemini log parsing failed; no fields were invented.' });
    }
  });

  // =========================================================================
  // 85 & 86. SECURITY CONTENT PACKS & MARKETPLACE
  // =========================================================================
  app.get('/api/content-packs', (req, res) => res.json(securityContentPacks));

  app.post('/api/content-packs/:id/toggle', (req, res) => {
    const pack = securityContentPacks.find(p => p.id === req.params.id);
    if (!pack) return res.status(404).json({ error: 'Content pack not found' });
    pack.installed = req.body.installed !== false;
    res.json({ success: true, pack });
  });

  // =========================================================================
  // 87. REAL-TIME THREAT & WORLD ATTACK MAP INTELLIGENCE STREAM
  // =========================================================================
  app.get('/api/threats/realtime-attacks', async (req, res) => {
    try {
      const limit = req.query.limit ? parseInt(req.query.limit as string, 10) : 40;
      const attacks = await realThreatFeedService.getLiveAttacks(limit);
      res.json(attacks);
    } catch (e: any) {
      res.status(500).json({ error: 'Failed to fetch live attacks', details: e.message });
    }
  });

  app.get('/api/threats/stats', (req, res) => {
    try {
      const stats = realThreatFeedService.getAttackStats();
      res.json(stats);
    } catch (e: any) {
      res.status(500).json({ error: 'Failed to fetch threat stats', details: e.message });
    }
  });

  app.get('/api/threats/pulse', (req, res) => {
    const pulse = realThreatFeedService.generateDynamicPulse();
    if (!pulse) {
      return res.json({ pulse: null, configured: true, source: 'none', error: 'No threat feed data has been fetched yet.' });
    }
    res.json(pulse);
  });

  app.post('/api/threats/refresh', async (req, res) => {
    const result = await realThreatFeedService.refreshFeeds();
    const stats = realThreatFeedService.getAttackStats();
    if (!result.ok) {
      return res.status(502).json({ success: false, error: result.error || 'Threat feed refresh failed.', stats });
    }
    res.json({ success: true, stats });
  });



  // Built-in compliance automation (frameworks, host scan, gaps,
  // one-click remediation, documentation) -- see server/compliance.ts.
  registerComplianceRoutes(app, {
    getSnapshot: () => ({
      agents, users, roles, policies, apiKeys, systemConfig, integrationsConfig,
      securityAlerts, vulnerabilities, fimEvents, cases, rules, detectionRules,
      ipLists, inventories,
    }),
    updateSystemConfig: (patch) => { systemConfig = { ...systemConfig, ...patch }; },
    revokeApiKeys: (ids) => {
      const before = apiKeys.length;
      apiKeys = apiKeys.filter((k) => !ids.includes(k.id));
      return before - apiKeys.length;
    },
    getAiClient,
  });

  // Unknown API routes get a JSON 404, not the SPA shell.
  app.use('/api', apiNotFound);

  // Vite middleware in development
  if (process.env.NODE_ENV !== 'production') {
    // Lazy import: vite is a devDependency and must not be required by the
    // production bundle (the Docker image prunes devDependencies).
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa'
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*all', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  // Final error handler: generic client responses, internals in logs only.
  app.use(errorHandler);

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
  installGracefulShutdown(server);
}

startServer().catch(err => {
  console.error('Failed to start server:', err instanceof Error ? err.message : err);
  process.exit(1);
});
