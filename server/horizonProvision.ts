import crypto from 'crypto';
import {
  createAuthUser, findAuthUserByEmail, listAuthUsers, updateAuthUser,
} from './auth';

// Phase 68: Nova Horizon provision contract (Horus side).
// Cloud-only, service-credential authenticated, idempotent tenant
// provisioning. Horizon (suite entrance) calls this; Horus creates an
// isolated client workspace (instance) whose users sign in via SSO with
// a signed tenant claim landing them in exactly that workspace
// (server/tenantClaim.ts). The master ('default') workspace is never
// provisioned, listed, or handed to a tenant.
//
//   HORIZON_PROVISION_ENABLED=true   (or HORUS_CLOUD_MODE=true)
//   HORIZON_SERVICE_TOKEN=<secret>   bearer / x-horizon-service-token
//   HORIZON_EMBED_ORIGINS=https://horizon.example.com[,https://...]
//     exact origins only, no wildcards; drives CSP frame-ancestors.
//
// Routes (all service-credential):
//   POST /api/horizon/provision            idempotent create/replay
//   GET  /api/horizon/tenants/:id          status (never 'default')
//   POST /api/horizon/tenants/:id/suspend  suspend + revoke sessions
//   POST /api/horizon/tenants/:id/resume   reactivate + re-enable
//   POST /api/horizon/tenants/:id/deprovision  suspend permanently
// Horizon-side spec was not present locally; this is the Horus half of
// the contract from the phase-68 brief, to confirm against Horizon.

export interface HorizonDeps {
  getInstances: () => any[];
  audit: (req: any, action: string, detail?: any) => void;
  ensureDirectoryUser: (account: any, roleId: string) => void;
}

const truthy = (v?: string) => /^(true|1|yes)$/i.test((v || '').trim());
export const horizonEnabled = () =>
  truthy(process.env.HORIZON_PROVISION_ENABLED) || truthy(process.env.HORUS_CLOUD_MODE);

/** Exact embed origins; wildcard/malformed entries are dropped. */
export function horizonEmbedOrigins(): string[] {
  return (process.env.HORIZON_EMBED_ORIGINS || '')
    .split(',').map((s) => s.trim()).filter(Boolean)
    .filter((o) => {
      if (o.includes('*')) return false;
      try {
        const u = new URL(o);
        return (u.protocol === 'https:' ||
          (u.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(u.hostname))) &&
          u.origin === o;
      } catch { return false; }
    });
}

function serviceAuthed(req: any): boolean {
  const expected = process.env.HORIZON_SERVICE_TOKEN || '';
  if (!expected) return false;
  const presented = String(req.get?.('x-horizon-service-token') ||
    (/^Bearer\s+(.+)$/i.exec(String(req.get?.('authorization') || ''))?.[1] || ''));
  if (!presented) return false;
  const a = crypto.createHash('sha256').update(presented).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

const hash = (s: string) => crypto.createHash('sha256').update(s).digest('hex');
const publicTenant = (i: any) => ({
  tenantId: i.id, name: i.name, status: i.status || 'Active',
  createdAt: i.createdAt, horizonProvisioned: !!i.horizonIdempotencyKeyHash,
  embedOrigins: horizonEmbedOrigins(),
  ssoTenantClaim: process.env.OIDC_TENANT_CLAIM || 'horus_tenant',
});

export function registerHorizonProvision(app: any, deps: HorizonDeps): void {
  const gate = (req: any, res: any): boolean => {
    if (!horizonEnabled() || !process.env.HORIZON_SERVICE_TOKEN) {
      res.status(501).json({ error: 'Horizon provisioning is not enabled on this server (cloud-only; HORIZON_PROVISION_ENABLED + HORIZON_SERVICE_TOKEN).' });
      return false;
    }
    if (!serviceAuthed(req)) {
      deps.audit(req, 'horizon.auth-refused', req.path);
      res.status(401).json({ error: 'Horizon service credential required.' });
      return false;
    }
    return true;
  };
  const findTenant = (id: string) =>
    id === 'default' ? null : deps.getInstances().find((i) => i.id === id) || null;

  app.post('/api/horizon/provision', async (req: any, res: any) => {
    if (!gate(req, res)) return;
    const idempotencyKey = String(req.get?.('idempotency-key') || req.body?.idempotencyKey || '').trim();
    const name = String(req.body?.name || '').trim().slice(0, 200);
    const adminEmail = String(req.body?.adminEmail || '').trim().toLowerCase();
    let tenantId = String(req.body?.tenantId || '').trim().toLowerCase();
    if (!idempotencyKey)
      return res.status(400).json({ error: 'Idempotency-Key (header or idempotencyKey) is required.' });
    if (!name) return res.status(400).json({ error: 'Tenant name is required.' });
    if (adminEmail && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(adminEmail))
      return res.status(400).json({ error: 'adminEmail is not a usable email address.' });
    if (!tenantId) tenantId = `hz-${hash(idempotencyKey).slice(0, 16)}`;
    if (!/^[a-z0-9][a-z0-9._-]{0,99}$/.test(tenantId) || tenantId === 'all' || tenantId === 'default')
      return res.status(400).json({ error: 'tenantId must be a lowercase workspace id and never the master workspace.' });

    const keyHash = hash(idempotencyKey);
    const payloadHash = hash(JSON.stringify({ tenantId, name, adminEmail }));
    const instances = deps.getInstances();
    const replay = instances.find((i) => i.horizonIdempotencyKeyHash === keyHash);
    if (replay) {
      if (replay.horizonPayloadHash !== payloadHash)
        return res.status(409).json({ error: 'Idempotency key was already used with a different payload.' });
      return res.status(200).json({ ...publicTenant(replay), idempotentReplay: true });
    }
    if (instances.some((i) => i.id === tenantId))
      return res.status(409).json({ error: 'A workspace with that tenantId already exists under a different idempotency key.' });

    // Admin account, if requested, must not already belong elsewhere:
    // provisioning never moves an existing account across tenants.
    let admin: any = null;
    if (adminEmail) {
      const existing = await findAuthUserByEmail(adminEmail);
      if (existing) {
        let ids: string[] = []; try { ids = existing.instance_ids ? JSON.parse(existing.instance_ids) : []; } catch { ids = []; }
        if (!ids.length) ids = ['default'];
        if (!ids.includes(tenantId))
          return res.status(409).json({ error: 'adminEmail already belongs to another workspace; refusing to move it.' });
        admin = existing;
      }
    }
    const instance = {
      id: tenantId, name, description: String(req.body?.description || '').slice(0, 1000),
      status: 'Active', createdAt: new Date().toISOString(), createdBy: 'horizon-provision',
      horizonIdempotencyKeyHash: keyHash, horizonPayloadHash: payloadHash,
      horizonAdminEmail: adminEmail || undefined,
    };
    instances.push(instance);
    if (adminEmail && !admin) {
      admin = await createAuthUser({
        email: adminEmail,
        password: crypto.randomBytes(48).toString('base64url'),
        name: String(req.body?.adminName || adminEmail.split('@')[0]).slice(0, 120),
        role: 'admin', // client admin: scoped to this tenant, never master
        instanceIds: [tenantId],
      });
      deps.ensureDirectoryUser(admin, 'r1');
    }
    deps.audit(req, 'horizon.provision', `${tenantId} admin=${adminEmail || '(none)'}`);
    return res.status(201).json({ ...publicTenant(instance), idempotentReplay: false });
  });

  app.get('/api/horizon/tenants/:id', (req: any, res: any) => {
    if (!gate(req, res)) return;
    const tenant = findTenant(String(req.params.id || '').toLowerCase());
    if (!tenant) return res.status(404).json({ error: 'Tenant not found.' });
    return res.json(publicTenant(tenant));
  });

  const setStatus = (status: string, action: string) => async (req: any, res: any) => {
    if (!gate(req, res)) return;
    const tenant = findTenant(String(req.params.id || '').toLowerCase());
    if (!tenant) return res.status(404).json({ error: 'Tenant not found.' });
    tenant.status = status;
    const users = (await listAuthUsers()).filter((u) =>
      (u.instanceIds?.length ? u.instanceIds : ['default']).includes(tenant.id));
    if (status === 'Active') {
      const restore: string[] = Array.isArray(tenant.horizonSuspendedUserIds)
        ? tenant.horizonSuspendedUserIds : [];
      for (const u of users)
        if (restore.includes(u.id) && u.disabled)
          await updateAuthUser(u.id, { disabled: false }); // bumps tokenVersion
      tenant.horizonSuspendedUserIds = [];
    } else {
      // Suspend/deprovision: disable tenant accounts; updateAuthUser
      // bumps token_version, revoking every live session at once.
      const suspended: string[] = Array.isArray(tenant.horizonSuspendedUserIds)
        ? tenant.horizonSuspendedUserIds : [];
      for (const u of users) {
        if (!u.disabled) {
          await updateAuthUser(u.id, { disabled: true });
          if (!suspended.includes(u.id)) suspended.push(u.id);
        }
      }
      tenant.horizonSuspendedUserIds = suspended;
    }
    deps.audit(req, action, tenant.id);
    return res.json(publicTenant(tenant));
  };
  app.post('/api/horizon/tenants/:id/suspend', setStatus('Suspended', 'horizon.suspend'));
  app.post('/api/horizon/tenants/:id/deprovision', setStatus('Deprovisioned', 'horizon.deprovision'));
  app.post('/api/horizon/tenants/:id/resume', setStatus('Active', 'horizon.resume'));
}
