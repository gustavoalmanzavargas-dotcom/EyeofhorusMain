// Agent update-framework connection (Workstream A).
//
// The update server itself is a SEPARATE system/server (Gustavo,
// 2026-12-17), built as the standalone deployable in update-server/.
// This module is the console side of the connection:
//   - config: separate update-server URL, channel, staged-rollout %,
//     target/rollback version, pinned Ed25519 signing public key;
//   - agents receive a directive on heartbeat (URL + public key + whether
//     they are in the rollout bucket) and poll the update server
//     themselves, verifying the signed manifest before applying
//     (agent/eyeofhorus-agent.mjs checkForUpdate);
//   - console API for update status / version compliance, staged rollout,
//     rollback, and push (check_update / apply_update / rollback_update
//     commands over the existing command channel);
//   - a console-side manifest check that fetches + signature-verifies the
//     update server's manifest, so a bad signer is caught from the console.
// Local proof server: scripts/update-test-server.mjs (dev only).
import crypto from 'crypto';
import type { Express, Request, Response } from 'express';
import { KvStore, actorOf, asyncRoute, cleanStr, isAdmin, isMasterAdmin, nowIso, requireMasterAdmin } from './suitesStore';
import { assertOutboundUrl, safeFetch, readBodyCapped } from './security';

export interface UpdateConfig {
  updateServerUrl: string;
  channel: string;
  targetVersion: string | null;
  rolloutPercent: number;
  rollbackVersion: string | null;
  signingPublicKeyPem: string;
  checkIntervalHours: number;
}
interface UpdateState {
  config: UpdateConfig;
  history: Array<{ at: string; by: string; action: string; detail: string }>;
}

const store = new KvStore<UpdateState>('wsA.agentUpdates', () => ({
  config: {
    updateServerUrl: (process.env.UPDATE_SERVER_URL || '').replace(/\/+$/, ''),
    channel: process.env.UPDATE_CHANNEL || 'stable',
    targetVersion: process.env.UPDATE_TARGET_VERSION || null,
    rolloutPercent: 100,
    rollbackVersion: null,
    signingPublicKeyPem: process.env.UPDATE_SIGNING_PUBLIC_KEY_PEM || '',
    checkIntervalHours: 6,
  },
  history: [],
}));
// NOTE: warmed in registerAgentUpdateRoutes (after DB init), not at
// import time, so persisted config is not masked by pre-DB defaults.

export async function getUpdateConfig(): Promise<UpdateConfig> {
  return (await store.load()).config;
}
export function getUpdateConfigSync(): UpdateConfig | null {
  return store.peek()?.config || null;
}

export function compareVersions(a: string, b: string): number {
  const pa = String(a || '0').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0').split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) < (pb[i] || 0) ? -1 : 1;
  }
  return 0;
}

/** Deterministic staged-rollout bucket: same agent+version, same answer. */
export function inRolloutBucket(agentId: string, version: string, percent: number): boolean {
  if (percent >= 100) return true;
  if (percent <= 0) return false;
  const h = crypto.createHash('sha256').update(`${agentId}:${version}`).digest();
  return h.readUInt32BE(0) % 100 < percent;
}

/** Canonical bytes the update server signs (Ed25519). Keep in sync with
 *  agent/eyeofhorus-agent.mjs and scripts/update-test-server.mjs. */
export function canonicalManifest(m: any): string {
  const o: any = {
    version: m.version, channel: m.channel, url: m.url,
    sha256: m.sha256, releasedAt: m.releasedAt,
  };
  if (m.rollback) o.rollback = true; // signed rollback (update-server/)
  return JSON.stringify(o);
}
export function verifyManifestSignature(manifest: any, publicKeyPem: string): boolean {
  try {
    if (!manifest?.signature || !publicKeyPem) return false;
    return crypto.verify(null, Buffer.from(canonicalManifest(manifest)),
      crypto.createPublicKey(publicKeyPem), Buffer.from(manifest.signature, 'base64'));
  } catch { return false; }
}

/** Directive handed to an agent on heartbeat/enroll. */
export function updateDirectiveFor(agent: any) {
  const cfg = getUpdateConfigSync();
  if (!cfg || !cfg.updateServerUrl) {
    return { configured: false, note: 'No update server configured (set UPDATE_SERVER_URL or PUT /api/agent-updates/config).' };
  }
  const current = String(agent?.version || '');
  let action: 'none' | 'apply' | 'rollback' = 'none';
  // Health-gated updates (phase 11): never stack a new apply directive
  // on an agent whose previous update is still pending confirmation.
  // A rollback directive still goes through (it is the escape hatch).
  const pendingConfirmation =
    /pending-confirmation$/.test(String(agent?.updateStatus?.state || ''));
  if (cfg.rollbackVersion && current && compareVersions(current, cfg.rollbackVersion) > 0) action = 'rollback';
  else if (pendingConfirmation) action = 'none';
  else if (cfg.targetVersion && current && compareVersions(current, cfg.targetVersion) < 0 &&
    inRolloutBucket(agent.id, cfg.targetVersion, cfg.rolloutPercent)) action = 'apply';
  return {
    configured: true,
    updateServerUrl: cfg.updateServerUrl,
    channel: cfg.channel,
    targetVersion: cfg.targetVersion,
    rollbackVersion: cfg.rollbackVersion,
    rolloutPercent: cfg.rolloutPercent,
    inRolloutBucket: cfg.targetVersion
      ? inRolloutBucket(agent.id, cfg.targetVersion, cfg.rolloutPercent) : null,
    signingPublicKeyPem: cfg.signingPublicKeyPem || null,
    checkIntervalHours: cfg.checkIntervalHours,
    action,
  };
}

export interface AgentUpdatesContext {
  getAgents: () => any[];
  saveState: () => Promise<void> | void;
  queueCommand?: (agent: any, type: string, params: any, createdBy: string) => any;
}

function scopedAgents(req: Request, ctx: AgentUpdatesContext): any[] {
  const agents = ctx.getAgents() || [];
  if (isMasterAdmin(req)) return agents;
  const allowed: string[] = (req as any).auth?.instanceIds?.length
    ? (req as any).auth.instanceIds : ['default'];
  return agents.filter((a) => allowed.includes(a.instanceId || 'default'));
}

export function agentUpdateStatus(agent: any, cfg: UpdateConfig) {
  const current = String(agent.version || '');
  const target = cfg.rollbackVersion || cfg.targetVersion;
  const pendingConfirmation =
    /pending-confirmation$/.test(String(agent.updateStatus?.state || ''));
  const compliance = pendingConfirmation ? 'update-pending-confirmation'
    : agent.updateStatus?.state === 'auto-rolled-back' ? 'auto-rolled-back'
    : !current ? 'unknown-version'
    : !target ? 'no-target-set'
    : compareVersions(current, target) === 0 ? 'compliant'
    : compareVersions(current, target) < 0
      ? (cfg.targetVersion && inRolloutBucket(agent.id, cfg.targetVersion, cfg.rolloutPercent)
        ? 'update-pending-in-rollout' : 'update-pending-not-in-rollout')
      : 'ahead-of-target';
  return {
    agentId: agent.id, name: agent.name, instanceId: agent.instanceId || 'default',
    version: current || null, targetVersion: target, compliance,
    lastSeen: agent.lastSeen || null,
    update: agent.updateStatus || null,
    updateHistory: Array.isArray(agent.updateHistory) ? agent.updateHistory : [],
  };
}

export function registerAgentUpdateRoutes(app: Express, ctx: AgentUpdatesContext): void {
  store.load().catch(() => undefined);
  app.get('/api/agent-updates/config', requireMasterAdmin, asyncRoute(async (_req, res) => {
    const state = await store.load();
    res.json({ config: state.config, history: state.history.slice(-50),
      configured: !!state.config.updateServerUrl,
      note: state.config.updateServerUrl ? undefined
        : 'Update server is a separate system; set its URL + signing public key here when it exists.' });
  }));

  app.put('/api/agent-updates/config', requireMasterAdmin, asyncRoute(async (req, res) => {
    if (req.body?.updateServerUrl) {
      try { await assertOutboundUrl(cleanStr(req.body.updateServerUrl, 500)); }
      catch (e: any) { res.status(400).json({ error: e.message }); return; }
    }
    const state = await store.mutate((s) => {
      const c = s.config;
      if (req.body?.updateServerUrl !== undefined)
        c.updateServerUrl = cleanStr(req.body.updateServerUrl, 500).replace(/\/+$/, '');
      if (req.body?.channel !== undefined) c.channel = cleanStr(req.body.channel, 50) || 'stable';
      if (req.body?.targetVersion !== undefined) c.targetVersion = cleanStr(req.body.targetVersion, 50) || null;
      if (req.body?.rollbackVersion !== undefined) c.rollbackVersion = cleanStr(req.body.rollbackVersion, 50) || null;
      if (req.body?.signingPublicKeyPem !== undefined)
        c.signingPublicKeyPem = String(req.body.signingPublicKeyPem || '').slice(0, 4000);
      if (req.body?.rolloutPercent !== undefined)
        c.rolloutPercent = Math.min(100, Math.max(0, Number(req.body.rolloutPercent) || 0));
      if (req.body?.checkIntervalHours !== undefined)
        c.checkIntervalHours = Math.min(168, Math.max(1, Number(req.body.checkIntervalHours) || 6));
      s.history.push({ at: nowIso(), by: actorOf(req), action: 'config',
        detail: `url=${c.updateServerUrl || '(none)'} channel=${c.channel} target=${c.targetVersion || '(none)'} rollout=${c.rolloutPercent}%` });
      return s;
    });
    res.json({ config: state.config });
  }));

  // Staged rollout: set target + percent; agents outside the bucket wait.
  app.post('/api/agent-updates/rollout', requireMasterAdmin, asyncRoute(async (req, res) => {
    const version = cleanStr(req.body?.version, 50);
    if (!version) { res.status(400).json({ error: 'version is required' }); return; }
    const percent = Math.min(100, Math.max(0, Number(req.body?.percent ?? 100)));
    const state = await store.mutate((s) => {
      s.config.targetVersion = version;
      s.config.rolloutPercent = percent;
      s.config.rollbackVersion = null;
      if (req.body?.channel) s.config.channel = cleanStr(req.body.channel, 50);
      s.history.push({ at: nowIso(), by: actorOf(req), action: 'rollout',
        detail: `target ${version} at ${percent}% on ${s.config.channel}` });
      return s;
    });
    const eligible = scopedAgents(req, ctx)
      .filter((a) => a.version && compareVersions(a.version, version) < 0 &&
        inRolloutBucket(a.id, version, percent)).length;
    res.json({ config: state.config, eligibleAgents: eligible });
  }));

  // Rollback: agents newer than the rollback version are directed back;
  // each agent restores its own backed-up previous build (agent-side).
  app.post('/api/agent-updates/rollback', requireMasterAdmin, asyncRoute(async (req, res) => {
    const version = cleanStr(req.body?.version, 50);
    if (!version) { res.status(400).json({ error: 'version (to roll back to) is required' }); return; }
    const state = await store.mutate((s) => {
      s.config.rollbackVersion = version;
      s.config.targetVersion = version;
      s.config.rolloutPercent = 100;
      s.history.push({ at: nowIso(), by: actorOf(req), action: 'rollback',
        detail: `roll back to ${version}` });
      return s;
    });
    res.json({ config: state.config });
  }));

  app.get('/api/agent-updates/status', asyncRoute(async (req, res) => {
    const cfg = await getUpdateConfig();
    const rows = scopedAgents(req, ctx).map((a) => agentUpdateStatus(a, cfg));
    const byCompliance: Record<string, number> = {};
    for (const r of rows) byCompliance[r.compliance] = (byCompliance[r.compliance] || 0) + 1;
    res.json({ configured: !!cfg.updateServerUrl, config: cfg, byCompliance, agents: rows });
  }));

  // Console-side manifest check against the separate update server:
  // fetch + Ed25519-verify, exactly what the agent will do.
  app.post('/api/agent-updates/check-manifest', requireMasterAdmin, asyncRoute(async (req, res) => {
    const cfg = await getUpdateConfig();
    const base = cleanStr(req.body?.updateServerUrl, 500).replace(/\/+$/, '') || cfg.updateServerUrl;
    if (!base) { res.status(400).json({ error: 'No update server URL configured.' }); return; }
    const channel = cleanStr(req.body?.channel, 50) || cfg.channel;
    try {
      const r = await safeFetch(`${base}/manifest?channel=${encodeURIComponent(channel)}`,
        { signal: AbortSignal.timeout(10000) });
      if (!r.ok) { res.status(502).json({ error: `Update server manifest HTTP ${r.status}` }); return; }
      const manifest: any = JSON.parse(await readBodyCapped(r, 500_000));
      const pub = String(req.body?.signingPublicKeyPem || cfg.signingPublicKeyPem || '');
      res.json({ manifest, signatureValid: pub ? verifyManifestSignature(manifest, pub) : null,
        note: pub ? undefined : 'No signing public key configured; signature not verified.' });
    } catch (e: any) {
      res.status(502).json({ error: `Update server unreachable: ${e.message}` });
    }
  }));

  // Push an update action to agents now (command channel), scoped.
  app.post('/api/agent-updates/push', requireMasterAdmin, asyncRoute(async (req: Request, res: Response) => {
    const action = cleanStr(req.body?.action, 30) || 'apply';
    const type = action === 'check' ? 'check_update'
      : action === 'rollback' ? 'rollback_update' : 'apply_update';
    if (!ctx.queueCommand) { res.status(501).json({ error: 'Command channel not wired.' }); return; }
    const ids: string[] = Array.isArray(req.body?.agentIds) ? req.body.agentIds.slice(0, 500).map(String) : [];
    const targets = scopedAgents(req, ctx).filter((a) => !ids.length || ids.includes(a.id));
    if (!targets.length) { res.status(404).json({ error: 'No matching agents in your scope.' }); return; }
    const commands = targets.map((a) => ctx.queueCommand!(a, type,
      { version: cleanStr(req.body?.version, 50) || undefined }, actorOf(req)));
    res.status(202).json({ queued: commands.length, type,
      commands: commands.map((c: any) => ({ id: c.id, agentId: c.agentId, status: c.status })) });
  }));

  // Agent reports its update check/apply/rollback outcome here.
  app.post('/api/agents/:id/update-report', asyncRoute(async (req, res) => {
    const agent = (ctx.getAgents() || []).find((a) => a.id === String(req.params.id) || a.name === String(req.params.id));
    if (!agent) { res.status(404).json({ error: 'Agent not found' }); return; }
    if (!(req as any).auth?.agent || (req as any).auth?.uid || (req as any).auth?.agentId !== agent.id) {
      res.status(403).json({ error: 'Per-agent key for this agent required' }); return;
    }
    const b = req.body || {};
    agent.updateStatus = {
      state: cleanStr(b.state, 50) || 'reported',
      fromVersion: cleanStr(b.fromVersion, 50) || agent.version || null,
      toVersion: cleanStr(b.toVersion, 50) || null,
      channel: cleanStr(b.channel, 50) || null,
      signatureValid: typeof b.signatureValid === 'boolean' ? b.signatureValid : null,
      detail: cleanStr(b.detail, 500),
      at: nowIso(),
    };
    // Health-gated (phase 11): 'applied-pending-confirmation' /
    // 'rollback-pending-confirmation' deliberately do NOT move the
    // agent's recorded version. Only a confirmed applied / rolled-back
    // / auto-rolled-back report from the new build does.
    if (['applied', 'rolled-back', 'auto-rolled-back'].includes(b.state) && b.toVersion)
      agent.version = String(b.toVersion).slice(0, 50);
    if (!Array.isArray(agent.updateHistory)) agent.updateHistory = [];
    agent.updateHistory.unshift(agent.updateStatus);
    if (agent.updateHistory.length > 20) agent.updateHistory.length = 20;
    agent.lastSeen = nowIso();
    await ctx.saveState();
    res.json({ success: true, updateStatus: agent.updateStatus });
  }));
}
