// SCA/CIS scanning, DNS blocking and the content-pack marketplace
// (phase 2, workstream A). These replace three honest stubs:
//   - POST /api/wazuh/sca/scan was 501 (no Wazuh manager): now the real
//     endpoint agent runs evidence-based CIS-style checks on its own host
//     (agent command `sca_scan`, plus agent-scheduled scans reported via
//     telemetry) and results are persisted per agent with scan history.
//   - POST /api/webroot/dns-block was 501 (no Webroot): now agents enforce
//     a managed hosts-file sinkhole blocklist (exact host + www, with
//     rollback) and verify resolution after applying. Enforcement level
//     and limits are labelled in every response: hosts-file blocking
//     covers system-resolver lookups only; apps using DNS-over-HTTPS or
//     direct IPs bypass it, and subdomains other than www are not covered.
//   - Content packs were a flag flip over an always-empty list: now a
//     real versioned catalog ships in content-packs/ (index.json carries
//     a SHA-256 per pack file, verified before install/update), install
//     applies detection rules / SOAR playbooks / dashboard saved queries /
//     compliance checklists into the live collections, uninstall removes
//     exactly what install added, and update re-applies when the catalog
//     version is newer than the installed version.
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { queueCommand, waitForCommand, isAgentOnline } from './agentChannel';
import { readFileCappedSync } from './security';

export interface ScaDnsPacksContext {
  getAgents: () => any[];
  getScaPolicies: () => any[];
  setScaPolicies: (v: any[]) => void;
  getScaScanHistory: () => any[];
  setScaScanHistory: (v: any[]) => void;
  getDnsQueryLogs: () => any[];
  setDnsQueryLogs: (v: any[]) => void;
  getDnsBlocklist: () => any[];
  setDnsBlocklist: (v: any[]) => void;
  getContentPackInstalls: () => any[];
  getDetectionRules: () => any[];
  getSoarPlaybooks: () => any[];
  getSavedQueries: () => any[];
  getAlerts: () => any[];
  getSystemConfig: () => any;
  setSystemConfig: (patch: any) => void;
  saveState: () => Promise<void> | void;
  // Phase 9B: SCA/DNS direct alerts are exception-checked like ingest
  // (server.ts supplies the matcher; true = suppress, do not store).
  exceptionSuppressesAlert?: (alert: any) => boolean;
  audit: (req: any, action: string, detail?: string) => void;
  scoped: (req: any, list: any[]) => any[];
  inScope: (req: any, r: any) => boolean;
  recordInstance: (r: any) => string;
}

const nowIso = () => new Date().toISOString();
const ENFORCEMENT_LABEL =
  'hosts-file sinkhole (0.0.0.0/::) managed by the endpoint agent; covers exact host + www via the system resolver only — DNS-over-HTTPS, direct-IP traffic and other subdomains bypass it';

// ---------------------------------------------------------------------------
// SCA persistence (shared by on-demand command results and agent-scheduled
// telemetry reports; deduped by scanId so both paths can fire safely)
// ---------------------------------------------------------------------------
export function persistScaResult(ctx: ScaDnsPacksContext, agent: any, result: any, source: string) {
  if (!result || !Array.isArray(result.checks)) return null;
  const scanId = String(result.scanId || '');
  const history = ctx.getScaScanHistory();
  if (scanId && history.some((h) => h.scanId === scanId))
    return ctx.getScaPolicies().find((p) => p.agentId === agent.id) || null;
  const checks = result.checks.map((c: any) => ({
    id: `${agent.id}:${c.id}`,
    policyId: `sca-${agent.id}`,
    title: String(c.title || c.id),
    cisControl: String(c.cisControl || ''),
    result: ['PASSED', 'FAILED', 'NOT_ASSESSED'].includes(c.result) ? c.result : 'NOT_ASSESSED',
    evidence: String(c.evidence || '').slice(0, 600),
    rationale: String(c.rationale || ''),
    remediation: String(c.remediation || ''),
    severity: c.severity || 'medium',
    agentName: agent.name,
  }));
  const passCount = checks.filter((c: any) => c.result === 'PASSED').length;
  const failCount = checks.filter((c: any) => c.result === 'FAILED').length;
  const notAssessedCount = checks.filter((c: any) => c.result === 'NOT_ASSESSED').length;
  const assessed = passCount + failCount;
  const policy = {
    id: `sca-${agent.id}`,
    agentId: agent.id,
    agentName: agent.name,
    hostname: result.hostname || agent.hostname || agent.name,
    instanceId: agent.instanceId || 'default',
    name: `CIS-style hardening assessment — ${agent.name}`,
    benchmark: result.benchmark || 'CIS-style (Cyverax Horus Shield agent checks)',
    targetOS: result.targetOS || agent.os || '',
    platform: result.platform || '',
    passCount, failCount, notAssessedCount,
    // Score is over assessed checks only; NOT ASSESSED never inflates it.
    scoreRatio: assessed ? Math.round((passCount / assessed) * 100) : 0,
    checks,
    scannedAt: result.finishedAt || nowIso(),
    startedAt: result.startedAt || null,
    source,
    scanId: scanId || null,
  };
  const previous = ctx.getScaPolicies().find((p) => p.agentId === agent.id);
  ctx.setScaPolicies([policy, ...ctx.getScaPolicies().filter((p) => p.agentId !== agent.id)]);
  history.unshift({
    scanId: scanId || `sca-${Date.now()}`, agentId: agent.id, agentName: agent.name,
    instanceId: policy.instanceId, scannedAt: policy.scannedAt, source,
    passCount, failCount, notAssessedCount, scoreRatio: policy.scoreRatio,
    failedCheckIds: checks.filter((c: any) => c.result === 'FAILED').map((c: any) => c.id),
  });
  ctx.setScaScanHistory(history.slice(0, 200));
  agent.sca = { scannedAt: policy.scannedAt, passCount, failCount, notAssessedCount, scoreRatio: policy.scoreRatio };
  // Alert only on newly failing checks, so scheduled scans do not spam.
  // Phase 9B: exception-checked on the scanned host; a suppressed alert
  // leaves the policy/history/agent SCA record as evidence, annotated.
  const prevFailed = new Set((previous?.checks || []).filter((c: any) => c.result === 'FAILED').map((c: any) => c.id));
  const newFailures = checks.filter((c: any) => c.result === 'FAILED' && !prevFailed.has(c.id));
  if (newFailures.length && previous) {
    const candidate: any = {
      id: `al-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
      time: nowIso().slice(11, 19), timestamp: nowIso().replace('T', ' ').slice(0, 19),
      agentId: agent.id, agentName: agent.name, agent: agent.name,
      instanceId: policy.instanceId, tactic: 'SCA CIS Hardening', technique: '', Mitre: '',
      description: `SCA scan on "${agent.name}" found ${newFailures.length} newly failing CIS check(s): ${newFailures.map((c: any) => c.title).join('; ').slice(0, 500)}`,
      level: 8, ruleId: '90400', rule: 'SCA New Hardening Failures', status: 'New',
      exceptionContext: { source: 'sca', host: agent.name },
    };
    if (ctx.exceptionSuppressesAlert?.(candidate)) {
      (policy as any).alertSuppressedByExceptionId =
        candidate.suppressedByExceptionId || null;
      const hist = ctx.getScaScanHistory()[0];
      if (hist && hist.scanId === (scanId || hist.scanId))
        hist.alertSuppressedByExceptionId = candidate.suppressedByExceptionId || null;
    } else {
      delete candidate.exceptionContext;
      ctx.getAlerts().unshift(candidate);
    }
  }
  ctx.saveState();
  return policy;
}

// ---------------------------------------------------------------------------
// DNS logs / blocklist persistence
// ---------------------------------------------------------------------------
export function appendDnsLogs(ctx: ScaDnsPacksContext, agent: any, events: any[]) {
  let added = 0;
  for (const e of events || []) {
    if (!e?.domain) continue;
    if (e.id && ctx.getDnsQueryLogs().some((l) => l.id === e.id)) continue;
    const record: any = {
      id: e.id || `dns-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
      timestamp: e.timestamp || nowIso(),
      agentId: agent?.id || e.agentId || '',
      agentName: agent?.name || e.agentName || '',
      instanceId: agent?.instanceId || e.instanceId || 'default',
      domain: String(e.domain).toLowerCase(),
      category: e.category || 'DNS query',
      action: e.action || 'ALLOWED',
      clientIp: e.clientIp || agent?.ip || '',
      source: e.source || 'agent',
      detail: e.detail || '',
      enforcement: ENFORCEMENT_LABEL,
    };
    ctx.getDnsQueryLogs().unshift(record);
    added++;
    // Phase 9B: a real blocked DNS query (resolver log) is a detection
    // alert, exception-checked on host + domain + client IP; operator
    // block/unblock verification events (source agent-verification) are
    // not detections and never alert. Deduped per agent+domain for
    // 5 minutes (repeat queries increment the open alert). The DNS log
    // record above remains as evidence when suppressed, annotated.
    if (/^BLOCKED/.test(record.action) && record.source === 'dnsmasq-log') {
      const candidate: any = {
        id: `al-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
        time: nowIso().slice(11, 19), timestamp: nowIso().replace('T', ' ').slice(0, 19),
        createdAt: nowIso(), lastSeen: nowIso(), count: 1,
        agentId: record.agentId, agentName: record.agentName, agent: record.agentName,
        instanceId: record.instanceId, tactic: 'DNS Blocking', technique: '', Mitre: '',
        description: `Blocked DNS query for ${record.domain} on "${record.agentName || 'unknown agent'}"` +
          `${record.clientIp ? ` from ${record.clientIp}` : ''} (category ${record.category}).`,
        level: 8, ruleId: '90430', rule: 'Blocked DNS Query', status: 'New',
        domain: record.domain, srcip: record.clientIp,
        exceptionContext: { source: 'dns', host: record.agentName,
          domain: record.domain, sourceIp: record.clientIp },
      };
      if (ctx.exceptionSuppressesAlert?.(candidate)) {
        record.alertSuppressedByExceptionId =
          candidate.suppressedByExceptionId || null;
      } else {
        delete candidate.exceptionContext;
        const existing = ctx.getAlerts().find((a) => a.ruleId === '90430' &&
          a.agentId === record.agentId && a.domain === record.domain &&
          (a.instanceId || 'default') === record.instanceId &&
          Date.now() - Date.parse(a.lastSeen || a.createdAt || a.timestamp) < 5 * 60 * 1000 &&
          !/closed|resolved/i.test(a.status || ''));
        if (existing) {
          existing.count = (existing.count || 1) + 1;
          existing.lastSeen = nowIso();
        } else ctx.getAlerts().unshift(candidate);
      }
    }
  }
  if (added) {
    ctx.setDnsQueryLogs(ctx.getDnsQueryLogs().slice(0, 1000));
    ctx.saveState();
  }
  return added;
}

function normalizeDomain(raw: any): string | null {
  let d = String(raw || '').trim().toLowerCase();
  d = d.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
  if (!/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(d)) return null;
  return d;
}

// ---------------------------------------------------------------------------
// Content-pack catalog (shipped in repo, re-read per request so deploying a
// newer catalog is exactly how updates appear; hashes verified each time)
// ---------------------------------------------------------------------------
export function contentPackDir(): string | null {
  const candidates = [
    process.env.CONTENT_PACK_DIR || '',
    path.join(process.cwd(), 'content-packs'),
    path.join(process.cwd(), '..', 'content-packs'),
    path.join(__dirname, '..', 'content-packs'),
    path.join(__dirname, 'content-packs'),
  ].filter(Boolean);
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'index.json'))) return dir;
  }
  return null;
}

interface CatalogPack { pack: any; sha256: string; integrityOk: boolean; integrityError?: string }
export function loadCatalog(): { packs: CatalogPack[]; catalogVersion: string | null; error?: string } {
  const dir = contentPackDir();
  if (!dir) return { packs: [], catalogVersion: null, error: 'content-packs/index.json not found on server' };
  let index: any;
  try { index = JSON.parse(readFileCappedSync(path.join(dir, 'index.json'), 1024 * 1024).toString('utf8')); }
  catch (e: any) { return { packs: [], catalogVersion: null, error: `catalog index unreadable: ${e.message}` }; }
  const packs: CatalogPack[] = [];
  for (const entry of index.packs || []) {
    try {
      const bytes = readFileCappedSync(path.join(dir, path.basename(String(entry.file || ''))), 16 * 1024 * 1024);
      const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
      const pack = JSON.parse(bytes.toString('utf8'));
      const integrityOk = sha256 === entry.sha256 && pack.id === entry.id && pack.version === entry.version;
      packs.push({
        pack, sha256, integrityOk,
        integrityError: integrityOk ? undefined
          : `integrity check failed for ${entry.id}: index sha256=${entry.sha256} version=${entry.version}, file sha256=${sha256} version=${pack.version}`,
      });
    } catch (e: any) {
      packs.push({ pack: { id: entry.id, name: entry.id, version: entry.version }, sha256: '', integrityOk: false, integrityError: String(e.message || e) });
    }
  }
  return { packs, catalogVersion: index.catalogVersion || null };
}

function compareVersions(a: string, b: string): number {
  const pa = String(a || '0').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0').split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) < (pb[i] || 0) ? -1 : 1;
  }
  return 0;
}

function scopedInstance(req: any): string {
  // Phase 47: 'all' scope for a client admin resolves inside its own
  // workspaces, never to the master ('default') workspace.
  if (req?.instanceId && req.instanceId !== 'all') return req.instanceId;
  const allowed: string[] = req?.allowedInstances?.length ? req.allowedInstances
    : (req?.auth?.instanceIds?.length ? req.auth.instanceIds : ['default']);
  const want = typeof req?.body?.instanceId === 'string' ? req.body.instanceId : '';
  return want && (req?.auth?.masterAdmin === true || allowed.includes(want))
    ? want : allowed[0];
}
function packView(ctx: ScaDnsPacksContext, req: any, entry: CatalogPack) {
  const p = entry.pack;
  const instanceId = scopedInstance(req);
  const install = ctx.getContentPackInstalls().find(
    (i) => i.id === p.id && ctx.recordInstance(i) === instanceId && i.installed);
  return {
    id: p.id, name: p.name, category: p.category, version: p.version,
    author: p.author, description: p.description,
    rulesCount: (p.detectionRules || []).length,
    dashboardsCount: (p.dashboards || []).length,
    playbooksCount: (p.playbooks || []).length,
    complianceCount: (p.compliance || []).length,
    installed: !!install,
    installedVersion: install?.installedVersion || null,
    installedAt: install?.installedAt || null,
    updateAvailable: !!install && compareVersions(p.version, install.installedVersion || '0') > 0,
    integrityHash: entry.sha256,
    integrityOk: entry.integrityOk,
    ...(entry.integrityError ? { integrityError: entry.integrityError } : {}),
    verifiedSigned: false,
    instanceId,
  };
}

function applyPack(ctx: ScaDnsPacksContext, entry: CatalogPack, instanceId: string, actor: string) {
  const p = entry.pack;
  const applied = { rules: [] as string[], playbooks: [] as string[], dashboards: [] as string[] };
  for (const r of p.detectionRules || []) {
    const id = `pack:${p.id}:${instanceId}:${r.id}`;
    const record = {
      id, ruleId: `PACK-${p.id}-${r.id}`, version: p.version,
      name: r.name, author: p.author, description: r.description || '',
      ruleType: 'content-pack', severity: r.severity || 'Medium',
      riskScore: null, confidence: null, status: 'Enabled', enabled: true,
      mitre: r.mitre || { tactic: '', technique: '' },
      query: r.query || '', schedule: r.schedule || '', lookback: r.lookback || '',
      investigationGuide: r.investigationGuide || [], responseActions: [],
      yamlCode: '', condition: r.condition || null, threshold: r.threshold || null,
      level: r.level ?? null, instanceId,
      sourcePack: p.id, sourcePackVersion: p.version,
      lastModified: nowIso().split('T')[0],
    };
    const rules = ctx.getDetectionRules();
    const idx = rules.findIndex((x) => x.id === id);
    if (idx >= 0) rules[idx] = { ...rules[idx], ...record }; else rules.unshift(record);
    applied.rules.push(id);
  }
  for (const pb of p.playbooks || []) {
    const id = `pack:${p.id}:${instanceId}:${pb.id}`;
    const record = {
      id, name: pb.name, description: pb.description || '', trigger: pb.trigger || 'manual',
      actions: Array.isArray(pb.actions) ? pb.actions : [], enabled: true, executions: [],
      instanceId, createdAt: nowIso(), createdBy: actor,
      sourcePack: p.id, sourcePackVersion: p.version,
    };
    const playbooks = ctx.getSoarPlaybooks();
    const idx = playbooks.findIndex((x) => x.id === id);
    if (idx >= 0) playbooks[idx] = { ...playbooks[idx], ...record, executions: playbooks[idx].executions || [] };
    else playbooks.unshift(record);
    applied.playbooks.push(id);
  }
  for (const d of p.dashboards || []) {
    const id = `pack:${p.id}:${instanceId}:${d.id}`;
    const record = {
      id, name: d.name, description: d.description || '', query: d.query || '',
      category: d.category || 'Content Pack Dashboard', author: p.author, lastRun: '',
      instanceId, sourcePack: p.id, sourcePackVersion: p.version,
    };
    const queries = ctx.getSavedQueries();
    const idx = queries.findIndex((x) => x.id === id);
    if (idx >= 0) queries[idx] = { ...queries[idx], ...record }; else queries.unshift(record);
    applied.dashboards.push(id);
  }
  return applied;
}

function removeApplied(ctx: ScaDnsPacksContext, install: any) {
  const applied = install?.appliedIds || { rules: [], playbooks: [], dashboards: [] };
  const remove = (list: any[], ids: string[]) => {
    let removed = 0;
    for (let i = list.length - 1; i >= 0; i--) {
      if (ids.includes(list[i].id)) { list.splice(i, 1); removed++; }
    }
    return removed;
  };
  return {
    rules: remove(ctx.getDetectionRules(), applied.rules || []),
    playbooks: remove(ctx.getSoarPlaybooks(), applied.playbooks || []),
    dashboards: remove(ctx.getSavedQueries(), applied.dashboards || []),
  };
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------
export function registerScaDnsPackRoutes(app: any, ctx: ScaDnsPacksContext) {
  const requireOperator = (req: any, res: any) => {
    if (req.auth?.agent && !req.auth?.uid) {
      res.status(403).json({ error: 'Operator session required for this action' });
      return false;
    }
    return true;
  };
  const instanceOf = (req: any) => scopedInstance(req);
  const targetAgents = (req: any, agentId?: string) => {
    const agents = ctx.getAgents().filter((a) => ctx.inScope(req, a));
    if (agentId) return agents.filter((a) => a.id === agentId || a.name === agentId);
    return agents.filter((a) => isAgentOnline(a));
  };

  // --- SCA ---
  app.get('/api/wazuh/sca', (req: any, res: any) => res.json(ctx.scoped(req, ctx.getScaPolicies())));
  app.get('/api/wazuh/sca/scans', (req: any, res: any) =>
    res.json(ctx.scoped(req, ctx.getScaScanHistory()).slice(0, 100)));
  app.get('/api/wazuh/sca/schedule', (req: any, res: any) => res.json({
    intervalHours: Number(ctx.getSystemConfig().scaIntervalHours ?? 24),
    note: 'Agents run the SCA scan on this interval (0 disables) and report results to the console; on-demand scans run immediately via the command channel.',
  }));
  app.put('/api/wazuh/sca/schedule', (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    // Phase 47: SCA interval is deployment-global system config.
    if (req.auth?.masterAdmin !== true)
      return res.status(403).json({ error: 'Forbidden: master-admin only. The SCA schedule is deployment-global.' });
    const hours = Number(req.body?.intervalHours);
    if (!Number.isFinite(hours) || hours < 0 || hours > 720)
      return res.status(400).json({ error: 'intervalHours must be between 0 and 720 (0 disables scheduled SCA scans).' });
    ctx.setSystemConfig({ scaIntervalHours: hours });
    ctx.audit(req, 'sca.schedule', `intervalHours=${hours}`);
    ctx.saveState();
    return res.json({ success: true, intervalHours: hours });
  });
  app.post('/api/wazuh/sca/scan', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agentId = req.body?.agentId ? String(req.body.agentId) : undefined;
    const agents = targetAgents(req, agentId);
    if (!agents.length) {
      return res.status(409).json({
        success: false, configured: true, source: 'eyeofhorus-agent',
        scaPolicies: ctx.scoped(req, ctx.getScaPolicies()),
        error: agentId
          ? `Agent '${agentId}' not found in this instance.`
          : 'No online agents in this instance to run an SCA scan. Deploy/start an agent first; scheduled scans also report automatically.',
      });
    }
    const waitMs = Math.min(Math.max(Number(req.body?.waitSec ?? 60), 0), 600) * 1000;
    const results: any[] = [];
    for (const agent of agents) {
      const cmd = queueCommand(ctx as any, agent, 'sca_scan', {}, req.auth?.email || '');
      let final = cmd;
      if (waitMs > 0 && isAgentOnline(agent)) final = (await waitForCommand(cmd.id, waitMs)) || cmd;
      if (final.status === 'completed') {
        const policy = persistScaResult(ctx, agent, final.result, 'on-demand');
        results.push({ agentId: agent.id, agentName: agent.name, status: 'completed', commandId: cmd.id,
          passCount: policy?.passCount, failCount: policy?.failCount,
          notAssessedCount: policy?.notAssessedCount, scoreRatio: policy?.scoreRatio });
      } else {
        results.push({ agentId: agent.id, agentName: agent.name, status: final.status,
          commandId: cmd.id, error: final.error || (isAgentOnline(agent) ? 'timed out waiting for agent' : 'agent offline; scan queued and will run when it reconnects') });
      }
    }
    ctx.audit(req, 'sca.scan', results.map((r) => `${r.agentName}:${r.status}`).join(', '));
    const completed = results.filter((r) => r.status === 'completed').length;
    return res.status(completed ? 200 : 202).json({
      success: completed > 0, configured: true, source: 'eyeofhorus-agent',
      scaPolicies: ctx.scoped(req, ctx.getScaPolicies()), results,
      message: completed
        ? `SCA scan complete on ${completed}/${results.length} agent(s): ${results.filter((r) => r.status === 'completed').map((r) => `${r.agentName} ${r.passCount} passed, ${r.failCount} failed, ${r.notAssessedCount} not assessed`).join('; ')}`
        : undefined,
      ...(completed === 0 ? { error: results.map((r) => `${r.agentName}: ${r.error}`).join('; ') } : {}),
    });
  });

  // --- DNS blocking ---
  app.get('/api/webroot/dns-logs', (req: any, res: any) =>
    res.json(ctx.scoped(req, ctx.getDnsQueryLogs()).slice(0, 500)));
  app.get('/api/webroot/dns-blocklist', (req: any, res: any) => res.json({
    enforcement: ENFORCEMENT_LABEL,
    blocklist: ctx.scoped(req, ctx.getDnsBlocklist()),
  }));
  // Agent sync: a (re)connecting agent fetches its instance blocklist and
  // applies it locally, so blocks queued while it was offline take effect.
  app.get('/api/agents/:id/dns-blocklist', (req: any, res: any) => {
    const agent = ctx.getAgents().find((a) => a.id === req.params.id || a.name === req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    if (!req.auth?.agent || req.auth?.uid || req.auth.agentId !== agent.id)
      return res.status(403).json({ error: 'Per-agent key for this agent required; enroll first' });
    const domains = ctx.getDnsBlocklist()
      .filter((b) => ctx.recordInstance(b) === (agent.instanceId || 'default'))
      .map((b) => b.domain);
    return res.json({ domains, enforcement: ENFORCEMENT_LABEL });
  });

  const dnsAction = async (req: any, res: any, block: boolean) => {
    if (!requireOperator(req, res)) return;
    const domain = normalizeDomain(req.body?.domain);
    if (!domain) return res.status(400).json({ error: 'A valid domain is required (e.g. evil.example.com).' });
    const instanceId = instanceOf(req);
    const category = String(req.body?.category || (block ? 'Blocked domain' : 'Unblocked domain'));
    let entry = ctx.getDnsBlocklist().find(
      (b) => b.domain === domain && ctx.recordInstance(b) === instanceId);
    if (block && !entry) {
      entry = {
        id: `dnsblock-${crypto.randomUUID()}`, domain, category, instanceId,
        status: 'pending', enforcement: [], createdBy: req.auth?.email || '',
        createdAt: nowIso(), updatedAt: nowIso(), enforcementLevel: ENFORCEMENT_LABEL,
      };
      ctx.getDnsBlocklist().unshift(entry);
    }
    if (!block && !entry)
      return res.status(404).json({ error: `Domain '${domain}' is not on the blocklist for this instance.` });

    const agents = targetAgents(req, req.body?.agentId ? String(req.body.agentId) : undefined);
    const waitMs = Math.min(Math.max(Number(req.body?.waitSec ?? 30), 0), 600) * 1000;
    const results: any[] = [];
    for (const agent of agents) {
      const cmd = queueCommand(ctx as any, agent, block ? 'dns_block' : 'dns_unblock',
        { domain, category }, req.auth?.email || '');
      let final = cmd;
      if (waitMs > 0 && isAgentOnline(agent)) final = (await waitForCommand(cmd.id, waitMs)) || cmd;
      const record = {
        agentId: agent.id, agentName: agent.name, status: final.status, commandId: cmd.id,
        via: final.result?.via || null, detail: final.result?.detail || final.error || '',
        verification: final.result?.verification || null, at: nowIso(),
      };
      results.push(record);
      if (block) {
        entry.enforcement = [record, ...(entry.enforcement || []).filter((e: any) => e.agentId !== agent.id)];
      }
      if (final.status === 'completed' && final.result?.dnsEvent) {
        appendDnsLogs(ctx, agent, [final.result.dnsEvent]);
      }
    }
    if (block) {
      const enforced = results.filter((r) => r.status === 'completed').length;
      entry.status = !agents.length ? 'pending-no-online-agent'
        : enforced === agents.length ? 'enforced'
        : enforced > 0 ? 'partially-enforced' : 'failed';
      entry.updatedAt = nowIso();
      entry.category = category;
    } else {
      // Unblock removes the console record; agents that were offline drop
      // the domain on their next blocklist sync (agent reconciles its
      // managed hosts section against the console list).
      ctx.setDnsBlocklist(ctx.getDnsBlocklist().filter((b) => b !== entry));
    }
    ctx.audit(req, block ? 'dns.block' : 'dns.unblock',
      `${domain}: ${results.map((r) => `${r.agentName}:${r.status}`).join(', ') || 'no online agents'}`);
    ctx.saveState();
    const completed = results.filter((r) => r.status === 'completed').length;
    const dnsLog = ctx.scoped(req, ctx.getDnsQueryLogs()).find((l) => l.domain === domain) || null;
    return res.status(agents.length && completed === 0 ? 202 : 200).json({
      success: block ? true : completed > 0 || !agents.length,
      configured: true, source: 'eyeofhorus-agent', domain, category,
      enforcement: ENFORCEMENT_LABEL,
      status: block ? entry.status : 'unblocked',
      blocklistEntry: block ? entry : null,
      results, dnsLog,
      message: !agents.length
        ? (block
          ? `Domain recorded on the blocklist; no online agents in this instance, so nothing is enforced yet. Agents apply it on next sync.`
          : `Domain removed from the blocklist; offline agents drop it on next sync.`)
        : block
          ? `Block ${entry.status} on ${completed}/${agents.length} agent(s) via ${ENFORCEMENT_LABEL}.`
          : completed
            ? `Unblock completed on ${completed}/${agents.length} agent(s); hosts-file entries removed (rollback).`
            : `Unblock removed from the console blocklist but failed on ${agents.length} agent(s); agents drop it on next blocklist sync if reachable.`,
      ...(agents.length && completed === 0
        ? { error: results.map((r) => `${r.agentName}: ${r.detail || r.status}`).join('; ') } : {}),
    });
  };
  app.post('/api/webroot/dns-block', (req: any, res: any) => dnsAction(req, res, true));
  app.post('/api/webroot/dns-unblock', (req: any, res: any) => dnsAction(req, res, false));
  app.delete('/api/webroot/dns-block/:domain', (req: any, res: any) => {
    req.body = { ...(req.body || {}), domain: req.params.domain };
    return dnsAction(req, res, false);
  });

  // --- Content-pack marketplace ---
  app.get('/api/content-packs', (req: any, res: any) => {
    const catalog = loadCatalog();
    if (catalog.error && !catalog.packs.length)
      return res.status(503).json({ error: `Content-pack catalog unavailable: ${catalog.error}` });
    return res.json(catalog.packs.map((entry) => packView(ctx, req, entry)));
  });
  app.get('/api/content-packs/:id', (req: any, res: any) => {
    const catalog = loadCatalog();
    const entry = catalog.packs.find((e) => e.pack.id === req.params.id);
    if (!entry) return res.status(404).json({ error: 'Content pack not found in catalog' });
    const instanceId = instanceOf(req);
    const install = ctx.getContentPackInstalls().find(
      (i) => i.id === entry.pack.id && ctx.recordInstance(i) === instanceId && i.installed);
    return res.json({
      ...packView(ctx, req, entry),
      contents: {
        detectionRules: entry.pack.detectionRules || [],
        playbooks: entry.pack.playbooks || [],
        dashboards: entry.pack.dashboards || [],
        compliance: entry.pack.compliance || [],
      },
      appliedIds: install?.appliedIds || null,
      complianceChecklist: install?.complianceChecklist || [],
      catalogVersion: catalog.catalogVersion,
    });
  });
  const installPack = (req: any, res: any, mode: 'install' | 'update') => {
    if (!requireOperator(req, res)) return;
    const catalog = loadCatalog();
    const entry = catalog.packs.find((e) => e.pack.id === req.params.id);
    if (!entry) return res.status(404).json({ error: 'Content pack not found in catalog' });
    if (!entry.integrityOk)
      return res.status(409).json({ success: false, error: `Refusing to ${mode}: ${entry.integrityError}` });
    const instanceId = instanceOf(req);
    const installs = ctx.getContentPackInstalls();
    const existing = installs.find((i) => i.id === entry.pack.id && ctx.recordInstance(i) === instanceId);
    if (mode === 'update') {
      if (!existing?.installed)
        return res.status(409).json({ success: false, error: 'Pack is not installed; install it first.' });
      if (compareVersions(entry.pack.version, existing.installedVersion || '0') <= 0)
        return res.json({ success: true, upToDate: true, pack: packView(ctx, req, entry),
          message: `Already at catalog version ${entry.pack.version}; no update available.` });
      removeApplied(ctx, existing); // drop old contents before applying new
    } else if (existing?.installed && existing.installedVersion === entry.pack.version) {
      return res.json({ success: true, alreadyInstalled: true, pack: packView(ctx, req, entry),
        message: `${entry.pack.name} v${entry.pack.version} is already installed.` });
    } else if (existing?.installed) {
      removeApplied(ctx, existing);
    }
    const appliedIds = applyPack(ctx, entry, instanceId, req.auth?.email || '');
    const record = {
      id: entry.pack.id, instanceId, installed: true,
      installedVersion: entry.pack.version, installedAt: nowIso(),
      installedBy: req.auth?.email || '', integrityHash: entry.sha256,
      appliedIds, complianceChecklist: entry.pack.compliance || [],
    };
    if (existing) Object.assign(existing, record); else installs.unshift(record);
    ctx.audit(req, mode === 'update' ? 'content-pack.update' : 'content-pack.install',
      `${entry.pack.id} v${entry.pack.version} (${appliedIds.rules.length} rules, ${appliedIds.playbooks.length} playbooks, ${appliedIds.dashboards.length} dashboards)`);
    ctx.saveState();
    return res.json({
      success: true, pack: packView(ctx, req, entry), appliedIds,
      message: `${entry.pack.name} v${entry.pack.version} ${mode === 'update' ? 'updated' : 'installed'}: ${appliedIds.rules.length} detection rule(s) active, ${appliedIds.playbooks.length} playbook(s), ${appliedIds.dashboards.length} dashboard quer${appliedIds.dashboards.length === 1 ? 'y' : 'ies'}, ${(entry.pack.compliance || []).length} compliance checklist item(s). Integrity sha256 verified.`,
    });
  };
  app.post('/api/content-packs/:id/install', (req: any, res: any) => installPack(req, res, 'install'));
  app.post('/api/content-packs/:id/update', (req: any, res: any) => installPack(req, res, 'update'));
  app.post('/api/content-packs/:id/uninstall', (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const catalog = loadCatalog();
    const entry = catalog.packs.find((e) => e.pack.id === req.params.id);
    const instanceId = instanceOf(req);
    const installs = ctx.getContentPackInstalls();
    const existing = installs.find((i) => i.id === req.params.id && ctx.recordInstance(i) === instanceId);
    if (!existing?.installed)
      return res.status(409).json({ success: false, error: 'Pack is not installed in this instance.' });
    const removed = removeApplied(ctx, existing);
    existing.installed = false;
    existing.uninstalledAt = nowIso();
    existing.appliedIds = { rules: [], playbooks: [], dashboards: [] };
    existing.complianceChecklist = [];
    ctx.audit(req, 'content-pack.uninstall',
      `${req.params.id}: removed ${removed.rules} rules, ${removed.playbooks} playbooks, ${removed.dashboards} dashboards`);
    ctx.saveState();
    return res.json({
      success: true, removed,
      pack: entry ? packView(ctx, req, entry) : { id: req.params.id, installed: false },
      message: `Uninstalled: removed ${removed.rules} detection rule(s), ${removed.playbooks} playbook(s), ${removed.dashboards} dashboard quer${removed.dashboards === 1 ? 'y' : 'ies'} and the compliance checklist.`,
    });
  });
  // Legacy toggle route used by the existing UI.
  app.post('/api/content-packs/:id/toggle', (req: any, res: any) => {
    if (req.body?.installed === false) return uninstallViaToggle(req, res);
    return installPack(req, res, 'install');
  });
  function uninstallViaToggle(req: any, res: any) {
    // Re-run the uninstall logic directly (same code path as the route).
    if (!requireOperator(req, res)) return;
    const catalog = loadCatalog();
    const entry = catalog.packs.find((e) => e.pack.id === req.params.id);
    const instanceId = instanceOf(req);
    const existing = ctx.getContentPackInstalls().find(
      (i) => i.id === req.params.id && ctx.recordInstance(i) === instanceId);
    if (!existing?.installed)
      return res.status(409).json({ success: false, error: 'Pack is not installed in this instance.' });
    const removed = removeApplied(ctx, existing);
    existing.installed = false;
    existing.uninstalledAt = nowIso();
    existing.appliedIds = { rules: [], playbooks: [], dashboards: [] };
    existing.complianceChecklist = [];
    ctx.audit(req, 'content-pack.uninstall', `${req.params.id} (toggle)`);
    ctx.saveState();
    return res.json({ success: true, removed,
      pack: entry ? packView(ctx, req, entry) : { id: req.params.id, installed: false },
      message: `Uninstalled: removed ${removed.rules} detection rule(s), ${removed.playbooks} playbook(s), ${removed.dashboards} dashboard queries.` });
  }
}
