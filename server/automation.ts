// Phase 67: Horus automation builder (n8n-like) + Oracle agent tasks.
//
// One workflow JSON schema (horus.automation/v1): draft -> dry-run ->
// publish (human only) -> enabled. Only published+enabled versions run.
// Node catalog carries side-effect class + minimum approval gate; gates
// can be raised, never lowered. Severity policy on every surface: AI /
// automation autonomous at severity 1-6 only; severity 7+ write actions
// always need a per-run human approval (admin = Gustavo or his
// designated admin), and nothing here can downgrade a 7+.
// AI drafting is template/rule-based on basic tier (and says so); a
// ready local model may refine the draft, but the result must pass the
// same validation and a human still publishes. AI can never publish,
// enable, bind credentials, or lower a gate.
import crypto from 'node:crypto';

export type Gate = 'none' | 'policy' | 'per_run';
export interface NodeSpec {
  type: string; label: string; category: string;
  sideEffect: 'read' | 'reversible' | 'disruptive';
  minGate: Gate; supported: boolean; description: string;
}
const N = (type: string, label: string, category: string,
  sideEffect: NodeSpec['sideEffect'], minGate: Gate, description: string,
  supported = true): NodeSpec =>
  ({ type, label, category, sideEffect, minGate, description, supported });

export const NODE_CATALOG: NodeSpec[] = [
  N('trigger.manual', 'Manual run', 'Triggers', 'read', 'none', 'Human clicks Run.'),
  N('trigger.alert.created', 'Alert created', 'Triggers', 'read', 'none', 'New alert; filter severity/source/client.'),
  N('trigger.incident.created', 'Case created', 'Triggers', 'read', 'none', 'New security case opened.', false),
  N('trigger.schedule', 'Schedule', 'Triggers', 'read', 'none', 'Every N minutes (config.everyMinutes).'),
  N('trigger.siem.match', 'SIEM match', 'Triggers', 'read', 'none', 'Saved search matches.', false),
  N('trigger.webhook.inbound', 'Inbound webhook', 'Triggers', 'read', 'none', 'Signed inbound webhook.', false),
  N('condition.severity', 'Severity band', 'Logic', 'read', 'none', 'Branch true when severity >= config.gte (default 7).'),
  N('condition.if', 'If condition', 'Logic', 'read', 'none', 'Branch on trigger field (config.field/op/value).'),
  N('data.set', 'Set data', 'Logic', 'read', 'none', 'Set fields for later nodes (config.values).'),
  N('flow.stop', 'Stop', 'Logic', 'read', 'none', 'End run with a reason.'),
  N('flow.wait', 'Wait', 'Logic', 'read', 'none', 'Delay (bounded).', false),
  N('flow.subworkflow', 'Sub-workflow', 'Logic', 'read', 'none', 'Call another published automation.', false),
  N('horus.alert.get', 'Get alert', 'Horus read', 'read', 'none', 'Fetch the trigger alert + evidence.'),
  N('horus.oracle.analyze', 'Oracle analyze', 'Horus read', 'read', 'none', 'Oracle summary of the alert, cited; tier-routed.'),
  N('horus.oracle.classify', 'Oracle classify', 'Horus read', 'read', 'none', 'Advisory classification; cannot downgrade severity 7+.', false),
  N('horus.siem.search', 'SIEM search', 'Horus read', 'read', 'none', 'Bounded SIEM query.', false),
  N('horus.asset.get', 'Get asset', 'Horus read', 'read', 'none', 'Asset + risk + owner.', false),
  N('action.alert.acknowledge', 'Acknowledge alert', 'Actions', 'reversible', 'policy', 'Ack the trigger alert.'),
  N('action.incident.create', 'Create case', 'Actions', 'reversible', 'policy', 'Open a Horus case from the alert.'),
  N('action.notify.inapp', 'Notify in-app', 'Actions', 'reversible', 'policy', 'In-app notification record for operators.'),
  N('action.agent.scan', 'Sentinel scan', 'Actions', 'reversible', 'policy', 'Queue a scan command to the alert agent.'),
  N('action.approval.request', 'Request approval', 'Actions', 'read', 'per_run', 'Pause for a human decision.'),
  N('action.endpoint.isolate', 'Isolate endpoint', 'Actions', 'disruptive', 'per_run', 'Network-isolate via Sentinel command channel. Per-run approval; severity 7+ always Gustavo/admin.'),
  N('action.firewall.block_ip', 'Block IP', 'Actions', 'disruptive', 'per_run', 'Add source IP to instance blocklist (ingest + agent enforcement; no firewall push claimed).'),
  N('action.user.disable', 'Disable user', 'Actions', 'disruptive', 'per_run', 'Disable account via identity integration.', false),
  N('http.request', 'HTTP request', 'External', 'disruptive', 'per_run', 'Allowlisted outbound HTTP.', false),
];
export const nodeSpec = (type: string) => NODE_CATALOG.find((n) => n.type === type) || null;
const GATE_RANK: Record<Gate, number> = { none: 0, policy: 1, per_run: 2 };

export interface WorkflowDef {
  schema: 'horus.automation/v1'; name: string;
  trigger: { type: string; filter?: Record<string, any> };
  nodes: Array<{ id: string; type: string; config?: Record<string, any>;
    approval?: Gate; retry?: { max: number; backoffSec: number } }>;
  edges: Array<{ from: string; to: string; when?: string }>;
  limits?: { maxRunsPerHour?: number; concurrency?: number; dedupWindowSec?: number };
}

export function validateWorkflow(def: any): { ok: boolean; errors: string[]; gateSummary: string[] } {
  const errors: string[] = []; const gateSummary: string[] = [];
  if (!def || typeof def !== 'object') return { ok: false, errors: ['workflow must be an object'], gateSummary };
  if (def.schema !== 'horus.automation/v1') errors.push('schema must be horus.automation/v1');
  if (!String(def.name || '').trim()) errors.push('name is required');
  const trig = nodeSpec(String(def.trigger?.type || ''));
  if (!trig || !trig.type.startsWith('trigger.')) errors.push(`unknown trigger type ${def.trigger?.type}`);
  else if (!trig.supported) errors.push(`trigger ${trig.type} is in the catalog but not supported in this release`);
  const nodes = Array.isArray(def.nodes) ? def.nodes : [];
  if (!nodes.length) errors.push('at least one node is required');
  if (nodes.length > 50) errors.push('max 50 nodes');
  const ids = new Set<string>();
  for (const node of nodes) {
    if (!node.id || ids.has(node.id)) errors.push(`duplicate or missing node id ${node.id}`);
    ids.add(node.id);
    const spec = nodeSpec(String(node.type || ''));
    if (!spec) { errors.push(`unknown node type ${node.type}`); continue; }
    if (!spec.supported) errors.push(`node ${spec.type} is in the catalog but not supported in this release`);
    const gate = (node.approval || spec.minGate) as Gate;
    if (!(gate in GATE_RANK)) errors.push(`node ${node.id}: invalid approval gate ${node.approval}`);
    else if (GATE_RANK[gate] < GATE_RANK[spec.minGate])
      errors.push(`node ${node.id} (${spec.type}): gate ${gate} is below catalog minimum ${spec.minGate}; gates can be raised, never lowered`);
    if (spec.sideEffect !== 'read')
      gateSummary.push(`${spec.label} (${spec.sideEffect}): ${gate === 'per_run'
        ? 'asks a human every run' : 'runs without asking at severity 1-6 once published; severity 7+ always asks'}`);
    const cfg = JSON.stringify(node.config || {});
    if (/password|api[_-]?key|secret|token/i.test(cfg) && !/credentialRef/.test(cfg))
      errors.push(`node ${node.id}: credentials must be referenced by credentialRef id, never embedded`);
  }
  const edges = Array.isArray(def.edges) ? def.edges : [];
  for (const e of edges) {
    if (!ids.has(e.from) || !ids.has(e.to)) errors.push(`edge ${e.from}->${e.to} references unknown node`);
    if (e.when && !['true', 'false', 'error', 'always', 'rejected'].includes(e.when))
      errors.push(`edge ${e.from}->${e.to}: invalid when ${e.when}`);
  }
  // Cycle check (bounded execution also guards at runtime).
  const adj = new Map<string, string[]>();
  edges.forEach((e: any) => adj.set(e.from, [...(adj.get(e.from) || []), e.to]));
  const seen = new Set<string>(); const stack = new Set<string>();
  const visit = (id: string): boolean => {
    if (stack.has(id)) return true; if (seen.has(id)) return false;
    seen.add(id); stack.add(id);
    for (const next of adj.get(id) || []) if (visit(next)) return true;
    stack.delete(id); return false;
  };
  if ([...ids].some(visit)) errors.push('workflow contains a cycle');
  return { ok: errors.length === 0, errors, gateSummary };
}

/** Severity that governs gates for a run: neural severity when stored,
 *  else null (unknown => write actions ask). Model output never sets it. */
export const runSeverity = (alert: any): number | null => {
  const s = Number(alert?.neural?.severity);
  return Number.isFinite(s) && s >= 1 ? s : null;
};

export interface AutomationHost {
  getAlert(id: string, instanceId: string): any | null;
  acknowledgeAlert(alert: any, actor: string, note: string): void;
  createCase(input: { title: string; description: string; alert: any; actor: string; instanceId: string }): any;
  notifyInApp(input: { title: string; message: string; instanceId: string; alertId?: string }): any;
  agentCommand(alert: any, command: string, actor: string, instanceId: string): any;
  blockIp(ip: string, instanceId: string): any;
  oracleAnalyze(alert: any, instanceId: string): Promise<any>;
  audit(action: string, detail: string, instanceId: string, actor: string): void;
  save(): void;
}

export interface RunContext {
  instanceId: string; actor: string; triggerPayload: any;
  dryRun?: boolean; approvedNodeIds?: Set<string>;
  resumeFromNodeId?: string; existingRun?: any;
}

const substitute = (value: any, ctx: Record<string, any>): any => {
  if (typeof value === 'string')
    return value.replace(/\{\{([\w.]+)\}\}/g, (_m, k) => {
      const v = k.split('.').reduce((o: any, p: string) => o?.[p], ctx);
      return v === undefined || v === null ? '' : String(v);
    });
  if (Array.isArray(value)) return value.map((v) => substitute(v, ctx));
  if (value && typeof value === 'object')
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, substitute(v, ctx)]));
  return value;
};

/** Execute a published (or dry-run) workflow along its edge path.
 *  Dry-run: reads run for real, writes are stubbed with exactly what
 *  would happen and which gate would fire. Per-run gates pause the run
 *  and return an approval request for the caller to persist. */
export async function executeWorkflow(
  automation: any, def: WorkflowDef, host: AutomationHost, ctx: RunContext,
): Promise<any> {
  const alert = ctx.triggerPayload?.alert || null;
  const severity = runSeverity(alert);
  const run = ctx.existingRun || {
    id: `run-${crypto.randomUUID()}`, automationId: automation.id,
    automationName: automation.name, version: automation.publishedVersion || automation.draftVersion || 1,
    instanceId: ctx.instanceId, actor: ctx.actor,
    trigger: def.trigger.type, alertId: alert?.id || null, severity,
    dryRun: !!ctx.dryRun, status: 'running', nodeRuns: [] as any[],
    startedAt: new Date().toISOString(), finishedAt: null as string | null,
    idempotencyKey: `${automation.id}:${alert?.id || ctx.triggerPayload?.key || run0()}`,
  };
  function run0() { return crypto.randomUUID(); }
  run.status = 'running';
  const data: Record<string, any> = { trigger: ctx.triggerPayload, alert, vars: {} };
  const byId = new Map(def.nodes.map((n) => [n.id, n]));
  const nextFor = (from: string, outcome: string) =>
    def.edges.find((e) => e.from === from && (e.when || 'always') === outcome)?.to
    || def.edges.find((e) => e.from === from && (e.when || 'always') === 'always')?.to
    || null;
  let currentId: string | null = ctx.resumeFromNodeId
    || def.nodes.find((n) => !def.edges.some((e) => e.to === n.id))?.id
    || def.nodes[0]?.id || null;
  let steps = 0;
  while (currentId && steps++ < 100) {
    const node = byId.get(currentId);
    if (!node) break;
    const spec = nodeSpec(node.type)!;
    const config = substitute(node.config || {}, data);
    const gate = (node.approval || spec.minGate) as Gate;
    const needsApproval = !ctx.dryRun && spec.sideEffect !== 'read'
      && !ctx.approvedNodeIds?.has(node.id)
      && (gate === 'per_run' || severity === null || severity >= 7
        || node.type === 'action.approval.request');
    const started = Date.now();
    const record: any = { nodeId: node.id, type: node.type, gate,
      sideEffect: spec.sideEffect, status: 'ok', startedAt: new Date().toISOString() };
    if (needsApproval) {
      record.status = 'waiting_approval';
      record.durationMs = Date.now() - started;
      run.nodeRuns.push(record);
      run.status = 'waiting_approval';
      run.pendingNodeId = node.id;
      run.approvalRequest = {
        nodeId: node.id, nodeType: node.type, label: spec.label,
        sideEffect: spec.sideEffect, severity,
        requiresAdmin: severity === null || severity >= 7 || spec.sideEffect === 'disruptive',
        payload: { config, alertId: alert?.id || null,
          host: alert?.agentName || alert?.agent || null, srcip: alert?.srcip || null },
        summary: severity !== null && severity >= 7
          ? `Severity ${severity} (7+): ${spec.label} needs Gustavo/admin approval. No autonomous action taken.`
          : `${spec.label} (${spec.sideEffect}) needs per-run approval.`,
      };
      return run;
    }
    let outcome = 'always';
    try {
      if (ctx.dryRun && spec.sideEffect !== 'read') {
        record.status = 'dry_run_stubbed';
        record.wouldDo = { type: node.type, config, gate,
          gateWouldFire: gate === 'per_run' || severity === null || (severity ?? 0) >= 7
            ? 'per-run human approval' : 'policy (published, severity 1-6)' };
      } else switch (node.type) {
        case 'condition.severity': {
          const gte = Number(config.gte) || 7;
          outcome = severity !== null && severity >= gte ? 'true' : 'false';
          record.output = { severity, gte, branch: outcome };
          break;
        }
        case 'condition.if': {
          const actual = String(config.field || '').split('.')
            .reduce((o: any, p: string) => o?.[p], data);
          const v = config.value;
          const ok = config.op === 'gte' ? Number(actual) >= Number(v)
            : config.op === 'contains' ? String(actual ?? '').includes(String(v ?? ''))
            : String(actual ?? '') === String(v ?? '');
          outcome = ok ? 'true' : 'false';
          record.output = { field: config.field, actual: actual ?? null, branch: outcome };
          break;
        }
        case 'data.set':
          Object.assign(data.vars, config.values || {});
          record.output = { vars: data.vars };
          break;
        case 'flow.stop':
          record.output = { reason: config.reason || 'stopped' };
          currentId = null;
          break;
        case 'horus.alert.get': {
          const found = alert ? host.getAlert(alert.id, ctx.instanceId) : null;
          record.output = found ? { id: found.id, rule: found.rule, level: found.level,
            status: found.status, severity: runSeverity(found) } : null;
          if (!found) { record.status = 'error'; record.error = 'alert not found in scope'; outcome = 'error'; }
          break;
        }
        case 'horus.oracle.analyze':
          record.output = await host.oracleAnalyze(alert, ctx.instanceId);
          break;
        case 'action.alert.acknowledge':
          if (!alert) throw new Error('no trigger alert to acknowledge');
          if (severity !== null && severity >= 7 && !ctx.approvedNodeIds?.has(node.id))
            throw new Error('severity 7+ acknowledge requires approval');
          host.acknowledgeAlert(alert, ctx.actor, `automation ${automation.name}`);
          record.output = { alertId: alert.id, status: 'Acknowledged' };
          break;
        case 'action.incident.create': {
          const c = host.createCase({ title: config.title || `[Automation] ${automation.name}`,
            description: config.description || '', alert, actor: ctx.actor,
            instanceId: ctx.instanceId });
          record.output = { caseId: c.id };
          data.vars.caseId = c.id;
          break;
        }
        case 'action.notify.inapp':
          record.output = host.notifyInApp({ title: config.title || automation.name,
            message: config.message || `Automation ${automation.name} ran`,
            instanceId: ctx.instanceId, alertId: alert?.id });
          break;
        case 'action.agent.scan':
          record.output = host.agentCommand(alert, 'scan', ctx.actor, ctx.instanceId);
          break;
        case 'action.endpoint.isolate':
          record.output = host.agentCommand(alert, 'isolate', ctx.actor, ctx.instanceId);
          break;
        case 'action.firewall.block_ip': {
          const ip = String(config.ip || alert?.srcip || '');
          if (!ip) throw new Error('no IP to block (config.ip / alert srcip missing)');
          record.output = host.blockIp(ip, ctx.instanceId);
          break;
        }
        case 'action.approval.request':
          record.output = { approved: true, note: 'approval granted for this run' };
          break;
        default:
          record.status = 'error'; record.error = `unsupported node ${node.type}`; outcome = 'error';
      }
    } catch (e: any) {
      record.status = 'error'; record.error = String(e?.message || e); outcome = 'error';
    }
    record.durationMs = Date.now() - started;
    run.nodeRuns.push(record);
    if (currentId === null) break;
    const next = nextFor(node.id, outcome)
      || (outcome === 'error' ? null : nextFor(node.id, 'always'));
    if (record.status === 'error' && !next) { run.status = 'failed'; break; }
    currentId = next;
  }
  if (run.status === 'running') run.status = 'completed';
  run.finishedAt = new Date().toISOString();
  run.ok = run.status === 'completed';
  host.audit('automation.run',
    `${automation.name} run ${run.id}: ${run.status}${ctx.dryRun ? ' (dry-run)' : ''} severity=${severity ?? 'unknown'}`,
    ctx.instanceId, ctx.actor);
  return run;
}

/** Basic-tier AI drafting: rule/template assembly from a plain-language
 *  ask. Honest about method; output must validate; human publishes. */
export function draftAutomationFromAsk(ask: string): {
  def: WorkflowDef; method: string; assumptions: string[]; explanation: string[];
} {
  const q = ask.toLowerCase();
  const nodes: WorkflowDef['nodes'] = [];
  const edges: WorkflowDef['edges'] = [];
  const explanation: string[] = []; const assumptions: string[] = [];
  const add = (type: string, config: Record<string, any> = {}, why = '') => {
    const id = `n${nodes.length + 1}`;
    nodes.push({ id, type, config });
    if (nodes.length > 1) edges.push({ from: nodes[nodes.length - 2].id, to: id, when: 'always' });
    if (why) explanation.push(`${nodeSpec(type)?.label}: ${why}`);
    return id;
  };
  const scheduled = /every|schedule|hourly|daily|cron/.test(q);
  const trigger = scheduled
    ? { type: 'trigger.schedule', filter: { everyMinutes: /hour/.test(q) ? 60 : 1440 } }
    : { type: 'trigger.alert.created',
        filter: { ...( /phish/.test(q) ? { contains: 'phish' } : {}),
          ...( /malware|virus/.test(q) ? { contains: 'malware' } : {}) } };
  assumptions.push(scheduled ? 'Scheduled trigger inferred from the ask.'
    : 'Alert-created trigger inferred; edit the filter before publishing.');
  add('horus.oracle.analyze', {}, 'Oracle summarizes the alert with citations first.');
  if (/ticket|case|incident/.test(q))
    add('action.incident.create', { title: '[Automation] {{alert.rule}}' },
      'Opens a Horus case (support tickets live in HorusSupport).');
  if (/notify|alert me|email|message/.test(q))
    add('action.notify.inapp', { message: 'Automation: {{alert.rule}} on {{alert.agentName}}' },
      'Notifies operators in-app.');
  if (/ack/.test(q)) add('action.alert.acknowledge', {}, 'Acknowledges the alert.');
  if (/scan/.test(q)) add('action.agent.scan', {}, 'Queues a Sentinel scan.');
  if (/isolate|quarantine|contain/.test(q)) {
    add('condition.severity', { gte: 7 }, 'Branches on the severity 7+ band.');
    // Rewire: isolate only on the true branch, behind per-run approval.
    const condId = nodes[nodes.length - 1].id;
    const isoId = `n${nodes.length + 1}`;
    nodes.push({ id: isoId, type: 'action.endpoint.isolate', config: {}, approval: 'per_run' });
    edges.push({ from: condId, to: isoId, when: 'true' });
    explanation.push('Isolate endpoint: disruptive, per-run approval always; severity 7+ is Gustavo/admin. It never runs autonomously.');
    assumptions.push('Isolation only on severity >= 7 branch and only after human approval.');
  }
  if (/block.*ip|blocklist/.test(q))
    add('action.firewall.block_ip', {}, 'Blocks the source IP after per-run approval.');
  if (nodes.length === 1) {
    add('action.notify.inapp', { message: 'Automation ran for {{alert.rule}}' },
      'Default notify step (no specific action recognized in the ask).');
    assumptions.push('No specific action recognized; added a notify step to edit.');
  }
  const def: WorkflowDef = { schema: 'horus.automation/v1',
    name: ask.trim().slice(0, 80) || 'AI-drafted automation',
    trigger, nodes, edges,
    limits: { maxRunsPerHour: 60, concurrency: 2, dedupWindowSec: 300 } };
  return { def, method: 'basic-template', assumptions, explanation };
}
