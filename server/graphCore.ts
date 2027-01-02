// Phase 56: Cyverax Horus Shield graph database core.
//
// A real, bounded, tenant-scoped property graph for attack paths,
// identity, and assets -- built only from records the console actually
// holds (agents, alerts, cases, entity profiles) plus nodes/edges an
// admin explicitly adds. Nothing is invented: an empty console yields
// an empty graph with honest counts, and a path query with no route
// says so.
//
// Deployment shapes (Gustavo, 2026-12-28): standalone on-prem (this
// embedded store), NovaCloud-provisioned (NovaCloud's graph service
// provisions the Horus instance; Horus points at it), or hybrid
// (embedded store + sync to the NovaCloud graph service). The graph
// is NOT hard-coupled to NovaCloud: standalone works with no
// NovaCloud endpoint configured, and sync reports not-configured
// honestly instead of pretending. Sync speaks plain HTTPS JSON
// (POST {endpoint}/graph/sync with a bearer token from the
// environment, never stored in the graph state).

export type GraphNodeKind =
  | 'agent' | 'asset' | 'identity' | 'group' | 'alert' | 'case'
  | 'ip' | 'domain' | 'technique' | 'service' | 'custom';

export interface GraphNode {
  id: string;            // "<kind>:<key>"
  kind: GraphNodeKind;
  label: string;
  instanceId: string;
  props: Record<string, any>;
  updatedAt: string;
}
export interface GraphEdge {
  id: string;            // "<from>|<type>|<to>"
  from: string;
  to: string;
  type: string;
  instanceId: string;
  props: Record<string, any>;
  updatedAt: string;
}
export type GraphMode = 'standalone' | 'novacloud' | 'hybrid';
export interface GraphProvision {
  mode: GraphMode;
  endpoint: string;          // NovaCloud graph service base URL, '' = none
  provisionedAt: string | null;
  lastSyncAt: string | null;
  lastSyncResult: string;    // honest last outcome, '' = never synced
}

const MAX_NODES = 20000;
const MAX_EDGES = 60000;
const KINDS = new Set<string>(['agent', 'asset', 'identity', 'group', 'alert',
  'case', 'ip', 'domain', 'technique', 'service', 'custom']);

interface GraphState {
  nodes: GraphNode[];
  edges: GraphEdge[];
  provision: GraphProvision;
}
let state: GraphState = {
  nodes: [], edges: [],
  provision: { mode: 'standalone', endpoint: '', provisionedAt: null, lastSyncAt: null, lastSyncResult: '' },
};

export function getGraphState(): GraphState { return state; }
export function setGraphState(v: any) {
  if (!v || typeof v !== 'object') return;
  state = {
    nodes: Array.isArray(v.nodes) ? v.nodes.slice(0, MAX_NODES) : [],
    edges: Array.isArray(v.edges) ? v.edges.slice(0, MAX_EDGES) : [],
    provision: {
      mode: ['standalone', 'novacloud', 'hybrid'].includes(v.provision?.mode) ? v.provision.mode : 'standalone',
      endpoint: String(v.provision?.endpoint || ''),
      provisionedAt: v.provision?.provisionedAt || null,
      lastSyncAt: v.provision?.lastSyncAt || null,
      lastSyncResult: String(v.provision?.lastSyncResult || ''),
    },
  };
}
export function clearGraphState() {
  const provision = state.provision;
  state = { nodes: [], edges: [], provision };
}

const now = () => new Date().toISOString();
const clip = (v: any, n = 200) => String(v ?? '').slice(0, n);

export function upsertNode(instanceId: string, kind: string, key: string,
  label: string, props: Record<string, any> = {}): GraphNode | null {
  const k = KINDS.has(kind) ? kind : 'custom';
  const cleanKey = clip(key, 300).trim();
  if (!cleanKey) return null;
  const id = `${k}:${cleanKey}`;
  const existing = state.nodes.find((n) => n.id === id && n.instanceId === instanceId);
  if (existing) {
    existing.label = clip(label || existing.label);
    existing.props = { ...existing.props, ...props };
    existing.updatedAt = now();
    return existing;
  }
  if (state.nodes.filter((n) => n.instanceId === instanceId).length >= MAX_NODES) return null;
  const node: GraphNode = {
    id, kind: k as GraphNodeKind, label: clip(label || cleanKey),
    instanceId, props, updatedAt: now(),
  };
  state.nodes.push(node);
  return node;
}

export function upsertEdge(instanceId: string, from: string, to: string,
  type: string, props: Record<string, any> = {}): GraphEdge | null {
  const f = clip(from, 320).trim(), t = clip(to, 320).trim();
  const ty = clip(type || 'related', 64).trim() || 'related';
  if (!f || !t || f === t) return null;
  const id = `${f}|${ty}|${t}`;
  const existing = state.edges.find((e) => e.id === id && e.instanceId === instanceId);
  if (existing) {
    existing.props = { ...existing.props, ...props };
    existing.updatedAt = now();
    return existing;
  }
  if (state.edges.filter((e) => e.instanceId === instanceId).length >= MAX_EDGES) return null;
  const edge: GraphEdge = { id, from: f, to: t, type: ty, instanceId, props, updatedAt: now() };
  state.edges.push(edge);
  return edge;
}

// Rebuild this workspace's graph from the console's real stored
// records. Records from other workspaces are untouched. Every node
// and edge cites the stored record it came from in props.source.
export function rebuildGraph(instanceId: string, data: {
  agents?: any[]; alerts?: any[]; cases?: any[]; entityProfiles?: any[];
}): { nodes: number; edges: number; sources: Record<string, number> } {
  state.nodes = state.nodes.filter((n) => n.instanceId !== instanceId || n.props?.manual);
  state.edges = state.edges.filter((e) => e.instanceId !== instanceId || e.props?.manual);
  const sources: Record<string, number> = { agents: 0, alerts: 0, cases: 0, entities: 0 };
  for (const a of data.agents || []) {
    const key = String(a.id || a.name || '');
    if (!key) continue;
    upsertNode(instanceId, 'agent', key, a.name || key,
      { source: `agent:${key}`, os: a.os || null, status: a.status || null, lastSeen: a.lastSeen || null });
    sources.agents++;
    if (a.ip) {
      upsertNode(instanceId, 'ip', String(a.ip), String(a.ip), { source: `agent:${key}` });
      upsertEdge(instanceId, `agent:${key}`, `ip:${a.ip}`, 'has_ip', { source: `agent:${key}` });
    }
  }
  for (const al of (data.alerts || []).slice(0, 5000)) {
    const key = String(al.id || '');
    if (!key) continue;
    upsertNode(instanceId, 'alert', key, al.rule?.description || al.description || al.title || key,
      { source: `alert:${key}`, level: al.level ?? null, timestamp: al.timestamp || al.createdAt || null });
    sources.alerts++;
    const host = al.agent?.name || al.agentName || al.host || al.hostname;
    if (host) {
      upsertNode(instanceId, 'asset', String(host), String(host), { source: `alert:${key}` });
      upsertEdge(instanceId, `alert:${key}`, `asset:${host}`, 'observed_on', { source: `alert:${key}` });
    }
    const user = al.user || al.username || al.identity;
    if (user) {
      upsertNode(instanceId, 'identity', String(user), String(user), { source: `alert:${key}` });
      upsertEdge(instanceId, `identity:${user}`, `alert:${key}`, 'involved_in', { source: `alert:${key}` });
    }
    const srcIp = al.srcIp || al.srcip || al.sourceIp;
    if (srcIp) {
      upsertNode(instanceId, 'ip', String(srcIp), String(srcIp), { source: `alert:${key}` });
      upsertEdge(instanceId, `ip:${srcIp}`, `alert:${key}`, 'source_of', { source: `alert:${key}` });
    }
    const tech = al.mitre?.technique || al.technique || al.mitreTechnique;
    if (tech) {
      upsertNode(instanceId, 'technique', String(tech), String(tech), { source: `alert:${key}` });
      upsertEdge(instanceId, `alert:${key}`, `technique:${tech}`, 'maps_to', { source: `alert:${key}` });
    }
  }
  for (const c of data.cases || []) {
    const key = String(c.id || '');
    if (!key) continue;
    upsertNode(instanceId, 'case', key, c.title || key,
      { source: `case:${key}`, status: c.status || null, priority: c.priority || null });
    sources.cases++;
    for (const aid of Array.isArray(c.alertIds) ? c.alertIds.slice(0, 200) : [])
      upsertEdge(instanceId, `case:${key}`, `alert:${aid}`, 'contains', { source: `case:${key}` });
    if (c.assignee) {
      upsertNode(instanceId, 'identity', String(c.assignee), String(c.assignee), { source: `case:${key}` });
      upsertEdge(instanceId, `identity:${c.assignee}`, `case:${key}`, 'assigned_to', { source: `case:${key}` });
    }
  }
  for (const e of data.entityProfiles || []) {
    const key = String(e.id || e.name || '');
    if (!key) continue;
    const kind = /user|identity|person/i.test(String(e.type || '')) ? 'identity' : 'asset';
    upsertNode(instanceId, kind, key, e.name || key,
      { source: `entity:${key}`, riskScore: e.riskScore ?? null, type: e.type || null });
    sources.entities++;
  }
  return {
    nodes: state.nodes.filter((n) => n.instanceId === instanceId).length,
    edges: state.edges.filter((e) => e.instanceId === instanceId).length,
    sources,
  };
}

function scoped(instanceId: string) {
  return {
    nodes: state.nodes.filter((n) => n.instanceId === instanceId),
    edges: state.edges.filter((e) => e.instanceId === instanceId),
  };
}

export function graphStats(instanceId: string) {
  const { nodes, edges } = scoped(instanceId);
  const byKind: Record<string, number> = {};
  for (const n of nodes) byKind[n.kind] = (byKind[n.kind] || 0) + 1;
  const byType: Record<string, number> = {};
  for (const e of edges) byType[e.type] = (byType[e.type] || 0) + 1;
  return { nodes: nodes.length, edges: edges.length, byKind, byType,
    limits: { maxNodes: MAX_NODES, maxEdges: MAX_EDGES } };
}

export function graphNeighbors(instanceId: string, id: string, depth = 1) {
  const { nodes, edges } = scoped(instanceId);
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  if (!nodeById.has(id)) return null;
  const hops = Math.max(1, Math.min(4, Number(depth) || 1));
  const seen = new Set([id]);
  let frontier = [id];
  const usedEdges: GraphEdge[] = [];
  for (let d = 0; d < hops; d++) {
    const next: string[] = [];
    for (const e of edges) {
      const other = frontier.includes(e.from) ? e.to
        : frontier.includes(e.to) ? e.from : null;
      if (!other) continue;
      usedEdges.push(e);
      if (!seen.has(other)) { seen.add(other); next.push(other); }
    }
    frontier = next;
    if (!frontier.length) break;
  }
  return {
    root: nodeById.get(id),
    nodes: [...seen].map((x) => nodeById.get(x)).filter(Boolean),
    edges: usedEdges,
  };
}

// Shortest directed attack path (BFS). Honest null when no route or
// either endpoint is not in the graph -- never a fabricated path.
export function graphPath(instanceId: string, from: string, to: string) {
  const { nodes, edges } = scoped(instanceId);
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  if (!nodeById.has(from) || !nodeById.has(to))
    return { found: false, reason: 'endpoint-not-in-graph', path: [], edges: [] };
  if (from === to) return { found: true, path: [nodeById.get(from)], edges: [] };
  const adj = new Map<string, GraphEdge[]>();
  for (const e of edges) {
    if (!adj.has(e.from)) adj.set(e.from, []);
    adj.get(e.from)!.push(e);
  }
  const prev = new Map<string, GraphEdge>();
  const seen = new Set([from]);
  const queue = [from];
  while (queue.length) {
    const cur = queue.shift()!;
    for (const e of adj.get(cur) || []) {
      if (seen.has(e.to)) continue;
      seen.add(e.to); prev.set(e.to, e);
      if (e.to === to) {
        const pathEdges: GraphEdge[] = [];
        let at = to;
        while (at !== from) { const pe = prev.get(at)!; pathEdges.unshift(pe); at = pe.from; }
        const ids = [from, ...pathEdges.map((e) => e.to)];
        return { found: true, path: ids.map((x) => nodeById.get(x) || { id: x }), edges: pathEdges };
      }
      queue.push(e.to);
    }
  }
  return { found: false, reason: 'no-directed-path', path: [], edges: [] };
}

export function graphStatus(instanceId: string) {
  const p = state.provision;
  return {
    engine: 'eyeofhorus-graph-core',
    mode: p.mode,
    endpoint: p.endpoint || null,
    endpointConfigured: !!p.endpoint,
    provisionedAt: p.provisionedAt,
    lastSyncAt: p.lastSyncAt,
    lastSyncResult: p.lastSyncResult || null,
    syncConfigured: p.mode !== 'standalone' && !!p.endpoint,
    note: p.mode === 'standalone'
      ? 'Standalone embedded graph. No NovaCloud graph service is configured; Horus is not hard-coupled to NovaCloud.'
      : !p.endpoint
        ? `${p.mode} mode selected but no NovaCloud graph endpoint is configured yet; sync will report not-configured.`
        : `${p.mode} mode against the configured NovaCloud graph endpoint.`,
    ...graphStats(instanceId),
  };
}

export interface GraphContext {
  audit: (req: any, action: string, detail: string) => void;
  createInstanceId: (req: any) => string;
  getData: (req: any) => { agents: any[]; alerts: any[]; cases: any[]; entityProfiles: any[] };
}

export function registerGraphRoutes(app: any, ctx: GraphContext) {
  const isAdmin = (req: any) => req.auth?.role === 'admin';
  const scope = (req: any) => ctx.createInstanceId(req) || 'default';

  app.get('/api/graph/status', (req: any, res: any) => res.json(graphStatus(scope(req))));
  app.get('/api/graph/stats', (req: any, res: any) => res.json(graphStats(scope(req))));
  app.get('/api/graph/nodes', (req: any, res: any) => {
    const { nodes } = scoped(scope(req));
    const kind = String(req.query.kind || '');
    const q = String(req.query.q || '').toLowerCase();
    const limit = Math.max(1, Math.min(1000, Number(req.query.limit) || 200));
    const out = nodes.filter((n) =>
      (!kind || n.kind === kind) &&
      (!q || n.id.toLowerCase().includes(q) || n.label.toLowerCase().includes(q)));
    res.json({ total: out.length, nodes: out.slice(0, limit) });
  });
  app.get('/api/graph/neighbors', (req: any, res: any) => {
    const id = String(req.query.id || '');
    const out = graphNeighbors(scope(req), id, Number(req.query.depth) || 1);
    if (!out) return res.status(404).json({ error: `node not in graph: ${id}` });
    res.json(out);
  });
  app.get('/api/graph/path', (req: any, res: any) => {
    const from = String(req.query.from || ''), to = String(req.query.to || '');
    if (!from || !to) return res.status(400).json({ error: 'from and to node ids are required (kind:key)' });
    res.json(graphPath(scope(req), from, to));
  });
  app.post('/api/graph/rebuild', (req: any, res: any) => {
    if (!isAdmin(req)) return res.status(403).json({ error: 'admin required' });
    const result = rebuildGraph(scope(req), ctx.getData(req));
    ctx.audit(req, 'graph.rebuild', `nodes=${result.nodes} edges=${result.edges}`);
    res.json({ rebuilt: true, ...result, status: graphStatus(scope(req)) });
  });
  app.post('/api/graph/nodes', (req: any, res: any) => {
    if (!isAdmin(req)) return res.status(403).json({ error: 'admin required' });
    const node = upsertNode(scope(req), String(req.body?.kind || 'custom'),
      String(req.body?.key || ''), String(req.body?.label || ''),
      { ...(req.body?.props && typeof req.body.props === 'object' ? req.body.props : {}), manual: true });
    if (!node) return res.status(400).json({ error: 'key is required (or node limit reached)' });
    ctx.audit(req, 'graph.node.upsert', node.id);
    res.json({ node });
  });
  app.post('/api/graph/edges', (req: any, res: any) => {
    if (!isAdmin(req)) return res.status(403).json({ error: 'admin required' });
    const edge = upsertEdge(scope(req), String(req.body?.from || ''),
      String(req.body?.to || ''), String(req.body?.type || 'related'),
      { ...(req.body?.props && typeof req.body.props === 'object' ? req.body.props : {}), manual: true });
    if (!edge) return res.status(400).json({ error: 'from/to (distinct) are required (or edge limit reached)' });
    ctx.audit(req, 'graph.edge.upsert', edge.id);
    res.json({ edge });
  });
  // NovaCloud provisioning: NovaCloud's graph service provisions the
  // instance and Horus records where it lives. Recording a mode +
  // endpoint never fabricates a connection; sync proves it.
  app.post('/api/graph/provision', (req: any, res: any) => {
    if (!isAdmin(req)) return res.status(403).json({ error: 'admin required' });
    const mode = String(req.body?.mode || 'standalone');
    if (!['standalone', 'novacloud', 'hybrid'].includes(mode))
      return res.status(400).json({ error: 'mode must be standalone, novacloud, or hybrid' });
    const endpoint = clip(req.body?.endpoint || '', 500).replace(/\/+$/, '');
    if (endpoint && !/^https?:\/\//.test(endpoint))
      return res.status(400).json({ error: 'endpoint must be an http(s) URL' });
    state.provision = {
      ...state.provision, mode: mode as GraphMode, endpoint,
      provisionedAt: now(),
    };
    ctx.audit(req, 'graph.provision', `mode=${mode} endpoint=${endpoint || '(none)'}`);
    res.json({ provisioned: true, status: graphStatus(scope(req)) });
  });
  app.post('/api/graph/sync', async (req: any, res: any) => {
    if (!isAdmin(req)) return res.status(403).json({ error: 'admin required' });
    const p = state.provision;
    if (p.mode === 'standalone' || !p.endpoint) {
      const result = 'not-configured: standalone mode or no NovaCloud graph endpoint set';
      state.provision.lastSyncResult = result;
      return res.json({ synced: false, configured: false, result, status: graphStatus(scope(req)) });
    }
    const { nodes, edges } = scoped(scope(req));
    try {
      const token = process.env.EOH_GRAPH_SYNC_TOKEN || '';
      const r = await fetch(`${p.endpoint}/graph/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify({ instanceId: scope(req), nodes, edges }),
        signal: AbortSignal.timeout(15000),
      });
      const result = r.ok ? `pushed ${nodes.length} nodes / ${edges.length} edges (HTTP ${r.status})`
        : `endpoint refused sync (HTTP ${r.status})`;
      state.provision.lastSyncAt = now();
      state.provision.lastSyncResult = result;
      ctx.audit(req, 'graph.sync', result);
      res.json({ synced: r.ok, configured: true, result, status: graphStatus(scope(req)) });
    } catch (e: any) {
      const result = `sync failed: ${clip(e?.message || e, 200)}`;
      state.provision.lastSyncAt = now();
      state.provision.lastSyncResult = result;
      res.json({ synced: false, configured: true, result, status: graphStatus(scope(req)) });
    }
  });
}
