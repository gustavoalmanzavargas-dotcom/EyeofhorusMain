// Phase 53: BloodHound-lite / Sigma / enrichment / flow depth
// (Gustavo directive 2026-12-28: Horus must cover the 24 SOC L1-L3
// tools + relevant network tools; keep building, faster to offer).
// Phase 52 added the key-gated providers, Sigma subset, observables,
// flow ingest/search, checks, IPAM and static analysis. This module
// deepens them honestly, design unchanged, no fake data:
//   * BloodHound-lite: import an AD graph export (SharpHound-style
//     nodes/edges or BloodHound CE {data:{nodes,edges}}), then real
//     graph queries over what was imported -- shortest attack path to
//     a high-value target, every principal that can reach Domain
//     Admins / high-value (reverse BFS), kerberoastable / AS-REP
//     roastable / unconstrained-delegation / DCSync findings, local-
//     admin reach. Nothing is collected from a domain here and no
//     node/edge is invented: empty import = empty graph, and the
//     response says the graph is only as fresh as the last import.
//   * Enrichment depth: one call fans an indicator out to every
//     configured provider that supports its kind and aggregates a
//     verdict ONLY from fields providers actually returned;
//     not-configured providers are listed, never scored. Plus IOC
//     matching against the phase-52 IOC store and enrichment history.
//   * Flow depth (Zeek/ntopng/Arkime-lite): Zeek conn.log ingest
//     (JSON lines or TSV with #fields), conversation aggregation,
//     protocol/port/talker analytics, hourly buckets and beaconing
//     candidates computed from real ingested flows only.
// Sigma depth (re/cidr/numeric/exists/all/keywords/batch) lives in
// server/socParity.ts beside the phase-52 evaluator it extends.
// Paid per-endpoint / exactly-2-month trial / no free tier / no
// 15-device lock (that lock is NexusRMM only) / Terms unchanged.
import crypto from 'crypto';
import { clampLimit } from './security';
import {
  enrichIndicator, getSocFlows, getSocIocs, getSocEnrichments,
  ingestFlows, SOC_PROVIDERS,
} from './socParity';

export interface SocDepthContext {
  getIntegrations: () => any;
  audit: (req: any, action: string, detail?: string) => void;
  inScope: (req: any, record: any) => boolean;
  createInstanceId: (req: any, requested?: unknown) => string;
}

// --- bounded state (kv-persisted via snapshotState) -------------------------
interface GraphRecord {
  instanceId: string; importedAt: string; importedBy: string;
  source: string; nodes: any[]; edges: any[];
}
interface SocDepthState { graphs: GraphRecord[] }
const emptyState = (): SocDepthState => ({ graphs: [] });
let state: SocDepthState = emptyState();
export const getSocDepthState = () => state;
export const getSocGraphs = () => state.graphs;
export function setSocDepthState(next: any) {
  state = { ...emptyState(), ...(next && typeof next === 'object' ? next : {}) };
  if (!Array.isArray(state.graphs)) state.graphs = [];
  state.graphs = state.graphs.filter((g) => g && Array.isArray(g.nodes) &&
    Array.isArray(g.edges)).slice(0, 200);
}
export function clearSocDepthState() { state = emptyState(); }

const CAPS = {
  nodesPerInstance: 10000, edgesPerInstance: 30000,
  pathDepth: 12, pathsReturned: 50, batchValues: 200,
};
const now = () => new Date().toISOString();
const str = (v: unknown, max = 500) => String(v ?? '').slice(0, max).trim();

// --- BloodHound-lite graph ----------------------------------------------------
// Edge types that give an attacker control / movement. Contains/GPLink
// are structural and only traversed when explicitly requested.
const CONTROL_EDGES = new Set([
  'memberof', 'adminto', 'hassession', 'canrdp', 'canpsremote',
  'executedcom', 'allowedtodelegate', 'allowedtoact', 'genericall',
  'genericwrite', 'writedacl', 'writeowner', 'owns',
  'forcechangepassword', 'addmember', 'addself', 'readgmsapassword',
  'readlapspassword', 'getchanges', 'getchangesall', 'dcsync',
  'sqladmin', 'allowedtodelegateto', 'haslaps', 'canreadgmsapassword',
  'writeaccount restrictions', 'addallowedtoact', 'all extended rights',
]);
const HIGH_VALUE_RE =
  /domain admins|enterprise admins|schema admins|administrators@|domain controllers|krbtgt|adminsdholder/i;

function normalizeNode(raw: any) {
  const props = (raw?.properties && typeof raw.properties === 'object')
    ? raw.properties : raw || {};
  const name = str(raw?.name || props.name || props.samaccountname ||
    raw?.label, 300);
  const idv = str(raw?.id || raw?.objectId || props.objectid ||
    props.objectsid || name, 300);
  if (!idv) return null;
  const kinds = Array.isArray(raw?.kinds) ? raw.kinds
    : Array.isArray(raw?.labels) ? raw.labels : [];
  const type = str(raw?.type || raw?.kind || kinds[0] ||
    props.type, 60) || 'Unknown';
  const pick = (...keys: string[]) => {
    for (const k of keys) {
      if (props[k] !== undefined) return props[k];
      const found = Object.keys(props).find(
        (p) => p.toLowerCase() === k.toLowerCase());
      if (found) return props[found];
    }
    return undefined;
  };
  const spns = pick('serviceprincipalnames', 'spns', 'servicePrincipalNames');
  return {
    id: idv, name: name || idv, type,
    enabled: pick('enabled') !== false,
    highValue: pick('highvalue', 'highValue') === true ||
      HIGH_VALUE_RE.test(name),
    adminCount: Number(pick('admincount', 'adminCount')) || 0,
    kerberoastable: pick('hasspn', 'kerberoastable') === true ||
      (Array.isArray(spns) && spns.length > 0),
    asRepRoastable: pick('dontreqpreauth', 'asreproastable') === true,
    unconstrainedDelegation:
      pick('unconstraineddelegation', 'unconstrainedDelegation') === true,
    passwordNeverExpires: pick('pwdneverexpires',
      'passwordNeverExpires') === true,
    sidHistory: Array.isArray(pick('sidhistory')) &&
      (pick('sidhistory') as any[]).length > 0,
    lastLogon: pick('lastlogon', 'lastLogon') ?? null,
  };
}

function normalizeEdge(raw: any) {
  const source = str(raw?.source ?? raw?.startNode ?? raw?.from ??
    raw?.sourceId, 300);
  const target = str(raw?.target ?? raw?.endNode ?? raw?.to ??
    raw?.targetId, 300);
  const type = str(raw?.type ?? raw?.kind ?? raw?.label, 80);
  if (!source || !target || !type) return null;
  return { source, target, type };
}

export function parseGraphImport(body: any) {
  // Accepted shapes (documented, nothing guessed beyond them):
  //  {nodes:[...], edges:[...]}                     generic / SharpHound-ish
  //  {data:{nodes:[...], edges:[...]}}              BloodHound CE export
  //  {users:[], groups:[], computers:[], domains:[]} SharpHound collections
  //    with Members / Aces / LocalAdmins / Sessions arrays per object.
  const root = body?.data && typeof body.data === 'object' ? body.data : body;
  let rawNodes: any[] = Array.isArray(root?.nodes) ? root.nodes : [];
  let rawEdges: any[] = Array.isArray(root?.edges) ? root.edges : [];
  const collections: Array<[string, string]> = [
    ['users', 'User'], ['groups', 'Group'], ['computers', 'Computer'],
    ['domains', 'Domain'], ['ous', 'OU'], ['gpos', 'GPO'],
    ['containers', 'Container'],
  ];
  for (const [key, type] of collections) {
    const list = Array.isArray(root?.[key]) ? root[key]
      : Array.isArray(root?.[key]?.data) ? root[key].data : [];
    for (const item of list.slice(0, CAPS.nodesPerInstance)) {
      const props = item?.Properties || item?.properties || item;
      const nodeId = str(item?.ObjectIdentifier || props?.objectid ||
        props?.name, 300);
      if (!nodeId) continue;
      rawNodes.push({ id: nodeId, type, properties: props });
      const rel = (arr: any, edgeType: string, flip = false) => {
        if (!Array.isArray(arr)) return;
        for (const m of arr.slice(0, 5000)) {
          const other = str(m?.ObjectIdentifier || m?.objectId || m?.id ||
            m, 300);
          if (!other) continue;
          rawEdges.push(flip
            ? { source: other, target: nodeId, type: edgeType }
            : { source: nodeId, target: other, type: edgeType });
        }
      };
      rel(item?.Members, 'MemberOf', true);       // member -> this group
      rel(item?.LocalAdmins?.Results || item?.LocalAdmins, 'AdminTo', true);
      rel(item?.RemoteDesktopUsers?.Results, 'CanRDP', true);
      rel(item?.PSRemoteUsers?.Results, 'CanPSRemote', true);
      rel(item?.DcomUsers?.Results, 'ExecuteDCOM', true);
      rel(item?.Sessions?.Results, 'HasSession', false);
      rel(item?.AllowedToDelegate, 'AllowedToDelegate');
      rel(item?.AllowedToAct, 'AllowedToAct', true);
      if (Array.isArray(item?.Aces))
        for (const ace of item.Aces.slice(0, 5000)) {
          const principal = str(ace?.PrincipalSID || ace?.principalId, 300);
          const right = str(ace?.RightName || ace?.right, 80);
          if (principal && right)
            rawEdges.push({ source: principal, target: nodeId, type: right });
        }
      if (item?.ContainedBy?.ObjectIdentifier)
        rawEdges.push({ source: str(item.ContainedBy.ObjectIdentifier, 300),
          target: nodeId, type: 'Contains' });
    }
  }
  const nodes: any[] = [];
  const seen = new Set<string>();
  let droppedNodes = 0;
  for (const raw of rawNodes) {
    const node = normalizeNode(raw);
    if (!node) { droppedNodes++; continue; }
    const key = node.id.toLowerCase();
    if (seen.has(key)) continue;
    if (nodes.length >= CAPS.nodesPerInstance) { droppedNodes++; continue; }
    seen.add(key); nodes.push(node);
  }
  const byKey = new Map(nodes.map((n) => [n.id.toLowerCase(), n.id]));
  const byName = new Map(nodes.map((n) => [n.name.toLowerCase(), n.id]));
  const resolve = (v: string) =>
    byKey.get(v.toLowerCase()) || byName.get(v.toLowerCase()) || null;
  const edges: any[] = [];
  const edgeSeen = new Set<string>();
  let droppedEdges = 0;
  for (const raw of rawEdges) {
    const e = normalizeEdge(raw);
    if (!e) { droppedEdges++; continue; }
    const source = resolve(e.source);
    const target = resolve(e.target);
    if (!source || !target || source === target) { droppedEdges++; continue; }
    const key = `${source}|${e.type.toLowerCase()}|${target}`;
    if (edgeSeen.has(key)) continue;
    if (edges.length >= CAPS.edgesPerInstance) { droppedEdges++; continue; }
    edgeSeen.add(key); edges.push({ source, target, type: e.type });
  }
  return { nodes, edges, droppedNodes, droppedEdges };
}

function adjacency(graph: GraphRecord, includeStructural: boolean) {
  const out = new Map<string, any[]>();
  const into = new Map<string, any[]>();
  for (const e of graph.edges) {
    const t = e.type.toLowerCase();
    if (!includeStructural && !CONTROL_EDGES.has(t)) continue;
    (out.get(e.source) || out.set(e.source, []).get(e.source)!).push(e);
    (into.get(e.target) || into.set(e.target, []).get(e.target)!).push(e);
  }
  return { out, into };
}

const nodeView = (graph: GraphRecord, idv: string) => {
  const n = graph.nodes.find((x) => x.id === idv);
  return n ? { id: n.id, name: n.name, type: n.type,
    highValue: n.highValue } : { id: idv, name: idv, type: 'Unknown' };
};

export function shortestPath(graph: GraphRecord, fromId: string,
  toIds: Set<string>, includeStructural = false) {
  const { out } = adjacency(graph, includeStructural);
  const prev = new Map<string, { from: string; type: string }>();
  const queue = [fromId];
  const visited = new Set([fromId]);
  let found: string | null = toIds.has(fromId) ? fromId : null;
  for (let depth = 0; queue.length && !found && depth < CAPS.pathDepth;
       depth++) {
    for (let i = queue.length; i > 0; i--) {
      const cur = queue.shift()!;
      for (const e of out.get(cur) || []) {
        if (visited.has(e.target)) continue;
        visited.add(e.target);
        prev.set(e.target, { from: cur, type: e.type });
        if (toIds.has(e.target)) { found = e.target; break; }
        queue.push(e.target);
      }
      if (found) break;
    }
  }
  if (!found) return null;
  const steps: any[] = [];
  let cur = found;
  while (cur !== fromId) {
    const p = prev.get(cur);
    if (!p) break;
    steps.unshift({ from: nodeView(graph, p.from), edge: p.type,
      to: nodeView(graph, cur) });
    cur = p.from;
  }
  return { target: nodeView(graph, found), hops: steps.length, steps };
}

export function graphFindings(graph: GraphRecord) {
  const highValue = graph.nodes.filter((n) => n.highValue);
  const hvIds = new Set(highValue.map((n) => n.id));
  // Reverse BFS from every high-value node: who can reach tier-0?
  const { into } = adjacency(graph, false);
  const distance = new Map<string, number>();
  const queue: string[] = [];
  for (const idv of hvIds) { distance.set(idv, 0); queue.push(idv); }
  while (queue.length) {
    const cur = queue.shift()!;
    const d = distance.get(cur)!;
    if (d >= CAPS.pathDepth) continue;
    for (const e of into.get(cur) || []) {
      if (distance.has(e.source)) continue;
      distance.set(e.source, d + 1);
      queue.push(e.source);
    }
  }
  const reachers = graph.nodes
    .filter((n) => !n.highValue && distance.has(n.id) && n.enabled)
    .map((n) => ({ ...nodeView(graph, n.id), hops: distance.get(n.id) }))
    .sort((a, b) => (a.hops! - b.hops!) || a.name.localeCompare(b.name));
  const adminTo = new Map<string, number>();
  const dcsync = new Set<string>();
  for (const e of graph.edges) {
    const t = e.type.toLowerCase();
    if (t === 'adminto') adminTo.set(e.source, (adminTo.get(e.source) || 0) + 1);
    if (['dcsync', 'getchangesall'].includes(t) ||
        (t === 'getchanges' && hvIds.has(e.target)))
      dcsync.add(e.source);
  }
  const pick = (fn: (n: any) => boolean) => graph.nodes.filter(fn)
    .slice(0, 200).map((n) => nodeView(graph, n.id));
  const findings = {
    highValueTargets: highValue.slice(0, 200)
      .map((n) => nodeView(graph, n.id)),
    principalsWithPathToHighValue: reachers.slice(0, 200),
    principalsWithPathCount: reachers.length,
    kerberoastable: pick((n) => n.kerberoastable && n.enabled),
    asRepRoastable: pick((n) => n.asRepRoastable && n.enabled),
    unconstrainedDelegation: pick((n) => n.unconstrainedDelegation),
    dcsyncPrincipals: [...dcsync].slice(0, 200)
      .map((idv) => nodeView(graph, idv)),
    topLocalAdmins: [...adminTo.entries()]
      .sort((a, b) => b[1] - a[1]).slice(0, 20)
      .map(([idv, computers]) => ({ ...nodeView(graph, idv), computers })),
    passwordNeverExpires: pick((n) => n.passwordNeverExpires && n.enabled),
    sidHistory: pick((n) => n.sidHistory),
  };
  // Severity on Gustavo's scale: AI handles 1-6, Gustavo 7+.
  const direct = reachers.filter((r) => r.hops! <= 2).length;
  const severity = findings.dcsyncPrincipals.length || direct > 0 ? 9
    : reachers.length > 0 ? 8
    : findings.kerberoastable.length || findings.asRepRoastable.length ||
      findings.unconstrainedDelegation.length ? 7 : 3;
  return { findings, severity,
    routedTo: severity >= 7 ? 'gustavo' : 'ai',
    note: 'Computed only from the imported graph; re-import after ' +
      'directory changes. No domain collection is performed by Horus.' };
}

// --- Zeek conn.log --------------------------------------------------------------
export function parseZeekConn(text: string) {
  const records: any[] = [];
  const lines = String(text || '').split(/\r?\n/).slice(0, 5000);
  let fields: string[] | null = null;
  let separator = '\t';
  for (const line of lines) {
    if (!line.trim()) continue;
    if (line.startsWith('#separator')) {
      separator = line.includes('\\x09') ? '\t' : line.split(/\s+/)[1] || '\t';
      continue;
    }
    if (line.startsWith('#fields')) {
      fields = line.slice('#fields'.length).trim().split(separator)
        .map((f) => f.trim());
      continue;
    }
    if (line.startsWith('#')) continue;
    if (line.trimStart().startsWith('{')) {
      try {
        const j = JSON.parse(line);
        records.push(zeekRecord(j));
      } catch { /* counted by caller via records length */ }
      continue;
    }
    if (fields) {
      const parts = line.split(separator);
      const obj: any = {};
      fields.forEach((f, i) => { obj[f] = parts[i]; });
      records.push(zeekRecord(obj));
    }
  }
  return records.filter(Boolean);
}
function zeekRecord(j: any) {
  const srcIp = str(j['id.orig_h'] || j.orig_h || j.srcIp, 64);
  const dstIp = str(j['id.resp_h'] || j.resp_h || j.dstIp, 64);
  if (!srcIp || !dstIp) return null;
  const ts = Number(j.ts);
  const when = ts > 0 ? new Date(ts * 1000).toISOString() : now();
  const proto = str(j.proto, 20).toLowerCase();
  return {
    srcIp, dstIp,
    srcPort: Number(j['id.orig_p'] ?? j.orig_p) || 0,
    dstPort: Number(j['id.resp_p'] ?? j.resp_p) || 0,
    protocol: proto === 'tcp' ? 6 : proto === 'udp' ? 17
      : proto === 'icmp' ? 1 : proto || null,
    bytes: (Number(j.orig_bytes) || 0) + (Number(j.resp_bytes) || 0),
    packets: (Number(j.orig_pkts) || 0) + (Number(j.resp_pkts) || 0),
    service: str(j.service, 40) || null,
    connState: str(j.conn_state, 20) || null,
    firstSeen: when, lastSeen: when,
  };
}

// --- flow analytics -------------------------------------------------------------
export function flowAnalytics(flows: any[]) {
  const byProto = new Map<string, any>();
  const byPort = new Map<number, any>();
  const talkers = new Map<string, any>();
  const conversations = new Map<string, any>();
  const hourly = new Map<string, any>();
  const pairs = new Map<string, number[]>();
  let totalBytes = 0, totalPackets = 0;
  for (const f of flows) {
    totalBytes += f.bytes || 0;
    totalPackets += f.packets || 0;
    const proto = String(f.protocol ?? 'unknown');
    const p = byProto.get(proto) ||
      { protocol: proto, flows: 0, bytes: 0 };
    p.flows++; p.bytes += f.bytes || 0; byProto.set(proto, p);
    const port = byPort.get(f.dstPort) ||
      { dstPort: f.dstPort, flows: 0, bytes: 0 };
    port.flows++; port.bytes += f.bytes || 0; byPort.set(f.dstPort, port);
    for (const ip of [f.srcIp, f.dstIp]) {
      const t = talkers.get(ip) || { ip, flows: 0, bytes: 0 };
      t.flows++; t.bytes += f.bytes || 0; talkers.set(ip, t);
    }
    const key = `${f.srcIp}->${f.dstIp}:${f.dstPort}/${proto}`;
    const c = conversations.get(key) || { srcIp: f.srcIp, dstIp: f.dstIp,
      dstPort: f.dstPort, protocol: proto, flows: 0, bytes: 0,
      packets: 0, firstSeen: f.firstSeen, lastSeen: f.lastSeen };
    c.flows++; c.bytes += f.bytes || 0; c.packets += f.packets || 0;
    if (f.firstSeen < c.firstSeen) c.firstSeen = f.firstSeen;
    if (f.lastSeen > c.lastSeen) c.lastSeen = f.lastSeen;
    conversations.set(key, c);
    const hour = String(f.firstSeen || '').slice(0, 13);
    if (hour) {
      const h = hourly.get(hour) || { hour, flows: 0, bytes: 0 };
      h.flows++; h.bytes += f.bytes || 0; hourly.set(hour, h);
    }
    const t = Date.parse(f.firstSeen);
    if (Number.isFinite(t))
      (pairs.get(key) || pairs.set(key, []).get(key)!).push(t);
  }
  // Beaconing candidate: >=5 contacts, regular interval (CV < 0.25).
  const beaconing: any[] = [];
  for (const [key, times] of pairs) {
    if (times.length < 5) continue;
    times.sort((a, b) => a - b);
    const gaps = times.slice(1).map((t, i) => (t - times[i]) / 1000);
    const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
    if (mean <= 0) continue;
    const sd = Math.sqrt(gaps.reduce((a, g) => a + (g - mean) ** 2, 0) /
      gaps.length);
    if (sd / mean < 0.25)
      beaconing.push({ conversation: key, contacts: times.length,
        meanIntervalSeconds: Math.round(mean),
        jitterRatio: Math.round((sd / mean) * 1000) / 1000 });
  }
  const top = (m: Map<any, any>, n = 20) => [...m.values()]
    .sort((a, b) => b.bytes - a.bytes).slice(0, n);
  return {
    flows: flows.length, totalBytes, totalPackets,
    protocols: top(byProto), topDstPorts: top(byPort),
    topTalkers: top(talkers), conversations: top(conversations, 50),
    hourly: [...hourly.values()].sort((a, b) => a.hour.localeCompare(b.hour))
      .slice(-168),
    beaconingCandidates: beaconing.slice(0, 50),
    note: 'Computed only from ingested flow records; an empty store ' +
      'means no flows have been ingested yet, not that the network is quiet.',
  };
}

// --- routes -------------------------------------------------------------------
export function registerSocDepthRoutes(app: any, ctx: SocDepthContext) {
  const isAdmin = (req: any) => req.auth?.role === 'admin';
  const graphFor = (req: any) => {
    const instanceId = ctx.createInstanceId(req, req.query?.instanceId);
    return state.graphs.find((g) => g.instanceId === instanceId &&
      ctx.inScope(req, g)) || null;
  };

  app.get('/api/soc/depth/status', (req: any, res: any) => {
    const g = graphFor(req);
    res.json({
      bloodhoundLite: g
        ? { imported: true, importedAt: g.importedAt, source: g.source,
            nodes: g.nodes.length, edges: g.edges.length }
        : { imported: false,
            state: 'no-graph-imported',
            note: 'POST /api/soc/graph/import with a SharpHound/BloodHound export; Horus does not collect from your domain.' },
      sigmaDepth: 're/cidr/lt/lte/gt/gte/exists/all modifiers, keywords selections, all/1 of <pattern>, batch evaluate',
      enrichmentDepth: 'POST /api/soc/enrich/multi fans out to configured providers; verdict only from returned fields',
      flowDepth: 'Zeek conn.log ingest + analytics/conversations/beaconing over ingested flows',
    });
  });

  // BloodHound-lite.
  app.post('/api/soc/graph/import', (req: any, res: any) => {
    if (!isAdmin(req))
      return res.status(403).json({ error: 'admin role required to import an AD graph' });
    let parsed: any;
    try { parsed = parseGraphImport(req.body || {}); } catch (e: any) {
      return res.status(400).json({ error: String(e.message || e).slice(0, 300) });
    }
    if (!parsed.nodes.length)
      return res.status(400).json({ error: 'no nodes found; send {nodes,edges}, {data:{nodes,edges}}, or SharpHound collections {users,groups,computers,domains}' });
    const instanceId = ctx.createInstanceId(req, req.body?.instanceId);
    const record: GraphRecord = { instanceId, importedAt: now(),
      importedBy: req.auth?.email || '',
      source: str(req.body?.source, 100) || 'import',
      nodes: parsed.nodes, edges: parsed.edges };
    state.graphs = state.graphs.filter((g) => g.instanceId !== instanceId);
    state.graphs.unshift(record);
    state.graphs = state.graphs.slice(0, 200);
    ctx.audit(req, 'soc-graph-import',
      `${parsed.nodes.length} nodes ${parsed.edges.length} edges`);
    const { findings, severity, routedTo } = graphFindings(record);
    res.status(201).json({ imported: true, instanceId,
      nodes: parsed.nodes.length, edges: parsed.edges.length,
      droppedNodes: parsed.droppedNodes, droppedEdges: parsed.droppedEdges,
      caps: { nodes: CAPS.nodesPerInstance, edges: CAPS.edgesPerInstance },
      severity, routedTo,
      highValueTargets: findings.highValueTargets,
      principalsWithPathCount: findings.principalsWithPathCount });
  });
  app.get('/api/soc/graph/nodes', (req: any, res: any) => {
    const g = graphFor(req);
    if (!g) return res.json({ imported: false, nodes: [], total: 0 });
    const q = str(req.query?.q, 200).toLowerCase();
    const type = str(req.query?.type, 60).toLowerCase();
    let list = g.nodes;
    if (q) list = list.filter((n) => n.name.toLowerCase().includes(q) ||
      n.id.toLowerCase().includes(q));
    if (type) list = list.filter((n) => n.type.toLowerCase() === type);
    res.json({ imported: true, importedAt: g.importedAt,
      nodes: list.slice(0, clampLimit(req.query?.limit, 200, 1000)),
      total: list.length });
  });
  app.get('/api/soc/graph/findings', (req: any, res: any) => {
    const g = graphFor(req);
    if (!g)
      return res.json({ imported: false, state: 'no-graph-imported',
        findings: null });
    res.json({ imported: true, importedAt: g.importedAt,
      nodes: g.nodes.length, edges: g.edges.length,
      ...graphFindings(g) });
  });
  app.post('/api/soc/graph/path', (req: any, res: any) => {
    const g = graphFor(req);
    if (!g)
      return res.status(404).json({ error: 'no AD graph imported for this workspace' });
    const from = str(req.body?.from, 300);
    const to = str(req.body?.to, 300);
    const find = (v: string) => g.nodes.find((n) =>
      n.id.toLowerCase() === v.toLowerCase() ||
      n.name.toLowerCase() === v.toLowerCase());
    const start = find(from);
    if (!start)
      return res.status(404).json({ error: `node not in imported graph: ${from}` });
    let targets: Set<string>;
    if (to) {
      const t = find(to);
      if (!t)
        return res.status(404).json({ error: `node not in imported graph: ${to}` });
      targets = new Set([t.id]);
    } else {
      targets = new Set(g.nodes.filter((n) => n.highValue).map((n) => n.id));
      if (!targets.size)
        return res.json({ path: null,
          note: 'no high-value target in the imported graph (mark nodes highValue or import Domain Admins)' });
    }
    const path = shortestPath(g, start.id, targets,
      req.body?.includeStructural === true);
    ctx.audit(req, 'soc-graph-path', `${start.name} hops=${path?.hops ?? 'none'}`);
    res.json({ from: nodeView(g, start.id), path,
      ...(path ? {} : { note: `no control path within ${CAPS.pathDepth} hops in the imported graph` }) });
  });
  app.delete('/api/soc/graph', (req: any, res: any) => {
    if (!isAdmin(req))
      return res.status(403).json({ error: 'admin role required' });
    const instanceId = ctx.createInstanceId(req, req.query?.instanceId);
    const before = state.graphs.length;
    state.graphs = state.graphs.filter((g) => g.instanceId !== instanceId ||
      !ctx.inScope(req, g));
    res.json({ deleted: state.graphs.length < before });
  });

  // Enrichment depth: multi-provider fan-out + history + IOC match.
  app.post('/api/soc/enrich/multi', async (req: any, res: any) => {
    const kind = str(req.body?.kind || req.body?.type, 20).toLowerCase() || 'ip';
    const value = str(req.body?.value, 2000);
    if (!value) return res.status(400).json({ error: 'value is required' });
    const wanted = Array.isArray(req.body?.providers)
      ? req.body.providers.map((p: any) => str(p, 30).toLowerCase())
      : Object.keys(SOC_PROVIDERS).filter((p) =>
          SOC_PROVIDERS[p].kinds.includes(kind));
    const providers = wanted.filter((p: string) => SOC_PROVIDERS[p] &&
      SOC_PROVIDERS[p].kinds.includes(kind));
    if (!providers.length)
      return res.status(400).json({ error: `no enrichment provider supports kind ${kind}` });
    const instanceId = ctx.createInstanceId(req, req.body?.instanceId);
    const results: any[] = [];
    for (const provider of providers.slice(0, 6)) {
      try {
        results.push(await enrichIndicator(ctx as any, provider, kind,
          value, 'lookup', instanceId));
      } catch (e: any) {
        results.push({ configured: true, provider, ok: false,
          error: String(e.message || e).slice(0, 300) });
      }
    }
    // Verdict ONLY from fields a provider actually returned.
    let score: number | null = null;
    const signals: string[] = [];
    for (const r of results) {
      const s = r.summary || {};
      if (r.provider === 'virustotal' && s.lastAnalysisStats) {
        const mal = Number(s.lastAnalysisStats.malicious) || 0;
        const sus = Number(s.lastAnalysisStats.suspicious) || 0;
        const total: number = (Object.values(s.lastAnalysisStats) as any[])
          .reduce((a: number, b: any) => a + (Number(b) || 0), 0);
        if (total > 0) {
          score = Math.max(score ?? 0,
            Math.round(((mal + sus / 2) / total) * 100));
          signals.push(`VirusTotal ${mal} malicious / ${total} engines`);
        }
      }
      if (r.provider === 'abuseipdb' &&
          s.abuseConfidenceScore !== undefined) {
        score = Math.max(score ?? 0, Number(s.abuseConfidenceScore) || 0);
        signals.push(`AbuseIPDB confidence ${s.abuseConfidenceScore}`);
      }
      if (r.provider === 'urlscan' && s.verdicts?.overall?.malicious)
        { score = Math.max(score ?? 0, 90); signals.push('urlscan malicious verdict'); }
      if (r.provider === 'anyrun' && /malicious/i.test(String(s.verdict || '')))
        { score = Math.max(score ?? 0, 90); signals.push('ANY.RUN malicious verdict'); }
    }
    const configured = results.filter((r) => r.configured);
    const severity = score === null ? null
      : score >= 75 ? 9 : score >= 40 ? 7 : score >= 10 ? 5 : 2;
    ctx.audit(req, 'soc-enrich-multi', `${kind} ${value.slice(0, 120)}`);
    res.json({ kind, value, results,
      verdict: score === null
        ? { state: configured.length ? 'no-provider-verdict' : 'not-configured',
            score: null, signals,
            note: configured.length
              ? 'Configured providers returned no scorable verdict field; none was invented.'
              : 'No provider is configured for this kind; set a provider key in Integrations. No verdict was invented.' }
        : { state: 'scored', score, signals, severity,
            routedTo: severity! >= 7 ? 'gustavo' : 'ai' } });
  });
  app.get('/api/soc/enrichments', (req: any, res: any) => {
    const list = getSocEnrichments().filter((e) => ctx.inScope(req, e));
    res.json({ enrichments: list.slice(0,
      clampLimit(req.query?.limit, 100, 500)), total: list.length });
  });
  app.post('/api/soc/iocs/match', (req: any, res: any) => {
    const values = Array.isArray(req.body?.values)
      ? req.body.values.slice(0, CAPS.batchValues)
          .map((v: any) => str(v, 1000)).filter(Boolean) : [];
    if (!values.length)
      return res.status(400).json({ error: 'values[] is required' });
    const iocs = getSocIocs().filter((i) => ctx.inScope(req, i));
    const matches = values.map((value: string) => {
      const hit = iocs.find((i) =>
        i.value.toLowerCase() === value.toLowerCase());
      return { value, matched: !!hit,
        ...(hit ? { ioc: { id: hit.id, type: hit.type,
          source: hit.source, firstSeen: hit.firstSeen,
          lastSeen: hit.lastSeen } } : {}) };
    });
    res.json({ matches, matchedCount: matches.filter((m: any) => m.matched).length,
      iocStoreSize: iocs.length });
  });

  // Flow depth.
  app.post('/api/soc/flow/zeek', (req: any, res: any) => {
    const text = String(req.body?.connLog || req.body?.text || '');
    if (!text.trim())
      return res.status(400).json({ error: 'connLog (Zeek conn.log JSON lines or TSV) is required' });
    if (text.length > 2_000_000)
      return res.status(400).json({ error: 'connLog too large (2MB cap)' });
    const records = parseZeekConn(text);
    const instanceId = ctx.createInstanceId(req, req.body?.instanceId);
    const added = ingestFlows(records, instanceId, 'zeek-conn');
    ctx.audit(req, 'soc-flow-zeek', `added=${added}`);
    res.status(201).json({ added, parsed: records.length,
      rejected: Math.max(0, records.length - added) });
  });
  app.get('/api/soc/flow/analytics', (req: any, res: any) => {
    const flows = getSocFlows().filter((f) => ctx.inScope(req, f));
    res.json(flowAnalytics(flows));
  });
  app.get('/api/soc/flow/conversations', (req: any, res: any) => {
    const flows = getSocFlows().filter((f) => ctx.inScope(req, f));
    const a = flowAnalytics(flows);
    res.json({ conversations: a.conversations,
      beaconingCandidates: a.beaconingCandidates, flows: a.flows });
  });
}

export const _test = { parseGraphImport, graphFindings, shortestPath,
  parseZeekConn, flowAnalytics, CAPS,
  graphId: () => crypto.randomUUID() };
