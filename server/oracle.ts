// Keyless Horus Oracle: deterministic extractive summarization over the
// console's own stored data. When GEMINI_API_KEY is set, Gemini answers
// chat (grounded on the same facts); without a key -- or when the Gemini
// call fails -- Oracle still answers from real records and says exactly
// that. Structured summaries (case/incident, shift handover, daily SOC
// briefing, entity/host risk) are ALWAYS extractive, key or no key: they
// are an evidence record, so every factual line cites the stored record
// it came from ([alert:<id>], [case:<id>], [event:<id>], [agent:<id>])
// and nothing -- no host, score, action taken, or root cause -- is
// invented. Recommendations are deterministic rules over those same
// records and say what an operator should verify/decide; they never
// claim containment or remediation already happened.
//
// Scope (Gustavo, 2026-12-28): Oracle AI is for the Horus system only
// (SOC/SIEM/agents/alerts/cases/compliance). It is NOT ticketing:
// support tickets live in HorusSupport, integrated with Horus both
// ways. Ticket-shaped questions are redirected there, never answered
// as if Oracle owned a ticket queue.
export const ORACLE_SCOPE = {
  scope: 'horus-system-only',
  ticketing: 'HorusSupport (integrated with Horus; Oracle does not create or track tickets)',
} as const;

// Severity policy (Gustavo, standing): neural severity 1-6 is handled
// autonomously by the AI; 7+ escalates to Gustavo for human decision.

export interface OracleData {
  alerts: any[];
  agents: any[];
  cases: any[];
  events?: any[];
  compliance?: any | null; // getComplianceState() shape
  neural?: any | null;     // neuralStatus() shape
}

export type OracleLang = 'en' | 'es';
export const oracleLang = (v: unknown): OracleLang =>
  String(v || '').toLowerCase().startsWith('es') ? 'es' : 'en';

export interface OracleCitation { type: string; id: string; label: string }
export interface OracleAction {
  priority: 'P1' | 'P2' | 'P3';
  action: string;
  rationale: string;
  citations: string[];
}
export interface OracleSummary {
  kind: 'case' | 'alert' | 'shift-handover' | 'daily-briefing' | 'entity';
  title: string;
  lang: OracleLang;
  generatedAt: string;
  window: { from: string; to: string } | null;
  source: 'local-extractive';
  grounded: true;
  empty: boolean;
  sections: Array<{ heading: string; lines: string[] }>;
  recommendedActions: OracleAction[];
  citations: OracleCitation[];
  facts: Record<string, any>;
  limitations: string[];
  text: string;
}

const ts = (r: any) => Date.parse(r?.createdAt || r?.timestamp || r?.lastSeen || '') || 0;
const iso = (n: number) => new Date(n).toISOString();
const isOpen = (r: any) => !/closed|resolved/i.test(r?.status || '');
const sev = (a: any) => Number(a?.neural?.severity) || null;
const clip = (s: any, n = 200) => String(s ?? '').slice(0, n);

const STR = {
  en: {
    header: 'Keyless Oracle (extractive summary of stored console data; no Gemini key configured, no LLM analysis generated):',
    headerGeminiNote: 'Extractive Oracle summary of stored console data (deterministic; citations are stored record IDs):',
    timeline: 'Timeline (stored records, oldest first)',
    entities: 'Entities in the linked records',
    mitre: 'MITRE ATT&CK (as recorded on the alerts)',
    severity: 'Severity rationale (1-6 AI-handled, 7+ escalates to Gustavo)',
    actions: 'Recommended next actions (grounded in the records above; none of these has been taken by Oracle)',
    overview: 'Overview',
    attention: 'Needs attention',
    handled: 'Handled by the AI (severity 1-6)',
    activity: 'Activity in the window',
    posture: 'Current posture',
    risk: 'Risk narrative (derived score, formula stated)',
    noRecords: 'No matching stored records. Nothing is being hidden; ingest events or deploy an agent to create evidence.',
    notRecorded: 'not recorded',
    unknownHost: 'unknown host',
    limitations: [
      'Extractive only: Oracle restates and counts stored records; it does not determine root cause.',
      'Absence of a record is not proof the estate is clean; it only means nothing matching is stored in this scope.',
    ],
  },
  es: {
    header: 'Oráculo sin clave (resumen extractivo de los datos almacenados en la consola; no hay clave de Gemini configurada ni se generó análisis con un LLM):',
    headerGeminiNote: 'Resumen extractivo del Oráculo a partir de los datos almacenados (determinista; las citas son IDs de registros almacenados):',
    timeline: 'Cronología (registros almacenados, del más antiguo al más reciente)',
    entities: 'Entidades en los registros vinculados',
    mitre: 'MITRE ATT&CK (tal como está registrado en las alertas)',
    severity: 'Justificación de severidad (1-6 lo maneja la IA, 7+ se escala a Gustavo)',
    actions: 'Acciones recomendadas (basadas en los registros anteriores; el Oráculo no ha ejecutado ninguna)',
    overview: 'Resumen general',
    attention: 'Requiere atención',
    handled: 'Manejado por la IA (severidad 1-6)',
    activity: 'Actividad en el período',
    posture: 'Estado actual',
    risk: 'Narrativa de riesgo (puntuación derivada, fórmula indicada)',
    noRecords: 'No hay registros almacenados que coincidan. No se está ocultando nada; ingiera eventos o instale un agente para generar evidencia.',
    notRecorded: 'no registrado',
    unknownHost: 'host desconocido',
    limitations: [
      'Solo extractivo: el Oráculo repite y cuenta registros almacenados; no determina la causa raíz.',
      'La ausencia de un registro no prueba que el entorno esté limpio; solo significa que no hay nada coincidente almacenado en este ámbito.',
    ],
  },
};
type S = (typeof STR)['en'];

const topCounts = (items: any[], key: (x: any) => string, n = 5) => {
  const counts = new Map<string, number>();
  for (const item of items) {
    const k = key(item);
    if (k) counts.set(k, (counts.get(k) || 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n)
    .map(([name, count]) => ({ name, count }));
};
const uniq = (vals: any[]) => [...new Set(vals.filter((v) => v !== undefined && v !== null && v !== ''))];

function citeCollector() {
  const map = new Map<string, OracleCitation>();
  const add = (type: string, id: any, label: string) => {
    if (!id) return '';
    const key = `${type}:${id}`;
    if (!map.has(key)) map.set(key, { type, id: String(id), label: clip(label, 160) });
    return `[${key}]`;
  };
  return { add, list: () => [...map.values()].slice(0, 200) };
}
type Cites = ReturnType<typeof citeCollector>;

const alertCite = (c: Cites, a: any) =>
  c.add('alert', a.id, `${a.rule || a.title || 'alert'} on ${a.agentName || a.agent || ''}`.trim());
const caseCite = (c: Cites, x: any) => c.add('case', x.id, x.title || 'case');
const agentCite = (c: Cites, a: any) => c.add('agent', a.id || a.name, a.name || a.id || 'agent');
const eventCite = (c: Cites, e: any) =>
  c.add('event', e.id, clip(e.message || e.event?.action || 'event', 120));

function alertLine(c: Cites, a: any, s: S): string {
  const when = a.createdAt || a.timestamp || s.notRecorded;
  return `- ${when} ${alertCite(c, a)} [level ${a.level ?? '?'}${sev(a) ? `, severity ${sev(a)}/10` : ''}] ` +
    `${a.rule || a.title || 'alert'} on ${a.agentName || a.agent || s.unknownHost}` +
    `${a.user ? ` user ${a.user}` : ''}${a.srcip ? ` src ${a.srcip}` : ''}` +
    `${a.technique ? ` ${a.technique}${a.tactic ? ` (${a.tactic})` : ''}` : ''}` +
    `${a.status ? ` (${a.status})` : ''}${Number(a.count) > 1 ? ` x${a.count}` : ''}` +
    `${a.description ? `: ${clip(a.description, 160)}` : ''}`;
}

/** Severity rationale strictly from the stored neural decision. When no
 *  neural decision is stored, say so -- never reconstruct one. */
function severityLines(c: Cites, alerts: any[], lang: OracleLang, s: S): string[] {
  const es = lang === 'es';
  if (!alerts.length)
    return [es ? 'Sin alertas vinculadas; no hay severidad que justificar.'
      : 'No linked alerts; there is no severity to explain.'];
  return alerts.slice(0, 20).map((a) => {
    const n = a.neural;
    if (!n || !Number(n.severity))
      return `- ${alertCite(c, a)} ${es
        ? `sin decisión neuronal almacenada (nivel de origen ${a.level ?? '?'}); Oracle no reconstruye una severidad.`
        : `no stored neural decision (source level ${a.level ?? '?'}); Oracle does not reconstruct a severity.`}`;
    const band = n.severity >= 7
      ? (es ? 'banda 7+: escalado a Gustavo para decisión humana' : 'band 7+: escalated to Gustavo for human decision')
      : (es ? 'banda 1-6: manejado autónomamente por la IA' : 'band 1-6: handled autonomously by the AI');
    const reasons = [...(n.reasons || []), ...(n.guardrails || [])].map((r: any) => clip(r, 160));
    return `- ${alertCite(c, a)} severity ${n.severity}/10 (${n.action || (n.severity >= 7 ? 'escalate' : 'auto-handle')}, ${band})` +
      `${n.modelVersion ? `, model ${n.modelVersion}` : ''}` +
      `${reasons.length ? ` — ${reasons.join('; ')}` : ` — ${es ? 'sin motivos almacenados' : 'no stored reasons'}`}`;
  });
}

function mitreLines(alerts: any[], lang: OracleLang): string[] {
  const es = lang === 'es';
  const techs = topCounts(alerts, (a) => a.technique || '', 20);
  const tactics = topCounts(alerts, (a) => a.tactic || '', 20);
  if (!techs.length && !tactics.length)
    return [es ? 'Ninguna alerta vinculada registra técnica ni táctica MITRE; Oracle no la infiere.'
      : 'No linked alert records a MITRE technique or tactic; Oracle does not infer one.'];
  const lines: string[] = [];
  if (techs.length) lines.push(`${es ? 'Técnicas' : 'Techniques'}: ` +
    techs.map((t) => `${t.name} (${t.count})`).join(', ') + '.');
  if (tactics.length) lines.push(`${es ? 'Tácticas' : 'Tactics'}: ` +
    tactics.map((t) => `${t.name} (${t.count})`).join(', ') + '.');
  return lines;
}

function entityLines(alerts: any[], agents: any[], lang: OracleLang, s: S): string[] {
  const es = lang === 'es';
  const hosts = uniq(alerts.map((a) => a.agentName || a.agent));
  const users = uniq(alerts.map((a) => a.user));
  const ips = uniq(alerts.map((a) => a.srcip));
  const indicators = uniq(alerts.map((a) => a.indicator));
  const matchedAgents = agents.filter((ag) =>
    hosts.includes(ag.name) || alerts.some((a) => a.agentId && a.agentId === ag.id));
  const lines = [
    `${es ? 'Hosts' : 'Hosts'}: ${hosts.length ? hosts.join(', ') : s.notRecorded}.`,
    `${es ? 'Usuarios' : 'Users'}: ${users.length ? users.join(', ') : s.notRecorded}.`,
    `${es ? 'IPs de origen' : 'Source IPs'}: ${ips.length ? ips.join(', ') : s.notRecorded}.`,
    `${es ? 'Indicadores' : 'Indicators'}: ${indicators.length ? indicators.join(', ') : s.notRecorded}.`,
  ];
  if (matchedAgents.length)
    lines.push(`${es ? 'Agentes coincidentes' : 'Matching agents'}: ` + matchedAgents.map((ag) =>
      `${ag.name || ag.id} (${ag.os || (es ? 'SO no reportado' : 'OS not reported')}, ` +
      `${ag.ip || (es ? 'sin IP' : 'no IP')}, ${ag.status || '?'}, ` +
      `${es ? 'última vez' : 'last seen'} ${ag.lastSeen || (es ? 'nunca' : 'never')})`).join('; ') + '.');
  return lines;
}

/** Deterministic, record-grounded recommendations. Every action names
 *  the record(s) that triggered it; wording is verify/decide, never a
 *  claim that containment/remediation already happened. */
function recommend(c: Cites, alerts: any[], cases: any[], agents: any[],
  lang: OracleLang, now = Date.now()): OracleAction[] {
  const es = lang === 'es';
  const out: OracleAction[] = [];
  const open = alerts.filter(isOpen);
  const escalated = open.filter((a) => (sev(a) || 0) >= 7);
  if (escalated.length) out.push({
    priority: 'P1',
    action: es ? 'Decisión humana de Gustavo sobre las alertas de severidad 7+ abiertas.'
      : 'Human decision by Gustavo on the open severity 7+ alerts.',
    rationale: es ? `${escalated.length} alerta(s) abierta(s) en banda 7+; por política la IA no las cierra sola.`
      : `${escalated.length} open alert(s) in the 7+ band; by policy the AI does not close these alone.`,
    citations: escalated.slice(0, 10).map((a) => alertCite(c, a)),
  });
  const critical = open.filter((a) => Number(a.level) >= 12 && (sev(a) || 0) < 7);
  if (critical.length) out.push({
    priority: 'P1',
    action: es ? 'Verificar los hosts de las alertas de nivel 12+ y decidir si se aíslan (Oracle no ha aislado nada).'
      : 'Verify the hosts on the level 12+ alerts and decide whether to isolate them (Oracle has isolated nothing).',
    rationale: es ? `${critical.length} alerta(s) abierta(s) de nivel 12+.`
      : `${critical.length} open level 12+ alert(s).`,
    citations: critical.slice(0, 10).map((a) => alertCite(c, a)),
  });
  const unassignedCases = cases.filter((x) => isOpen(x) && !x.owner);
  if (unassignedCases.length) out.push({
    priority: 'P2',
    action: es ? 'Asignar un responsable a los casos abiertos sin dueño.'
      : 'Assign an owner to the open cases with no owner.',
    rationale: es ? `${unassignedCases.length} caso(s) abierto(s) sin responsable registrado.`
      : `${unassignedCases.length} open case(s) with no recorded owner.`,
    citations: unassignedCases.slice(0, 10).map((x) => caseCite(c, x)),
  });
  const unassignedAlerts = open.filter((a) => !a.assignee && (sev(a) || 0) >= 7);
  if (unassignedAlerts.length) out.push({
    priority: 'P2',
    action: es ? 'Asignar las alertas 7+ abiertas sin responsable.'
      : 'Assign the open 7+ alerts that have no assignee.',
    rationale: es ? `${unassignedAlerts.length} alerta(s) 7+ abierta(s) sin responsable.`
      : `${unassignedAlerts.length} open 7+ alert(s) with no assignee.`,
    citations: unassignedAlerts.slice(0, 10).map((a) => alertCite(c, a)),
  });
  const slaBad = [...cases, ...alerts].filter((r) =>
    isOpen(r) && /BREACHED|AT RISK/i.test(r.slaStatus || ''));
  if (slaBad.length) out.push({
    priority: 'P1',
    action: es ? 'Priorizar los registros con SLA vencido o en riesgo.'
      : 'Prioritize the records whose SLA is breached or at risk.',
    rationale: slaBad.slice(0, 5).map((r) => `${r.id}: ${r.slaStatus}`).join('; ') + '.',
    citations: slaBad.slice(0, 10).map((r) =>
      String(r.id).startsWith('CASE-') ? caseCite(c, r) : alertCite(c, r)),
  });
  const withIp = open.filter((a) => a.srcip);
  if (withIp.length) out.push({
    priority: 'P2',
    action: es ? 'Revisar las IPs de origen en las listas de perímetro antes de bloquear (Oracle no ha bloqueado ninguna).'
      : 'Review the source IPs against the perimeter lists before blocking (Oracle has blocked none).',
    rationale: es ? `IPs registradas: ${uniq(withIp.map((a) => a.srcip)).slice(0, 10).join(', ')}.`
      : `Recorded source IPs: ${uniq(withIp.map((a) => a.srcip)).slice(0, 10).join(', ')}.`,
    citations: withIp.slice(0, 10).map((a) => alertCite(c, a)),
  });
  const techs = topCounts(alerts, (a) => a.technique || '', 3).filter((t) => t.count >= 2);
  for (const t of techs) out.push({
    priority: 'P3',
    action: es ? `Buscar la técnica ${t.name} en el resto de alertas almacenadas del ámbito.`
      : `Hunt technique ${t.name} across the other stored alerts in scope.`,
    rationale: es ? `${t.count} alerta(s) vinculada(s) registran ${t.name}.`
      : `${t.count} linked alert(s) record ${t.name}.`,
    citations: alerts.filter((a) => a.technique === t.name).slice(0, 10)
      .map((a) => alertCite(c, a)),
  });
  const repeats = open.filter((a) => Number(a.count) >= 20);
  if (repeats.length) out.push({
    priority: 'P3',
    action: es ? 'Revisar las alertas repetidas (20+ veces): confirmar si es ruido conocido o actividad persistente.'
      : 'Review the repeated alerts (20+ occurrences): confirm known noise vs persistent activity.',
    rationale: repeats.slice(0, 5).map((a) => `${a.id} x${a.count}`).join('; ') + '.',
    citations: repeats.slice(0, 10).map((a) => alertCite(c, a)),
  });
  const stale = agents.filter((a) => !a.lastSeen || now - Date.parse(a.lastSeen) > 86400000);
  if (stale.length) out.push({
    priority: 'P3',
    action: es ? 'Comprobar la conectividad de los agentes sin reporte en 24 h (o que nunca reportaron).'
      : 'Check connectivity of agents with no report in 24h (or that never reported).',
    rationale: es ? `${stale.length} agente(s) obsoleto(s): ${stale.slice(0, 10).map((a) => a.name || a.id).join(', ')}.`
      : `${stale.length} stale agent(s): ${stale.slice(0, 10).map((a) => a.name || a.id).join(', ')}.`,
    citations: stale.slice(0, 10).map((a) => agentCite(c, a)),
  });
  if (!out.length) out.push({
    priority: 'P3',
    action: es ? 'Sin acción urgente derivada de los registros; seguir monitorizando.'
      : 'No urgent action derived from the records; keep monitoring.',
    rationale: es ? 'Ningún registro abierto cumple los criterios de escalación, SLA o asignación anteriores.'
      : 'No open record meets the escalation, SLA, or assignment criteria above.',
    citations: [],
  });
  const rank = { P1: 0, P2: 1, P3: 2 } as const;
  return out.sort((a, b) => rank[a.priority] - rank[b.priority]).slice(0, 12);
}

function finish(kind: OracleSummary['kind'], title: string, lang: OracleLang,
  window: OracleSummary['window'], empty: boolean,
  sections: OracleSummary['sections'], actions: OracleAction[],
  cites: Cites, facts: Record<string, any>): OracleSummary {
  const s = STR[lang];
  const all = [...sections];
  if (actions.length) all.push({
    heading: s.actions,
    lines: actions.map((a) =>
      `- [${a.priority}] ${a.action} ${a.rationale}` +
      (a.citations.length ? ` ${a.citations.join(' ')}` : '')),
  });
  const text = [title, ...all.flatMap((sec) => ['', `## ${sec.heading}`, ...sec.lines])].join('\n');
  return {
    kind, title, lang, generatedAt: new Date().toISOString(), window,
    source: 'local-extractive', grounded: true, empty,
    sections: all, recommendedActions: actions, citations: cites.list(),
    facts, limitations: [...s.limitations], text,
  };
}

export function oracleFacts(data: OracleData) {
  const alerts = data.alerts || [];
  const agents = data.agents || [];
  const cases = data.cases || [];
  const now = Date.now();
  const open = alerts.filter(isOpen);
  const escalated = alerts.filter((a) => (sev(a) || 0) >= 7);
  const aiHandled = alerts.filter((a) => /AI-Triaged|AI-Suppressed/.test(a.status || ''));
  const staleAgents = agents.filter((a) =>
    !a.lastSeen || now - Date.parse(a.lastSeen) > 86400000);
  const latestScan = data.compliance?.scans?.[0] || null;
  return {
    totalAlerts: alerts.length,
    openAlerts: open.length,
    criticalAlerts: alerts.filter((a) => Number(a.level) >= 12).length,
    severity7Plus: escalated.length,
    aiHandled: aiHandled.length,
    agents: agents.length,
    staleAgents: staleAgents.map((a) => ({
      name: a.name || a.id, lastSeen: a.lastSeen || 'never', status: a.status || '' })),
    openCases: cases.filter(isOpen).length,
    totalCases: cases.length,
    events: data.events?.length ?? null,
    topRules: topCounts(alerts, (a) => a.rule || ''),
    topHosts: topCounts(alerts, (a) => a.agentName || a.agent || ''),
    topTechniques: topCounts(alerts, (a) => a.technique || ''),
    compliance: latestScan ? {
      scanId: latestScan.id, finishedAt: latestScan.finishedAt,
      frameworks: latestScan.frameworks, summary: latestScan.summary,
      gaps: (latestScan.gaps || []).length,
    } : null,
    neural: data.neural ? {
      counters: data.neural.counters,
      models: {
        malware: data.neural.models?.malware?.version || null,
        triage: data.neural.models?.triage?.version || null,
      },
      drift: Object.fromEntries(Object.entries(data.neural.drift || {})
        .map(([k, v]: [string, any]) => [k, v.status])),
    } : null,
  };
}

function timelineLines(c: Cites, caseRec: any | null, alerts: any[],
  events: any[], lang: OracleLang, s: S): string[] {
  const es = lang === 'es';
  const items: Array<{ t: number; line: string }> = [];
  const push = (when: any, line: string) => {
    const t = Date.parse(when || '') || 0;
    items.push({ t, line: `- ${when || s.notRecorded} ${line}` });
  };
  if (caseRec) {
    push(caseRec.createdAt, `${caseCite(c, caseRec)} ${es ? 'caso creado' : 'case created'}: ` +
      `${clip(caseRec.title, 160)} (${caseRec.status || '?'}, ${caseRec.priority || '?'})`);
    for (const e of caseRec.auditTrail || [])
      if (e.action !== 'created' && e.action !== 'auto-created from critical alert')
        push(e.timestamp, `${caseCite(c, caseRec)} ${e.actor || 'system'}: ${e.action}` +
          `${e.detail ? ` — ${clip(e.detail, 160)}` : ''}`);
    for (const n of caseRec.notes || [])
      push(n.timestamp, `${caseCite(c, caseRec)} ${es ? 'nota de' : 'note by'} ${n.author || '?'}: ${clip(n.text, 200)}`);
  }
  for (const a of alerts) {
    push(a.createdAt || a.timestamp,
      `${alertCite(c, a)} ${es ? 'alerta' : 'alert'}: ${a.rule || 'alert'} ` +
      `${es ? 'en' : 'on'} ${a.agentName || a.agent || s.unknownHost} [level ${a.level ?? '?'}` +
      `${sev(a) ? `, severity ${sev(a)}/10` : ''}] (${a.status || '?'})` +
      `${a.description ? `: ${clip(a.description, 160)}` : ''}`);
    if (a.lastSeen && a.lastSeen !== a.createdAt && Number(a.count) > 1)
      push(a.lastSeen, `${alertCite(c, a)} ${es ? 'última repetición' : 'last repeat'} x${a.count}`);
    for (const n of a.notes || [])
      if (n.author !== 'neural-engine')
        push(n.timestamp, `${alertCite(c, a)} ${es ? 'nota de' : 'note by'} ${n.author || '?'}: ${clip(n.text, 200)}`);
  }
  for (const e of events)
    push(e.timestamp, `${eventCite(c, e)} ${es ? 'evento' : 'event'}: ` +
      `${clip(e.message || e.event?.action || e.event?.category || 'event', 180)}`);
  if (!items.length) return [s.noRecords];
  items.sort((a, b) => a.t - b.t);
  const capped = items.slice(0, 50);
  if (items.length > 50) capped.push({ t: 0, line: es
    ? `- … ${items.length - 50} entrada(s) más en los registros (cronología limitada a 50).`
    : `- … ${items.length - 50} more entr(ies) in the records (timeline capped at 50).` });
  return capped.map((i) => i.line);
}

/** Incident/case pipeline: one case (or one alert as the incident) with
 *  its linked alerts/events, timeline, entities, MITRE, severity
 *  rationale, and grounded next actions. Caller scope-filters data;
 *  a record outside scope is simply absent here (404 at the route). */
export function summarizeCase(data: OracleData, caseId: string,
  lang: OracleLang = 'en'): OracleSummary | null {
  const s = STR[lang]; const es = lang === 'es';
  const caseRec = (data.cases || []).find((x) => x.id === caseId);
  if (!caseRec) return null;
  const c = citeCollector();
  const linkedIds = new Set<string>(caseRec.alertIds || []);
  const alerts = (data.alerts || [])
    .filter((a) => linkedIds.has(a.id) || a.caseId === caseRec.id)
    .sort((a, b) => ts(a) - ts(b));
  const eventIds = new Set(alerts.flatMap((a) => a.eventIds || []));
  const events = (data.events || []).filter((e) => eventIds.has(e.id));
  const title = `${es ? 'Resumen de caso' : 'Case summary'} ${caseCite(c, caseRec)}: ${clip(caseRec.title, 160)}`;
  const overview = [
    `${caseCite(c, caseRec)} ${es ? 'estado' : 'status'} ${caseRec.status || '?'}, ` +
      `${es ? 'prioridad' : 'priority'} ${caseRec.priority || '?'}, ` +
      `${es ? 'responsable' : 'owner'} ${caseRec.owner || (es ? 'sin asignar' : 'unassigned')}, ` +
      `${es ? 'creado' : 'created'} ${caseRec.createdAt || s.notRecorded}` +
      `${caseRec.slaStatus ? `, SLA ${caseRec.slaStatus}` : ''}.`,
    ...(caseRec.description ? [`${es ? 'Descripción registrada' : 'Recorded description'}: ${clip(caseRec.description, 300)}`] : []),
    es ? `${alerts.length} alerta(s) vinculada(s), ${events.length} evento(s) vinculado(s), ` +
      `${alerts.filter(isOpen).length} alerta(s) abierta(s), ` +
      `${alerts.filter((a) => (sev(a) || 0) >= 7).length} en severidad 7+, ` +
      `${alerts.filter((a) => /AI-Triaged|AI-Suppressed/.test(a.status || '')).length} manejada(s) por la IA (1-6).`
      : `${alerts.length} linked alert(s), ${events.length} linked event(s), ` +
      `${alerts.filter(isOpen).length} open alert(s), ` +
      `${alerts.filter((a) => (sev(a) || 0) >= 7).length} at severity 7+, ` +
      `${alerts.filter((a) => /AI-Triaged|AI-Suppressed/.test(a.status || '')).length} AI-handled (1-6).`,
    ...(alerts.length ? [] : [es
      ? 'El caso no tiene alertas vinculadas en este ámbito; el resumen se limita al registro del caso.'
      : 'The case has no linked alerts in this scope; the summary is limited to the case record itself.']),
  ];
  return finish('case', title, lang, null, alerts.length === 0, [
    { heading: s.overview, lines: overview },
    { heading: s.timeline, lines: timelineLines(c, caseRec, alerts, events, lang, s) },
    { heading: s.entities, lines: entityLines(alerts, data.agents || [], lang, s) },
    { heading: s.mitre, lines: mitreLines(alerts, lang) },
    { heading: s.severity, lines: severityLines(c, alerts, lang, s) },
  ], recommend(c, alerts, [caseRec], [], lang), c, {
    caseId: caseRec.id, status: caseRec.status || null,
    priority: caseRec.priority || null, owner: caseRec.owner || null,
    linkedAlerts: alerts.length, linkedEvents: events.length,
    openAlerts: alerts.filter(isOpen).length,
    severity7Plus: alerts.filter((a) => (sev(a) || 0) >= 7).length,
    aiHandled: alerts.filter((a) => /AI-Triaged|AI-Suppressed/.test(a.status || '')).length,
    maxLevel: alerts.length ? Math.max(...alerts.map((a) => Number(a.level) || 0)) : null,
    maxSeverity: alerts.length ? Math.max(0, ...alerts.map((a) => sev(a) || 0)) || null : null,
    techniques: uniq(alerts.map((a) => a.technique)),
    hosts: uniq(alerts.map((a) => a.agentName || a.agent)),
    users: uniq(alerts.map((a) => a.user)),
    sourceIps: uniq(alerts.map((a) => a.srcip)),
  });
}

export function summarizeAlert(data: OracleData, alertId: string,
  lang: OracleLang = 'en'): OracleSummary | null {
  const s = STR[lang]; const es = lang === 'es';
  const alert = (data.alerts || []).find((a) => a.id === alertId);
  if (!alert) return null;
  const c = citeCollector();
  // Correlated context: same host/user/srcip stored alerts (labelled as
  // correlation of stored records, not an asserted attack chain).
  const related = (data.alerts || []).filter((a) => a.id !== alert.id &&
    ((alert.agentName && a.agentName === alert.agentName) ||
     (alert.user && a.user === alert.user) ||
     (alert.srcip && a.srcip === alert.srcip)))
    .sort((a, b) => ts(b) - ts(a)).slice(0, 10);
  const caseRec = (data.cases || []).find((x) =>
    x.id === alert.caseId || (x.alertIds || []).includes(alert.id)) || null;
  const eventIds = new Set(alert.eventIds || []);
  const events = (data.events || []).filter((e) => eventIds.has(e.id));
  const title = `${es ? 'Resumen de incidente' : 'Incident summary'} ${alertCite(c, alert)}: ` +
    `${clip(alert.rule || 'alert', 140)} ${es ? 'en' : 'on'} ${alert.agentName || alert.agent || s.unknownHost}`;
  const overview = [
    alertLine(c, alert, s).replace(/^- /, ''),
    caseRec ? `${es ? 'Caso vinculado' : 'Linked case'} ${caseCite(c, caseRec)}: ${clip(caseRec.title, 140)} (${caseRec.status || '?'})`
      : (es ? 'Sin caso vinculado en este ámbito.' : 'No linked case in this scope.'),
    es ? `${related.length} alerta(s) correlacionada(s) por host/usuario/IP compartidos (correlación de registros, no una cadena de ataque afirmada), ${events.length} evento(s) vinculado(s).`
      : `${related.length} correlated alert(s) sharing host/user/source IP (record correlation, not an asserted attack chain), ${events.length} linked event(s).`,
    ...related.map((a) => alertLine(c, a, s)),
  ];
  const all = [alert, ...related];
  return finish('alert', title, lang, null, false, [
    { heading: s.overview, lines: overview },
    { heading: s.timeline, lines: timelineLines(c, caseRec, [alert], events, lang, s) },
    { heading: s.entities, lines: entityLines(all, data.agents || [], lang, s) },
    { heading: s.mitre, lines: mitreLines(all, lang) },
    { heading: s.severity, lines: severityLines(c, [alert], lang, s) },
  ], recommend(c, [alert], caseRec ? [caseRec] : [], [], lang), c, {
    alertId: alert.id, level: Number(alert.level) || null,
    severity: sev(alert), status: alert.status || null,
    caseId: caseRec?.id || null, relatedAlerts: related.length,
    linkedEvents: events.length, technique: alert.technique || null,
    tactic: alert.tactic || null, host: alert.agentName || alert.agent || null,
    user: alert.user || null, sourceIp: alert.srcip || null,
  });
}

function windowSummary(kind: 'shift-handover' | 'daily-briefing',
  data: OracleData, fromMs: number, toMs: number, lang: OracleLang,
  prev?: { fromMs: number; toMs: number }): OracleSummary {
  const s = STR[lang]; const es = lang === 'es';
  const c = citeCollector();
  const alerts = data.alerts || []; const cases = data.cases || [];
  const agents = data.agents || []; const events = data.events || [];
  const inWin = (r: any) => { const t = ts(r); return t >= fromMs && t < toMs; };
  const winAlerts = alerts.filter(inWin).sort((a, b) => ts(b) - ts(a));
  const winCases = cases.filter(inWin);
  const winEvents = events.filter((e) => {
    const t = Date.parse(e.timestamp || '') || 0; return t >= fromMs && t < toMs; });
  const openAlerts = alerts.filter(isOpen);
  const escalatedOpen = openAlerts.filter((a) => (sev(a) || 0) >= 7)
    .sort((a, b) => (sev(b) || 0) - (sev(a) || 0) || ts(b) - ts(a));
  const aiWin = winAlerts.filter((a) => /AI-Triaged|AI-Suppressed/.test(a.status || ''));
  const openCases = cases.filter(isOpen);
  const stale = agents.filter((a) => !a.lastSeen || Date.now() - Date.parse(a.lastSeen) > 86400000);
  const f = oracleFacts(data);
  const empty = winAlerts.length === 0 && winCases.length === 0 && winEvents.length === 0;
  const title = kind === 'shift-handover'
    ? `${es ? 'Entrega de turno' : 'Shift handover'} ${iso(fromMs)} → ${iso(toMs)}`
    : `${es ? 'Informe diario del SOC' : 'Daily SOC briefing'} ${iso(fromMs).slice(0, 10)} (UTC)`;

  const activity: string[] = [
    es ? `En el período: ${winAlerts.length} alerta(s) nueva(s) (${winAlerts.filter((a) => Number(a.level) >= 12).length} de nivel 12+, ` +
      `${winAlerts.filter((a) => (sev(a) || 0) >= 7).length} en severidad 7+, ${aiWin.length} manejada(s) por la IA en banda 1-6), ` +
      `${winCases.length} caso(s) abierto(s) en el período, ${winEvents.length} evento(s) SIEM almacenado(s).`
      : `In the window: ${winAlerts.length} new alert(s) (${winAlerts.filter((a) => Number(a.level) >= 12).length} at level 12+, ` +
      `${winAlerts.filter((a) => (sev(a) || 0) >= 7).length} at severity 7+, ${aiWin.length} AI-handled in band 1-6), ` +
      `${winCases.length} case(s) opened in the window, ${winEvents.length} stored SIEM event(s).`,
  ];
  if (prev) {
    const prevAlerts = alerts.filter((a) => { const t = ts(a); return t >= prev.fromMs && t < prev.toMs; }).length;
    const prevCases = cases.filter((x) => { const t = ts(x); return t >= prev.fromMs && t < prev.toMs; }).length;
    activity.push(es
      ? `Día anterior (${iso(prev.fromMs).slice(0, 10)} UTC): ${prevAlerts} alerta(s), ${prevCases} caso(s); diferencia ${winAlerts.length - prevAlerts >= 0 ? '+' : ''}${winAlerts.length - prevAlerts} alerta(s), ${winCases.length - prevCases >= 0 ? '+' : ''}${winCases.length - prevCases} caso(s).`
      : `Previous day (${iso(prev.fromMs).slice(0, 10)} UTC): ${prevAlerts} alert(s), ${prevCases} case(s); delta ${winAlerts.length - prevAlerts >= 0 ? '+' : ''}${winAlerts.length - prevAlerts} alert(s), ${winCases.length - prevCases >= 0 ? '+' : ''}${winCases.length - prevCases} case(s).`);
  }
  if (empty) activity.push(s.noRecords);
  const topRules = topCounts(winAlerts, (a) => a.rule || '');
  const topHosts = topCounts(winAlerts, (a) => a.agentName || a.agent || '');
  if (topRules.length) activity.push(`${es ? 'Reglas principales' : 'Top rules'}: ` +
    topRules.map((r) => `${r.name} (${r.count})`).join(', ') + '.');
  if (topHosts.length) activity.push(`${es ? 'Hosts con más alertas' : 'Most-alerted hosts'}: ` +
    topHosts.map((r) => `${r.name} (${r.count})`).join(', ') + '.');
  const techs = topCounts(winAlerts, (a) => a.technique || '');
  if (techs.length) activity.push(`MITRE: ` + techs.map((t) => `${t.name} (${t.count})`).join(', ') + '.');
  activity.push(...winAlerts.slice(0, 10).map((a) => alertLine(c, a, s)));
  if (winCases.length) activity.push(...winCases.slice(0, 10).map((x) =>
    `- ${x.createdAt || s.notRecorded} ${caseCite(c, x)} ${clip(x.title, 140)} (${x.status || '?'}, ${x.priority || '?'}, ${es ? 'responsable' : 'owner'} ${x.owner || (es ? 'sin asignar' : 'unassigned')})`));

  const attention: string[] = [];
  if (escalatedOpen.length) {
    attention.push(es
      ? `${escalatedOpen.length} alerta(s) abierta(s) en severidad 7+ esperando decisión humana (Gustavo):`
      : `${escalatedOpen.length} open severity 7+ alert(s) awaiting human decision (Gustavo):`);
    attention.push(...escalatedOpen.slice(0, 10).map((a) => alertLine(c, a, s)));
  } else attention.push(es
    ? 'Ninguna alerta abierta en severidad 7+ en este ámbito.'
    : 'No open severity 7+ alerts in this scope.');
  const unassigned = openCases.filter((x) => !x.owner);
  attention.push(es
    ? `Casos abiertos: ${openCases.length} de ${cases.length} (${unassigned.length} sin responsable).`
    : `Open cases: ${openCases.length} of ${cases.length} (${unassigned.length} with no owner).`);
  attention.push(...openCases.slice(0, 10).map((x) =>
    `- ${caseCite(c, x)} ${clip(x.title, 140)} (${x.status || '?'}, ${x.priority || '?'}${x.slaStatus ? `, SLA ${x.slaStatus}` : ''})`));
  if (stale.length) attention.push(
    `${es ? 'Agentes obsoletos (>24 h sin reporte o nunca)' : 'Stale agents (>24h no report, or never)'}: ` +
    stale.slice(0, 10).map((a) => `${a.name || a.id} ${agentCite(c, a)}`).join(', ') + '.');

  const handled: string[] = [es
    ? `La IA manejó ${aiWin.length} alerta(s) del período en banda 1-6 (triage/supresión con auditoría; siguen almacenadas y buscables).`
    : `The AI handled ${aiWin.length} alert(s) in the window in band 1-6 (triaged/suppressed with audit; still stored and searchable).`,
    ...aiWin.slice(0, 10).map((a) => alertLine(c, a, s))];

  const posture: string[] = [
    es ? `Totales almacenados en el ámbito: ${f.totalAlerts} alerta(s) (${f.openAlerts} abierta(s), ${f.criticalAlerts} de nivel 12+, ${f.severity7Plus} en severidad 7+), ` +
      `${f.agents} agente(s) (${f.staleAgents.length} obsoleto(s)), ${f.openCases} caso(s) abierto(s) de ${f.totalCases}` +
      `${f.events !== null ? `, ${f.events} evento(s) SIEM` : ''}.`
      : `Stored totals in scope: ${f.totalAlerts} alert(s) (${f.openAlerts} open, ${f.criticalAlerts} at level 12+, ${f.severity7Plus} at severity 7+), ` +
      `${f.agents} agent(s) (${f.staleAgents.length} stale), ${f.openCases} open case(s) of ${f.totalCases}` +
      `${f.events !== null ? `, ${f.events} SIEM event(s)` : ''}.`,
    f.compliance
      ? `${es ? 'Último escaneo de cumplimiento' : 'Latest compliance scan'} ${f.compliance.finishedAt}: ${f.compliance.gaps} ${es ? 'brecha(s)' : 'gap(s)'} (${(f.compliance.frameworks || []).join(', ')}).`
      : (es ? 'Cumplimiento: NO EVALUADO — aún no se ha ejecutado ningún escaneo; Oracle no inventa una puntuación.'
        : 'Compliance: NOT ASSESSED -- no scan has run yet; Oracle does not invent a readiness score.'),
  ];

  return finish(kind, title, lang, { from: iso(fromMs), to: iso(toMs) }, empty, [
    { heading: s.activity, lines: activity },
    { heading: s.attention, lines: attention },
    { heading: s.handled, lines: handled },
    { heading: s.posture, lines: posture },
    { heading: s.severity, lines: severityLines(c, escalatedOpen.slice(0, 10), lang, s) },
  ], recommend(c, openAlerts, openCases, agents, lang), c, {
    windowAlerts: winAlerts.length, windowCases: winCases.length,
    windowEvents: winEvents.length,
    windowCritical: winAlerts.filter((a) => Number(a.level) >= 12).length,
    windowSeverity7Plus: winAlerts.filter((a) => (sev(a) || 0) >= 7).length,
    windowAiHandled: aiWin.length,
    openAlerts: openAlerts.length, openSeverity7Plus: escalatedOpen.length,
    openCases: openCases.length, unassignedCases: unassigned.length,
    staleAgents: stale.length, totalAlerts: f.totalAlerts,
    totalCases: f.totalCases, agents: f.agents,
    topRules, topHosts, topTechniques: techs,
  });
}

export function shiftHandover(data: OracleData, hours = 12,
  lang: OracleLang = 'en', now = Date.now()): OracleSummary {
  const h = Math.min(168, Math.max(1, Number(hours) || 12));
  return windowSummary('shift-handover', data, now - h * 3600e3, now, lang);
}

/** Daily briefing for one UTC calendar day (default: today UTC), with a
 *  grounded previous-day delta. A future date is an honest empty day. */
export function dailyBriefing(data: OracleData, date?: string,
  lang: OracleLang = 'en'): OracleSummary {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(date || ''));
  const from = m ? Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]))
    : (() => { const d = new Date(); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()); })();
  return windowSummary('daily-briefing', data, from, from + 86400e3, lang,
    { fromMs: from - 86400e3, toMs: from });
}

/** Entity/host/user/IP risk narrative. Score mirrors the UEBA formula in
 *  server/siem/engine.ts entityAnalytics (alert levels + 5 per failed
 *  event, capped 100; tiers 75/50/25) and is labelled derived, not ML.
 *  Returns null when nothing in scope matches (route answers 404). */
export function summarizeEntity(data: OracleData, query: string,
  typeHint = '', lang: OracleLang = 'en'): OracleSummary | null {
  const s = STR[lang]; const es = lang === 'es';
  const q = String(query || '').trim();
  if (!q) return null;
  const ql = q.toLowerCase();
  const type = /host|agent|endpoint/.test(typeHint.toLowerCase()) ? 'host'
    : /user/.test(typeHint.toLowerCase()) ? 'user'
    : /ip/.test(typeHint.toLowerCase()) ? 'ip' : '';
  const matchAlert = (a: any) => {
    if (type === 'host') return (a.agentName || a.agent || '').toLowerCase() === ql || a.agentId === q;
    if (type === 'user') return (a.user || '').toLowerCase() === ql;
    if (type === 'ip') return (a.srcip || '') === q;
    return (a.agentName || a.agent || '').toLowerCase() === ql || a.agentId === q ||
      (a.user || '').toLowerCase() === ql || (a.srcip || '') === q ||
      (a.indicator || '').toLowerCase() === ql;
  };
  const alerts = (data.alerts || []).filter(matchAlert)
    .sort((a, b) => ts(b) - ts(a));
  const agent = (data.agents || []).find((a) =>
    (a.name || '').toLowerCase() === ql || a.id === q || a.ip === q) || null;
  const events = (data.events || []).filter((e) =>
    (e.host?.name || '').toLowerCase() === ql ||
    (e.user?.name || '').toLowerCase() === ql || e.source_ip === q);
  if (!alerts.length && !agent && !events.length) return null;
  const c = citeCollector();
  const alertIds = new Set(alerts.map((a) => a.id));
  const cases = (data.cases || []).filter((x) =>
    (x.alertIds || []).some((id: string) => alertIds.has(id)) ||
    alerts.some((a) => a.caseId === x.id));
  const failed = events.filter((e) => e.event?.outcome === 'failure');
  const points = alerts.reduce((sum, a) => sum + Math.max(1, Number(a.level) || 0), 0) +
    failed.length * 5;
  const riskScore = Math.min(100, points);
  const tier = riskScore >= 75 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH'
    : riskScore >= 25 ? 'MEDIUM' : 'LOW';
  const times = alerts.map(ts).filter(Boolean);
  const title = `${es ? 'Riesgo de entidad' : 'Entity risk'}: ${q}` +
    `${agent ? ` ${agentCite(c, agent)}` : ''}`;
  const risk: string[] = [
    es ? `Puntuación de riesgo derivada ${riskScore}/100 (${tier}): suma de niveles de alerta (${alerts.reduce((sum, a) => sum + Math.max(1, Number(a.level) || 0), 0)} puntos de ${alerts.length} alerta(s)) + 5 por evento fallido (${failed.length} evento(s) = ${failed.length * 5}), tope 100. Es la fórmula UEBA estadística de la consola, no un modelo ML ni una probabilidad.`
      : `Derived risk score ${riskScore}/100 (${tier}): sum of alert levels (${alerts.reduce((sum, a) => sum + Math.max(1, Number(a.level) || 0), 0)} points from ${alerts.length} alert(s)) + 5 per failed event (${failed.length} event(s) = ${failed.length * 5}), capped at 100. This is the console's statistical UEBA formula, not an ML model or a probability.`,
    es ? `${alerts.length} alerta(s) (${alerts.filter(isOpen).length} abierta(s), ${alerts.filter((a) => Number(a.level) >= 12).length} de nivel 12+, ` +
      `${alerts.filter((a) => (sev(a) || 0) >= 7).length} en severidad 7+, ${alerts.filter((a) => /AI-Triaged|AI-Suppressed/.test(a.status || '')).length} manejada(s) por la IA), ` +
      `${events.length} evento(s) almacenado(s), ${cases.length} caso(s) vinculado(s).`
      : `${alerts.length} alert(s) (${alerts.filter(isOpen).length} open, ${alerts.filter((a) => Number(a.level) >= 12).length} at level 12+, ` +
      `${alerts.filter((a) => (sev(a) || 0) >= 7).length} at severity 7+, ${alerts.filter((a) => /AI-Triaged|AI-Suppressed/.test(a.status || '')).length} AI-handled), ` +
      `${events.length} stored event(s), ${cases.length} linked case(s).`,
    times.length
      ? `${es ? 'Primera alerta' : 'First alert'} ${iso(Math.min(...times))}; ${es ? 'última alerta' : 'latest alert'} ${iso(Math.max(...times))}.`
      : (es ? 'Sin alertas almacenadas para esta entidad.' : 'No stored alerts for this entity.'),
    agent
      ? `${agentCite(c, agent)} ${agent.name || agent.id}: ${agent.os || (es ? 'SO no reportado' : 'OS not reported')}, ` +
        `${agent.ip || (es ? 'sin IP' : 'no IP')}, ${es ? 'estado' : 'status'} ${agent.status || '?'}, ` +
        `${es ? 'última vez' : 'last seen'} ${agent.lastSeen || (es ? 'nunca' : 'never')}.`
      : (es ? 'Ningún agente registrado coincide con esta entidad en el ámbito.'
        : 'No enrolled agent matches this entity in scope.'),
    ...alerts.slice(0, 10).map((a) => alertLine(c, a, s)),
    ...cases.slice(0, 10).map((x) =>
      `- ${caseCite(c, x)} ${clip(x.title, 140)} (${x.status || '?'}, ${x.priority || '?'})`),
  ];
  return finish('entity', title, lang, null, alerts.length === 0 && events.length === 0, [
    { heading: s.risk, lines: risk },
    { heading: s.entities, lines: entityLines(alerts, data.agents || [], lang, s) },
    { heading: s.mitre, lines: mitreLines(alerts, lang) },
    { heading: s.severity, lines: severityLines(c, alerts.slice(0, 10), lang, s) },
  ], recommend(c, alerts, cases, agent ? [agent] : [], lang), c, {
    entity: q, matchedType: type || (agent ? 'host' : 'any'),
    agentId: agent?.id || null, riskScore, riskTier: tier,
    alerts: alerts.length, openAlerts: alerts.filter(isOpen).length,
    criticalAlerts: alerts.filter((a) => Number(a.level) >= 12).length,
    severity7Plus: alerts.filter((a) => (sev(a) || 0) >= 7).length,
    aiHandled: alerts.filter((a) => /AI-Triaged|AI-Suppressed/.test(a.status || '')).length,
    events: events.length, failedEvents: failed.length,
    linkedCases: cases.length,
    maxLevel: alerts.length ? Math.max(...alerts.map((a) => Number(a.level) || 0)) : null,
    maxSeverity: alerts.length ? Math.max(0, ...alerts.map((a) => sev(a) || 0)) || null : null,
    firstAlertAt: times.length ? iso(Math.min(...times)) : null,
    lastAlertAt: times.length ? iso(Math.max(...times)) : null,
    techniques: uniq(alerts.map((a) => a.technique)),
    hosts: uniq(alerts.map((a) => a.agentName || a.agent)),
    users: uniq(alerts.map((a) => a.user)),
    sourceIps: uniq(alerts.map((a) => a.srcip)),
  });
}

/** Extractive answer to an operator query. Intent-matched sections over
 *  stored records; unknown intents get the full status summary plus the
 *  list of things keyless Oracle can answer -- never a fabricated reply.
 *  Structured-summary intents (case/alert/handover/briefing/entity)
 *  return the same grounded pipeline as the /api/oracle/summaries/*
 *  endpoints, in EN or ES. */
export function localOracleAnswer(query: string, data: OracleData,
  lang: OracleLang = 'en'): {
  reply: string; intent: string; facts: ReturnType<typeof oracleFacts>;
  summary?: OracleSummary;
} {
  const q = query.toLowerCase();
  const s = STR[lang]; const es = lang === 'es';
  const f = oracleFacts(data);
  const alerts = [...(data.alerts || [])].sort((a, b) => ts(b) - ts(a));
  const c = citeCollector();
  const sections: string[] = [];
  let intent = 'summary';
  let summary: OracleSummary | undefined;
  const withSummary = (sum: OracleSummary | null, notFound: string) => {
    if (sum) { summary = sum; sections.push(sum.text); }
    else sections.push(notFound);
  };

  const caseIdMatch = /\bCASE-\d+\b/i.exec(query);
  const alertIdMatch = /\balert-[0-9a-f-]{8,}\b/i.exec(query);
  if (caseIdMatch) {
    intent = 'case-summary';
    const rec = (data.cases || []).find((x) =>
      x.id.toLowerCase() === caseIdMatch[0].toLowerCase());
    withSummary(rec ? summarizeCase(data, rec.id, lang) : null, es
      ? `El caso ${caseIdMatch[0]} no está almacenado en este ámbito (puede no existir o pertenecer a otro tenant); Oracle no inventa su contenido.`
      : `Case ${caseIdMatch[0]} is not stored in this scope (it may not exist or may belong to another tenant); Oracle does not invent its contents.`);
  } else if (alertIdMatch) {
    intent = 'alert-summary';
    withSummary(summarizeAlert(data, alertIdMatch[0], lang), es
      ? `La alerta ${alertIdMatch[0]} no está almacenada en este ámbito; Oracle no inventa su contenido.`
      : `Alert ${alertIdMatch[0]} is not stored in this scope; Oracle does not invent its contents.`);
  } else if (/handover|hand-over|shift|entrega de turno|cambio de turno|relevo/.test(q)) {
    intent = 'shift-handover';
    const hours = Number(/(\d{1,3})\s*(h|hour|hora)/.exec(q)?.[1]) || 12;
    withSummary(shiftHandover(data, hours, lang), s.noRecords);
  } else if (/daily briefing|soc briefing|briefing|informe diario|resumen diario|parte diario/.test(q)) {
    intent = 'daily-briefing';
    withSummary(dailyBriefing(data, /\d{4}-\d{2}-\d{2}/.exec(q)?.[0], lang), s.noRecords);
  } else if (/entity risk|host risk|risk (for|of)|riesgo (de|del|para)|entidad/.test(q)) {
    intent = 'entity-risk';
    const namedRaw = /(?:risk (?:for|of)|riesgo (?:de|del|para))\s+(?:host\s+|user\s+|usuario\s+|ip\s+)?["']?([A-Za-z0-9._@-]+)["']?/i.exec(query)?.[1]
      || /(?:host|agent|endpoint|user|usuario|ip|entity|entidad)\s+["']?([A-Za-z0-9._@-]+)["']?/i.exec(query)?.[1];
    const named = namedRaw && !/^(risk|riesgo|for|of|de|del|para|the|el|la)$/i.test(namedRaw)
      ? namedRaw : undefined;
    const target = named || f.topHosts[0]?.name || '';
    withSummary(target ? summarizeEntity(data, target, '', lang) : null, es
      ? 'Ninguna entidad coincide con registros almacenados en este ámbito; Oracle no inventa un perfil de riesgo.'
      : 'No entity matches stored records in this scope; Oracle does not invent a risk profile.');
  } else if (/investigate first|what should i|priority|priorit|investigar primero|qué debo|que debo|prioridad/.test(q)) {
    intent = 'priority';
    const open = alerts.filter(isOpen).sort((a, b) =>
      (sev(b) || 0) - (sev(a) || 0) || (Number(b.level) || 0) - (Number(a.level) || 0) || ts(b) - ts(a));
    sections.push(open.length
      ? (es ? `Investigue primero (ordenado por severidad neuronal, luego nivel, luego recencia; ${open.length} abierta(s)):\n`
        : `Investigate first (ordered by neural severity, then level, then recency; ${open.length} open):\n`) +
        open.slice(0, 10).map((a) => alertLine(c, a, s)).join('\n')
      : (es ? 'No hay alertas abiertas almacenadas; nada que priorizar en este ámbito.'
        : 'No open alerts are stored; there is nothing to prioritize in this scope.'));
    const acts = recommend(c, open, (data.cases || []).filter(isOpen), data.agents || [], lang);
    sections.push(`${s.actions}:\n` + acts.map((a) =>
      `- [${a.priority}] ${a.action} ${a.rationale}${a.citations.length ? ` ${a.citations.join(' ')}` : ''}`).join('\n'));
  } else if (/mitre|technique|técnica|tecnica|tactic|táctica|tactica/.test(q)) {
    intent = 'mitre';
    const techs = topCounts(alerts, (a) => a.technique || '', 10);
    if (!techs.length) sections.push(es
      ? 'Ninguna alerta almacenada registra una técnica MITRE; Oracle no la infiere.'
      : 'No stored alert records a MITRE technique; Oracle does not infer one.');
    else {
      sections.push((es ? 'Técnicas MITRE en las alertas almacenadas (conteos, no análisis de causa raíz):\n'
        : 'MITRE techniques on stored alerts (counts, not root-cause analysis):\n') +
        techs.map((t) => `- ${t.name}: ${t.count} ${es ? 'alerta(s)' : 'alert(s)'}`).join('\n'));
      const top = techs[0];
      sections.push((es ? `Alertas más recientes con ${top.name}:\n` : `Most recent alerts with ${top.name}:\n`) +
        alerts.filter((a) => a.technique === top.name).slice(0, 5)
          .map((a) => alertLine(c, a, s)).join('\n'));
    }
  } else if (/compliance|soc ?2|iso|hipaa|pci|nist|gdpr|cmmc|cis|audit|framework|cumplimiento/.test(q)) {
    intent = 'compliance';
    if (!f.compliance) {
      sections.push(es
        ? 'Cumplimiento: NO EVALUADO — aún no se ha ejecutado ningún escaneo. Ejecute uno (vista de Cumplimiento o POST /api/compliance/scan) para recopilar evidencia real; el Oráculo sin clave no inventa una puntuación.'
        : 'Compliance: NOT ASSESSED -- no compliance scan has run yet. ' +
          'Run a scan (Compliance view or POST /api/compliance/scan) to collect real evidence; ' +
          'keyless Oracle will not invent a readiness score.');
    } else {
      sections.push(es
        ? `Último escaneo de cumplimiento ${f.compliance.finishedAt} para ${(f.compliance.frameworks || []).join(', ')}: ${f.compliance.gaps} brecha(s).`
        : `Latest compliance scan ${f.compliance.finishedAt} for ` +
          `${(f.compliance.frameworks || []).join(', ')}: ${f.compliance.gaps} gap(s).`);
      for (const [fw, x] of Object.entries<any>(f.compliance.summary || {}))
        sections.push(`- ${fw}: ${x.pass} PASS / ${x.fail} FAIL / ${x.notAssessed} NOT ASSESSED, ` +
          `readiness ${x.readinessPercent ?? 'n/a'}%, coverage ${x.coveragePercent}%.`);
      sections.push(es
        ? 'Mapeo cruzado, frescura de evidencia y regresiones: GET /api/compliance/cross-mapping, /api/compliance/freshness, /api/compliance/regressions.'
        : 'Cross-mapping, evidence freshness and regressions: ' +
          'GET /api/compliance/cross-mapping, /api/compliance/freshness, /api/compliance/regressions.');
    }
  } else if (/agent|endpoint|host|offline|stale|device|agente|dispositivo/.test(q)) {
    intent = 'agents';
    const agents = data.agents || [];
    sections.push(agents.length
      ? `${agents.length} ${es ? 'agente(s) registrado(s)' : 'agent(s) enrolled'}:\n` + agents.slice(0, 20).map((a) =>
          `- ${a.name || a.id} ${agentCite(c, a)} (${a.os || (es ? 'SO no reportado' : 'OS not reported')}, ${a.ip || (es ? 'sin IP' : 'no IP')}, ` +
          `${es ? 'estado' : 'status'} ${a.status || (es ? 'desconocido' : 'unknown')}, ${es ? 'última vez' : 'last seen'} ${a.lastSeen || (es ? 'nunca' : 'never')})`).join('\n')
      : (es ? 'No hay agentes registrados. Instale uno desde la vista de Agentes; la evidencia de endpoints no existe hasta entonces.'
        : 'No agents are enrolled. Deploy one from the Agents view; endpoint evidence does not exist until then.'));
    if (f.staleAgents.length)
      sections.push(`${es ? 'Obsoletos (>24 h o nunca reportaron)' : 'Stale (>24h or never reported)'}: ${f.staleAgents.map((a) => a.name).join(', ')}.`);
  } else if (/critical|escalat|severity|urgent|worst|top risk|incident|crític|critic|urgente|incidente|severidad/.test(q)) {
    intent = 'critical';
    const crit = alerts.filter((a) => Number(a.level) >= 12 || (sev(a) || 0) >= 7);
    sections.push(crit.length
      ? `${crit.length} ${es ? 'alerta(s) crítica(s)/escalada(s) (nivel 12+ o severidad 7+)' : 'critical/escalated alert(s) (level 12+ or severity 7+)'}:\n` +
        crit.slice(0, 10).map((a) => alertLine(c, a, s)).join('\n')
      : (es ? 'No hay alertas de nivel 12+ ni severidad 7+ almacenadas. Ese es el registro almacenado, no una garantía de que el entorno esté limpio.'
        : 'No level-12+ or severity-7+ alerts are stored. That is the stored record, not a guarantee the estate is clean.'));
    if (crit.length) sections.push(`${s.severity}:\n` +
      severityLines(c, crit.slice(0, 10), lang, s).join('\n'));
    sections.push(es ? `Casos abiertos: ${f.openCases} de ${f.totalCases}.`
      : `Open cases: ${f.openCases} of ${f.totalCases}.`);
  } else if (/ticket|help ?desk|support request|open a (ticket|request)|tiquete|mesa de ayuda|solicitud de soporte/.test(q)) {
    intent = 'ticketing-redirect';
    sections.push(es
      ? 'Oracle es la IA del sistema Horus (SOC/SIEM, agentes, alertas, casos de seguridad, cumplimiento); no es el sistema de tickets. Los tickets de soporte viven en HorusSupport, integrado con Horus en ambos sentidos: cree y siga el ticket allí. Oracle puede resumir el caso de seguridad de Horus relacionado si me da su ID (CASE-…).'
      : 'Oracle is the AI for the Horus system (SOC/SIEM, agents, alerts, security cases, compliance); it is not the ticketing system. Support tickets live in HorusSupport, integrated with Horus both ways: create and track the ticket there. Oracle can summarize the related Horus security case if you give its ID (CASE-…).');
  } else if (/case|caso/.test(q)) {
    intent = 'cases';
    const cases = [...(data.cases || [])].sort((a, b) => ts(b) - ts(a));
    sections.push(cases.length
      ? cases.slice(0, 10).map((x) =>
          `- ${caseCite(c, x)} ${x.id}: ${x.title || 'case'} (${x.status || 'unknown'}${x.priority ? `, ${x.priority}` : ''})`).join('\n') +
        (es ? '\nPida «resumen del caso CASE-…» para la cronología completa con citas.'
          : '\nAsk "summarize case CASE-…" for the full cited timeline.')
      : (es ? 'No hay casos almacenados.' : 'No cases are stored.'));
  } else if (/neural|model|drift|calibrat|ai\b|triage|suppress|noise|neuronal|modelo/.test(q)) {
    intent = 'neural';
    if (f.neural) {
      sections.push(es
        ? `Motor neuronal: modelo de malware ${f.neural.models.malware || 'sin entrenar'}, modelo de triaje ${f.neural.models.triage || 'sin entrenar'}. ` +
          `Puntuadas ${f.neural.counters?.scored ?? 0}, suprimidas por IA ${f.neural.counters?.suppressed ?? 0}, ` +
          `triadas automáticamente ${f.neural.counters?.autoTriaged ?? 0}, escaladas ${f.neural.counters?.escalated ?? 0}.`
        : `Neural engine: malware model ${f.neural.models.malware || 'not trained'}, ` +
          `triage model ${f.neural.models.triage || 'not trained'}. ` +
          `Scored ${f.neural.counters?.scored ?? 0}, AI-suppressed ${f.neural.counters?.suppressed ?? 0}, ` +
          `auto-triaged ${f.neural.counters?.autoTriaged ?? 0}, escalated ${f.neural.counters?.escalated ?? 0}.`);
      sections.push(`${es ? 'Estado de deriva' : 'Drift status'}: ${Object.entries(f.neural.drift).map(([k, v]) => `${k}=${v}`).join(', ')}. ` +
        (es ? 'Detalle: GET /api/neural/drift, /api/neural/calibration, /api/neural/models.'
          : 'Detail: GET /api/neural/drift, /api/neural/calibration, /api/neural/models.'));
    } else sections.push(es ? 'El estado neuronal no está disponible en este contexto.'
      : 'Neural status is unavailable in this context.');
    sections.push(es
      ? 'Política: severidad 1-6 la maneja la IA autónomamente; 7+ se escala a Gustavo.'
      : 'Policy: severity 1-6 the AI handles autonomously; 7+ escalates to Gustavo.');
  } else if (/hql|query|search|buscar|consulta/.test(q)) {
    intent = 'hql';
    sections.push(es
      ? 'El Oráculo sin clave no puede generar HQL (eso requiere la clave de Gemini). Forma HQL: FROM hsc WHERE <campo> == <valor> SORT <campo> DESC LIMIT <n>. Ejemplo sobre datos almacenados: FROM hsc WHERE event.level >= 12 SORT event.level DESC LIMIT 50. Ejecútelo en Horus Search; los resultados vienen solo de eventos almacenados.'
      : 'Keyless Oracle cannot generate HQL (that needs the Gemini key). ' +
        'HQL shape: FROM hsc WHERE <field> == <value> SORT <field> DESC LIMIT <n>. ' +
        'Example over stored data: FROM hsc WHERE event.level >= 12 SORT event.level DESC LIMIT 50. ' +
        'Run it in Horus Search; results come from stored events only.');
    summarySections();
  } else {
    summarySections();
    if (!/summar|status|overview|what|how|report|brief|happening|going|resumen|estado|informe/.test(q))
      sections.push(es
        ? 'El Oráculo sin clave responde de forma extractiva sobre: estado/resumen, alertas críticas o escaladas, agentes/hosts, casos (incl. «resumen del caso CASE-…»), entrega de turno, informe diario, riesgo de entidad/host, MITRE, cumplimiento, neuronal/deriva y forma HQL. Configure GEMINI_API_KEY para respuestas libres con IA.'
        : 'Keyless Oracle answers extractively about: status/summary, critical or ' +
          'escalated alerts, agents/hosts, cases (incl. "summarize case CASE-…"), shift handover, ' +
          'daily briefing, entity/host risk, MITRE, compliance, neural/drift, and HQL shape. ' +
          'Set GEMINI_API_KEY for free-form AI answers.');
  }

  function summarySections() {
    sections.push(es
      ? `Alertas: ${f.totalAlerts} almacenada(s), ${f.openAlerts} abierta(s), ${f.criticalAlerts} de nivel 12+, ` +
        `${f.severity7Plus} en severidad neuronal 7+ (escaladas a Gustavo), ${f.aiHandled} manejada(s) por la IA (severidad 1-6).`
      : `Alerts: ${f.totalAlerts} stored, ${f.openAlerts} open, ${f.criticalAlerts} at level 12+, ` +
        `${f.severity7Plus} at neural severity 7+ (escalated to Gustavo), ${f.aiHandled} AI-handled (severity 1-6).`);
    sections.push(es
      ? `Agentes: ${f.agents} registrado(s), ${f.staleAgents.length} obsoleto(s) (sin reporte en 24 h o nunca). ` +
        `Casos: ${f.openCases} abierto(s) de ${f.totalCases}.` +
        (f.events !== null ? ` Eventos SIEM almacenados: ${f.events}.` : '')
      : `Agents: ${f.agents} enrolled, ${f.staleAgents.length} stale (no report in 24h or never). ` +
        `Cases: ${f.openCases} open of ${f.totalCases}.` +
        (f.events !== null ? ` Stored SIEM events: ${f.events}.` : ''));
    if (f.topRules.length)
      sections.push(`${es ? 'Reglas principales' : 'Top alert rules'}: ` +
        f.topRules.map((r) => `${r.name} (${r.count})`).join(', ') + '.');
    if (f.topHosts.length)
      sections.push(`${es ? 'Hosts con más alertas' : 'Most-alerted hosts'}: ` +
        f.topHosts.map((r) => `${r.name} (${r.count})`).join(', ') + '.');
    if (f.topTechniques.length)
      sections.push(`MITRE: ` + f.topTechniques.map((r) => `${r.name} (${r.count})`).join(', ') + '.');
    const recent = alerts.slice(0, 5);
    sections.push(recent.length
      ? `${es ? 'Alertas más recientes' : 'Most recent alerts'}:\n` +
        recent.map((a) => alertLine(c, a, s)).join('\n')
      : (es ? 'Aún no hay alertas almacenadas. Ingiera eventos o instale un agente; no se está ocultando nada.'
        : 'No alerts are stored yet. Ingest events or deploy an agent; nothing is being hidden.'));
  }

  return { reply: [s.header, ...sections].join('\n'), intent, facts: f, summary };
}
