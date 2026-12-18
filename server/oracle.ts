// Keyless Horus Oracle: deterministic extractive summarization over the
// console's own stored data. When GEMINI_API_KEY is set, Gemini answers
// (grounded on the same facts); without a key -- or when the Gemini call
// fails -- Oracle still answers from real records and says exactly that.
// It never invents hosts, scores, actions, or analysis: every number and
// name below comes from a stored record passed in by server.ts.

export interface OracleData {
  alerts: any[];
  agents: any[];
  cases: any[];
  events?: any[];
  compliance?: any | null; // getComplianceState() shape
  neural?: any | null;     // neuralStatus() shape
}

const ts = (r: any) => Date.parse(r?.createdAt || r?.timestamp || r?.lastSeen || '') || 0;
const topCounts = (items: any[], key: (x: any) => string, n = 5) => {
  const counts = new Map<string, number>();
  for (const item of items) {
    const k = key(item);
    if (k) counts.set(k, (counts.get(k) || 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, n)
    .map(([name, count]) => ({ name, count }));
};
const line = (a: any) =>
  `- [level ${a.level ?? '?'}${a.neural?.severity ? `, severity ${a.neural.severity}/10` : ''}] ` +
  `${a.rule || a.title || 'alert'} on ${a.agentName || a.agent || 'unknown host'}` +
  `${a.status ? ` (${a.status})` : ''}${a.description ? `: ${String(a.description).slice(0, 160)}` : ''}`;

export function oracleFacts(data: OracleData) {
  const alerts = data.alerts || [];
  const agents = data.agents || [];
  const cases = data.cases || [];
  const now = Date.now();
  const open = alerts.filter((a) => !/closed|resolved/i.test(a.status || ''));
  const escalated = alerts.filter((a) => Number(a.neural?.severity) >= 7);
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
    openCases: cases.filter((c) => !/closed|resolved/i.test(c.status || '')).length,
    totalCases: cases.length,
    events: data.events?.length ?? null,
    topRules: topCounts(alerts, (a) => a.rule || ''),
    topHosts: topCounts(alerts, (a) => a.agentName || a.agent || ''),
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

/** Extractive answer to an operator query. Intent-matched sections over
 *  stored records; unknown intents get the full status summary plus the
 *  list of things keyless Oracle can answer -- never a fabricated reply. */
export function localOracleAnswer(query: string, data: OracleData): {
  reply: string; intent: string; facts: ReturnType<typeof oracleFacts>;
} {
  const q = query.toLowerCase();
  const f = oracleFacts(data);
  const alerts = [...(data.alerts || [])].sort((a, b) => ts(b) - ts(a));
  const header = 'Keyless Oracle (extractive summary of stored console data; ' +
    'no Gemini key configured, no LLM analysis generated):';
  const sections: string[] = [];
  let intent = 'summary';

  const summary = () => {
    sections.push(
      `Alerts: ${f.totalAlerts} stored, ${f.openAlerts} open, ${f.criticalAlerts} at level 12+, ` +
      `${f.severity7Plus} at neural severity 7+ (escalated to Gustavo), ${f.aiHandled} AI-handled (severity 1-6).`);
    sections.push(`Agents: ${f.agents} enrolled, ${f.staleAgents.length} stale (no report in 24h or never). ` +
      `Cases: ${f.openCases} open of ${f.totalCases}.` +
      (f.events !== null ? ` Stored SIEM events: ${f.events}.` : ''));
    if (f.topRules.length)
      sections.push('Top alert rules: ' + f.topRules.map((r) => `${r.name} (${r.count})`).join(', ') + '.');
    if (f.topHosts.length)
      sections.push('Most-alerted hosts: ' + f.topHosts.map((r) => `${r.name} (${r.count})`).join(', ') + '.');
    const recent = alerts.slice(0, 5);
    sections.push(recent.length
      ? 'Most recent alerts:\n' + recent.map(line).join('\n')
      : 'No alerts are stored yet. Ingest events or deploy an agent; nothing is being hidden.');
  };

  if (/compliance|soc ?2|iso|hipaa|pci|nist|gdpr|cmmc|cis|audit|framework/.test(q)) {
    intent = 'compliance';
    if (!f.compliance) {
      sections.push('Compliance: NOT ASSESSED -- no compliance scan has run yet. ' +
        'Run a scan (Compliance view or POST /api/compliance/scan) to collect real evidence; ' +
        'keyless Oracle will not invent a readiness score.');
    } else {
      sections.push(`Latest compliance scan ${f.compliance.finishedAt} for ` +
        `${f.compliance.frameworks.join(', ')}: ${f.compliance.gaps} gap(s).`);
      for (const [fw, s] of Object.entries<any>(f.compliance.summary || {}))
        sections.push(`- ${fw}: ${s.pass} PASS / ${s.fail} FAIL / ${s.notAssessed} NOT ASSESSED, ` +
          `readiness ${s.readinessPercent ?? 'n/a'}%, coverage ${s.coveragePercent}%.`);
      sections.push('Cross-mapping, evidence freshness and regressions: ' +
        'GET /api/compliance/cross-mapping, /api/compliance/freshness, /api/compliance/regressions.');
    }
  } else if (/agent|endpoint|host|offline|stale|device/.test(q)) {
    intent = 'agents';
    const agents = data.agents || [];
    sections.push(agents.length
      ? `${agents.length} agent(s) enrolled:\n` + agents.slice(0, 20).map((a) =>
          `- ${a.name || a.id} (${a.os || 'OS not reported'}, ${a.ip || 'no IP'}, ` +
          `status ${a.status || 'unknown'}, last seen ${a.lastSeen || 'never'})`).join('\n')
      : 'No agents are enrolled. Deploy one from the Agents view; endpoint evidence does not exist until then.');
    if (f.staleAgents.length)
      sections.push(`Stale (>24h or never reported): ${f.staleAgents.map((a) => a.name).join(', ')}.`);
  } else if (/critical|escalat|severity|urgent|worst|top risk|incident/.test(q)) {
    intent = 'critical';
    const crit = alerts.filter((a) => Number(a.level) >= 12 || Number(a.neural?.severity) >= 7);
    sections.push(crit.length
      ? `${crit.length} critical/escalated alert(s) (level 12+ or severity 7+):\n` +
        crit.slice(0, 10).map(line).join('\n')
      : 'No level-12+ or severity-7+ alerts are stored. That is the stored record, not a guarantee the estate is clean.');
    sections.push(`Open cases: ${f.openCases} of ${f.totalCases}.`);
  } else if (/case|ticket/.test(q)) {
    intent = 'cases';
    const cases = [...(data.cases || [])].sort((a, b) => ts(b) - ts(a));
    sections.push(cases.length
      ? cases.slice(0, 10).map((c) =>
          `- ${c.id}: ${c.title || 'case'} (${c.status || 'unknown'}${c.priority ? `, ${c.priority}` : ''})`).join('\n')
      : 'No cases are stored.');
  } else if (/neural|model|drift|calibrat|ai\b|triage|suppress|noise/.test(q)) {
    intent = 'neural';
    if (f.neural) {
      sections.push(`Neural engine: malware model ${f.neural.models.malware || 'not trained'}, ` +
        `triage model ${f.neural.models.triage || 'not trained'}. ` +
        `Scored ${f.neural.counters?.scored ?? 0}, AI-suppressed ${f.neural.counters?.suppressed ?? 0}, ` +
        `auto-triaged ${f.neural.counters?.autoTriaged ?? 0}, escalated ${f.neural.counters?.escalated ?? 0}.`);
      sections.push(`Drift status: ${Object.entries(f.neural.drift).map(([k, v]) => `${k}=${v}`).join(', ')}. ` +
        'Detail: GET /api/neural/drift, /api/neural/calibration, /api/neural/models.');
    } else sections.push('Neural status is unavailable in this context.');
    sections.push('Policy: severity 1-6 the AI handles autonomously; 7+ escalates to Gustavo.');
  } else if (/hql|query|search/.test(q)) {
    intent = 'hql';
    sections.push('Keyless Oracle cannot generate HQL (that needs the Gemini key). ' +
      'HQL shape: FROM hsc WHERE <field> == <value> SORT <field> DESC LIMIT <n>. ' +
      'Example over stored data: FROM hsc WHERE event.level >= 12 SORT event.level DESC LIMIT 50. ' +
      'Run it in Horus Search; results come from stored events only.');
    summary();
  } else {
    summary();
    if (!/summar|status|overview|what|how|report|brief|happening|going/.test(q))
      sections.push('Keyless Oracle answers extractively about: status/summary, critical or ' +
        'escalated alerts, agents/hosts, cases, compliance, neural/drift, and HQL shape. ' +
        'Set GEMINI_API_KEY for free-form AI answers.');
  }
  return { reply: [header, ...sections].join('\n'), intent, facts: f };
}
