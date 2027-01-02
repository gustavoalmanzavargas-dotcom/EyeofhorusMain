// Approved additions, part 2: phishing simulation + training, shadow-IT /
// asset discovery, monthly client value report, cyber-insurance readiness.
// Same honesty rules as part 1: real data or explicit not-configured /
// not-assessed; the phishing landing page never harvests credentials.
import crypto from 'crypto';
import net from 'net';
import { sendEmail } from './siem/alerting';
import { renderReportPdf, normalizeAccentHex, BRANDING_ACCENT_HEX, type ReportBranding } from './reportPdf';
import { getComplianceState } from './compliance';
import { publicBaseUrl } from './proxy';
import { csvCell } from './security';
import {
  store, getCtx, pushAlert, uid, nowIso, cleanStr, cleanStrArray, esc, requireOperator,
  recInstance, inScopeAdd, scopedAdd, createInstanceAdd,
} from './additionsShared';

function smtpCfg(to: string, subject: string, body: string, attachments?: any[]) {
  const { integrationsConfig } = getCtx().getConfig();
  const email = integrationsConfig?.email || {};
  return { ...email, to, subject, body, ...(attachments?.length ? { attachments } : {}) };
}

// ---------------------------------------------------------------------------
// Phishing simulation + training
// ---------------------------------------------------------------------------
function campaignStats(c: any) {
  const t = c.targets || [];
  const count = (k: string) => t.filter((x: any) => x[k]).length;
  return {
    targets: t.length, sent: count('sentAt'), opened: count('openedAt'),
    clicked: count('clickedAt'), reported: count('reportedAt'),
    clickRate: t.length ? Math.round((count('clickedAt') / t.length) * 100) : null,
    reportRate: t.length ? Math.round((count('reportedAt') / t.length) * 100) : null,
  };
}
async function findTarget(token: string) {
  const s = await store.load();
  for (const c of s.phishing.campaigns) {
    const t = (c.targets || []).find((x: any) => x.token === token);
    if (t) return { campaign: c, target: t };
  }
  return null;
}

function registerPhishing(app: any) {
  app.get('/api/additions/phishing/status', async (req: any, res: any) => {
    const s = await store.load();
    const { integrationsConfig } = getCtx().getConfig();
    res.json({
      templates: scopedAdd(req, s.phishing.templates), training: scopedAdd(req, s.phishing.training),
      campaigns: scopedAdd(req, s.phishing.campaigns).map((c) => ({ ...c, stats: campaignStats(c) })),
      completions: scopedAdd(req, s.phishing.completions).slice(0, 200),
      smtpConfigured: !!(integrationsConfig?.email?.host || process.env.SMTP_HOST),
      limits: 'Sending uses the configured SMTP integration; without it campaigns stay unsent and say so. Open tracking depends on the mail client loading the pixel (many block it) -- clicks/reports are the reliable signals. The landing page is educational and collects no credentials.',
    });
  });
  app.post('/api/additions/phishing/templates', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const name = cleanStr(req.body?.name, 160), subject = cleanStr(req.body?.subject, 300);
    const body = cleanStr(req.body?.body, 20000);
    if (!name || !subject || !body) return res.status(400).json({ error: 'name, subject, body are required. Use {{link}} for the tracked link and {{name}} for the recipient name.' });
    const tpl = { id: uid('ptpl'), instanceId: createInstanceAdd(req, req.body?.instanceId), name, subject, body, createdAt: nowIso(), createdBy: req.auth?.email || '' };
    await store.mutate((s) => { s.phishing.templates.unshift(tpl); });
    res.status(201).json(tpl);
  });
  app.post('/api/additions/phishing/training', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const title = cleanStr(req.body?.title, 200), content = cleanStr(req.body?.content, 50000);
    if (!title || !content) return res.status(400).json({ error: 'title and content are required' });
    const mod = { id: uid('train'), instanceId: createInstanceAdd(req, req.body?.instanceId), title, content, createdAt: nowIso(), createdBy: req.auth?.email || '' };
    await store.mutate((s) => { s.phishing.training.unshift(mod); });
    res.status(201).json(mod);
  });
  app.post('/api/additions/phishing/training/:id/complete', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const s = await store.load();
    const mod = s.phishing.training.find((m) => m.id === req.params.id && inScopeAdd(req, m));
    if (!mod) return res.status(404).json({ error: 'Training module not found' });
    const email = cleanStr(req.body?.email, 200);
    if (!email) return res.status(400).json({ error: 'email is required' });
    const rec = { id: uid('tcomp'), instanceId: recInstance(mod), moduleId: mod.id, moduleTitle: mod.title, email, completedAt: nowIso(), recordedBy: req.auth?.email || '' };
    await store.mutate((st) => { st.phishing.completions.unshift(rec); });
    res.status(201).json(rec);
  });
  app.post('/api/additions/phishing/campaigns', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const s = await store.load();
    const tpl = s.phishing.templates.find((t) => t.id === req.body?.templateId && inScopeAdd(req, t));
    if (!tpl) return res.status(404).json({ error: 'Template not found' });
    const rawTargets = Array.isArray(req.body?.targets) ? req.body.targets : [];
    const targets = rawTargets.slice(0, 500).map((t: any) => ({
      email: cleanStr(typeof t === 'string' ? t : t?.email, 200),
      name: cleanStr(typeof t === 'string' ? '' : t?.name, 120),
      token: crypto.randomBytes(18).toString('base64url'),
      sentAt: null, openedAt: null, clickedAt: null, reportedAt: null, sendError: null,
    })).filter((t: any) => /.+@.+\..+/.test(t.email));
    if (!targets.length) return res.status(400).json({ error: 'targets[] with valid emails is required' });
    const campaign = {
      id: uid('phish'), instanceId: recInstance(tpl),
      name: cleanStr(req.body?.name, 160) || tpl.name,
      templateId: tpl.id, client: cleanStr(req.body?.client, 160),
      baseUrl: cleanStr(req.body?.baseUrl, 300).replace(/\/$/, ''),
      status: 'draft', targets, createdAt: nowIso(), createdBy: req.auth?.email || '',
      launchedAt: null as string | null,
    };
    await store.mutate((st) => { st.phishing.campaigns.unshift(campaign); });
    res.status(201).json({ ...campaign, stats: campaignStats(campaign) });
  });
  app.post('/api/additions/phishing/campaigns/:id/launch', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const s = await store.load();
    const campaign = s.phishing.campaigns.find((c) => c.id === req.params.id && inScopeAdd(req, c));
    if (!campaign) return res.status(404).json({ error: 'Campaign not found' });
    const tpl = s.phishing.templates.find((t) => t.id === campaign.templateId);
    if (!tpl) return res.status(404).json({ error: 'Campaign template no longer exists' });
    const baseUrl = cleanStr(req.body?.baseUrl, 300).replace(/\/$/, '') || campaign.baseUrl ||
      publicBaseUrl(req);
    let sent = 0, failed = 0, notConfigured = false;
    for (const t of campaign.targets) {
      if (t.sentAt) continue;
      const link = `${baseUrl}/api/phishing/track/${t.token}/click`;
      const pixel = `${baseUrl}/api/phishing/track/${t.token}/open.gif`;
      const body = tpl.body.replaceAll('{{link}}', link).replaceAll('{{name}}', t.name || t.email) +
        `\n\n[Cyverax Horus Shield security-awareness simulation. Report suspicious mail: ${baseUrl}/api/phishing/track/${t.token}/report]`;
      const r = await sendEmail(smtpCfg(t.email, tpl.subject, body), { level: 0, rule: tpl.subject });
      if (r.ok) { t.sentAt = nowIso(); t.sendError = null; sent++; }
      else { t.sendError = r.error || 'send failed'; failed++; if (!r.configured) notConfigured = true; }
      void pixel; // pixel URL is for HTML templates; plain-text SMTP body carries link+report
    }
    await store.mutate((st) => {
      const c = st.phishing.campaigns.find((x) => x.id === campaign.id);
      if (c) {
        c.targets = campaign.targets;
        c.launchedAt = nowIso();
        c.status = notConfigured && sent === 0 ? 'not-sent (SMTP not configured)'
          : failed === 0 ? 'sent' : sent > 0 ? 'partially sent' : 'send failed';
      }
    });
    const updated = (await store.load()).phishing.campaigns.find((c) => c.id === campaign.id);
    res.status(notConfigured && sent === 0 ? 501 : 200).json({
      success: sent > 0, sent, failed, configured: !notConfigured,
      ...(notConfigured && sent === 0 ? { error: 'SMTP is not configured (Integrations > Email); campaign was NOT sent.' } : {}),
      campaign: { ...updated, stats: campaignStats(updated) },
    });
  });
  app.get('/api/additions/phishing/campaigns/:id/results', async (req: any, res: any) => {
    const s = await store.load();
    const c = s.phishing.campaigns.find((x) => x.id === req.params.id && inScopeAdd(req, x));
    if (!c) return res.status(404).json({ error: 'Campaign not found' });
    res.json({ campaign: { ...c, stats: campaignStats(c) } });
  });

  // Public tracking (token-authenticated; exempted in server.ts).
  app.get('/api/phishing/track/:token/open.gif', async (req: any, res: any) => {
    const hit = await findTarget(req.params.token);
    if (hit && !hit.target.openedAt)
      await store.mutate((s) => {
        const t = s.phishing.campaigns.find((c) => c.id === hit.campaign.id)
          ?.targets.find((x: any) => x.token === req.params.token);
        if (t) t.openedAt = nowIso();
      });
    const gif = Buffer.from('R0lGODlhAQABAAAAACw=', 'base64');
    res.setHeader('Content-Type', 'image/gif'); res.setHeader('Cache-Control', 'no-store');
    res.send(gif);
  });
  app.get('/api/phishing/track/:token/click', async (req: any, res: any) => {
    const hit = await findTarget(req.params.token);
    if (!hit) return res.status(404).send('Link not found.');
    await store.mutate((s) => {
      const t = s.phishing.campaigns.find((c) => c.id === hit.campaign.id)
        ?.targets.find((x: any) => x.token === req.params.token);
      if (t && !t.clickedAt) t.clickedAt = nowIso();
    });
    // Phase 9B: exception-checked on the clicking user (+ their mail
    // domain and the observed click source IP); the campaign click
    // record above remains as evidence when suppressed.
    pushAlert({
      instanceId: recInstance(hit.campaign), tactic: 'Phishing Simulation',
      description: `Phishing simulation "${hit.campaign.name}": ${hit.target.email} clicked the simulated link. Assign training; no credentials were collected.`,
      level: 8, ruleId: '90800', rule: 'Phishing Simulation Click',
      user: hit.target.email,
      domain: String(hit.target.email).split('@')[1] || '',
      srcip: String(req.ip || '').replace(/^::ffff:/, ''),
      exceptionContext: { source: 'phishing', user: hit.target.email,
        domain: String(hit.target.email).split('@')[1] || '',
        sourceIp: String(req.ip || '').replace(/^::ffff:/, '') },
    });
    getCtx().saveState();
    const s = await store.load();
    const training = s.phishing.training.find((t) => recInstance(t) === recInstance(hit.campaign));
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(`<!doctype html><html><head><title>Security awareness</title></head>
<body style="font-family:system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 16px">
<h1>This was a phishing simulation</h1>
<p>The link you clicked was part of an authorized Cyverax Horus Shield security-awareness
exercise${hit.campaign.client ? ` for ${esc(hit.campaign.client)}` : ''}. No credentials
were collected and nothing was installed.</p>
<p><strong>What to look for next time:</strong> unexpected urgency, sender address
mismatches, links that do not match the claimed destination, and requests to
sign in or pay outside normal process. When in doubt, report it instead of clicking.</p>
${training ? `<h2>Training: ${esc(training.title)}</h2><div>${esc(training.content).replace(/\n/g, '<br>')}</div>` : '<p>Your administrator can assign a training module from the Cyverax Horus Shield console.</p>'}
</body></html>`);
  });
  app.all('/api/phishing/track/:token/report', async (req: any, res: any) => {
    const hit = await findTarget(req.params.token);
    if (!hit) return res.status(404).json({ error: 'Link not found' });
    await store.mutate((s) => {
      const t = s.phishing.campaigns.find((c) => c.id === hit.campaign.id)
        ?.targets.find((x: any) => x.token === req.params.token);
      if (t && !t.reportedAt) t.reportedAt = nowIso();
    });
    res.json({ success: true, message: 'Thanks — reported. This was an authorized simulation; reporting is exactly the right action.' });
  });
}

// ---------------------------------------------------------------------------
// Shadow-IT / asset discovery
// ---------------------------------------------------------------------------
function expandTargets(targets: string[]): string[] {
  const out: string[] = [];
  for (const t of targets) {
    const cidr = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(t.trim());
    if (cidr) {
      const bits = Number(cidr[2]);
      if (bits < 24 || bits > 32) throw new Error(`CIDR /${bits} refused: scan scope is capped at /24 (256 hosts) per target`);
      const base = cidr[1].split('.').map(Number);
      const count = 2 ** (32 - bits);
      const start = ((base[0] << 24) | (base[1] << 16) | (base[2] << 8) | base[3]) >>> 0;
      const mask = bits === 32 ? 0xffffffff : (0xffffffff << (32 - bits)) >>> 0;
      const net0 = (start & mask) >>> 0;
      for (let i = 0; i < count; i++) {
        const ip = (net0 + i) >>> 0;
        out.push([ip >>> 24, (ip >>> 16) & 255, (ip >>> 8) & 255, ip & 255].join('.'));
      }
    } else if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(t.trim()) || /^[a-z0-9.-]+$/i.test(t.trim())) {
      out.push(t.trim());
    } else throw new Error(`Invalid target: ${t}`);
    if (out.length > 512) throw new Error('Scan scope capped at 512 hosts');
  }
  return [...new Set(out)];
}
function tcpProbe(host: string, port: number, timeoutMs = 800): Promise<boolean> {
  return new Promise((resolve) => {
    const sock = net.connect({ host, port });
    const done = (v: boolean) => { try { sock.destroy(); } catch { /* noop */ } resolve(v); };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => done(true));
    sock.once('timeout', () => done(false));
    sock.once('error', () => done(false));
  });
}
const SAAS_CATALOG: [RegExp, string][] = [
  [/dropbox\.com$/, 'Dropbox'], [/box\.com$/, 'Box'], [/drive\.google\.com$/, 'Google Drive'],
  [/onedrive\.live\.com$/, 'OneDrive'], [/slack\.com$/, 'Slack'], [/zoom\.us$/, 'Zoom'],
  [/notion\.so$/, 'Notion'], [/trello\.com$/, 'Trello'], [/asana\.com$/, 'Asana'],
  [/salesforce\.com$/, 'Salesforce'], [/hubspot\.com$/, 'HubSpot'], [/github\.com$/, 'GitHub'],
  [/gitlab\.com$/, 'GitLab'], [/chatgpt\.com$|openai\.com$/, 'OpenAI/ChatGPT'],
  [/wetransfer\.com$/, 'WeTransfer'], [/sendgrid\.net$/, 'SendGrid'], [/mailchimp\.com$/, 'Mailchimp'],
  [/docusign\.(com|net)$/, 'DocuSign'], [/zoominfo\.com$/, 'ZoomInfo'], [/canva\.com$/, 'Canva'],
];

function registerShadow(app: any) {
  app.get('/api/additions/shadow/status', async (req: any, res: any) => {
    const s = await store.load();
    res.json({
      scans: scopedAdd(req, s.shadow.scans).slice(0, 50),
      assets: scopedAdd(req, s.shadow.assets).slice(0, 500),
      saas: scopedAdd(req, s.shadow.saas).slice(0, 200),
      limits: 'TCP connect scan from the Cyverax Horus Shield server only, authorized scope required, capped at 512 hosts / 32 ports. It finds hosts reachable from the server -- it is not a full internal-network sweep unless the server sits on that network (or an agent-side scan is added). SaaS discovery needs DNS/proxy logs you supply.',
    });
  });
  app.post('/api/additions/shadow/scan', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    if (req.body?.authorized !== true)
      return res.status(400).json({ error: 'authorized:true is required -- only scan networks you own or are authorized to test.' });
    let hosts: string[];
    try { hosts = expandTargets(cleanStrArray(req.body?.targets, 50, 100)); }
    catch (e: any) { return res.status(400).json({ error: e.message }); }
    if (!hosts.length) return res.status(400).json({ error: 'targets[] (IPs, hostnames, or /24+ CIDRs) is required' });
    const ports = (Array.isArray(req.body?.ports) ? req.body.ports : [22, 80, 443, 445, 3389, 8080])
      .map(Number).filter((p: number) => p > 0 && p < 65536).slice(0, 32);
    const scan: any = {
      id: uid('shadow'), instanceId: createInstanceAdd(req, req.body?.instanceId),
      targets: cleanStrArray(req.body.targets, 50, 100), hostsScanned: hosts.length, ports,
      authorizedBy: req.auth?.email || '', startedAt: nowIso(), status: 'running',
    };
    const agents = getCtx().getAgents().filter((a) => recInstance(a) === scan.instanceId);
    const managedIps = new Set(agents.map((a) => a.ip).filter(Boolean));
    const found: any[] = [];
    const queue = [...hosts];
    const workers = Array.from({ length: 32 }, async () => {
      while (queue.length) {
        const host = queue.shift() as string;
        const open: number[] = [];
        for (const port of ports) if (await tcpProbe(host, port)) open.push(port);
        if (open.length) found.push({
          id: uid('asset'), instanceId: scan.instanceId, ip: host, openPorts: open,
          managed: managedIps.has(host),
          agentName: agents.find((a) => a.ip === host)?.name || '',
          firstSeenAt: nowIso(), lastSeenAt: nowIso(), scanId: scan.id,
        });
      }
    });
    await Promise.all(workers);
    Object.assign(scan, {
      status: 'completed', finishedAt: nowIso(), assetsFound: found.length,
      unmanaged: found.filter((f) => !f.managed).length,
    });
    await store.mutate((s) => {
      s.shadow.scans.unshift(scan);
      for (const f of found) {
        const existing = s.shadow.assets.find((a) => a.ip === f.ip && recInstance(a) === scan.instanceId);
        if (existing) Object.assign(existing, { openPorts: f.openPorts, managed: f.managed, lastSeenAt: nowIso(), scanId: scan.id });
        else s.shadow.assets.unshift(f);
      }
    });
    const unmanaged = found.filter((f) => !f.managed);
    // Phase 9B: checked per unmanaged asset (its IP, host only when a
    // managed agent name is actually known) so an exception for one
    // asset silences only that asset; the rest still alert together.
    // Scan/asset records above remain as evidence either way.
    const alertable = unmanaged.filter((u) => !getCtx().exceptionSuppressesAlert?.({
      instanceId: scan.instanceId, tactic: 'Shadow IT Discovery',
      description: `Shadow-IT unmanaged asset ${u.ip} with open ports ${u.openPorts.join(',')}`,
      level: 10, ruleId: '90900', rule: 'Unmanaged Assets Discovered',
      exceptionContext: { source: 'shadow-it', sourceIp: u.ip,
        host: u.agentName || '' },
    }));
    const suppressedAssets = unmanaged.length - alertable.length;
    if (alertable.length) {
      pushAlert({
        instanceId: scan.instanceId, tactic: 'Shadow IT Discovery',
        description: `Shadow-IT scan found ${alertable.length} unmanaged asset(s) with open ports: ${alertable.map((u) => `${u.ip} (${u.openPorts.join(',')})`).join('; ').slice(0, 800)}`,
        level: 10, ruleId: '90900', rule: 'Unmanaged Assets Discovered',
        // Already checked per asset above; do not count the aggregate.
        exceptionChecked: true,
      });
      getCtx().saveState();
    } else if (suppressedAssets) getCtx().saveState();
    res.json({ success: true, scan, assets: found,
      alertSuppressedAssets: suppressedAssets });
  });
  app.post('/api/additions/shadow/saas-logs', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const lines: string[] = Array.isArray(req.body?.lines) ? req.body.lines.map(String)
      : cleanStr(req.body?.text, 200000).split(/\r?\n/);
    const allowlist = cleanStrArray(req.body?.allowlist, 200, 200).map((d) => d.toLowerCase());
    const counts = new Map<string, { domain: string; service: string; count: number }>();
    for (const line of lines.slice(0, 20000)) {
      const m = /([a-z0-9-]+\.)+[a-z]{2,}/i.exec(line);
      if (!m) continue;
      const domain = m[0].toLowerCase();
      const hit = SAAS_CATALOG.find(([re]) => re.test(domain));
      if (!hit) continue;
      const cur = counts.get(domain) || { domain, service: hit[1], count: 0 };
      cur.count++; counts.set(domain, cur);
    }
    const saasInstance = createInstanceAdd(req, req.body?.instanceId);
    const discovered = [...counts.values()].map((d) => ({
      id: uid('saas'), instanceId: saasInstance, ...d, sanctioned: allowlist.some((a) => d.domain === a || d.domain.endsWith(`.${a}`)),
      discoveredAt: nowIso(),
    }));
    await store.mutate((s) => {
      for (const d of discovered) {
        const existing = s.shadow.saas.find((x) => x.domain === d.domain && recInstance(x) === saasInstance);
        if (existing) Object.assign(existing, { count: existing.count + d.count, sanctioned: d.sanctioned, discoveredAt: d.discoveredAt });
        else s.shadow.saas.unshift(d);
      }
    });
    res.json({
      success: true, linesParsed: Math.min(lines.length, 20000), discovered,
      unsanctioned: discovered.filter((d) => !d.sanctioned),
      note: discovered.length ? '' : 'No known SaaS domains found in the supplied logs.',
    });
  });
}

// ---------------------------------------------------------------------------
// Client value report (real data only) + scheduled reporting (Phase 10B
// reporting depth: real PDF, per-client branding, data-completeness
// honesty, delivery retry/history).
// ---------------------------------------------------------------------------

/** Console branding (systemConfig.branding) is the default report brand;
 *  a schedule or a single generate request may override it per client.
 *  The resolved branding is snapshotted onto the report record, so
 *  re-downloading an old report never silently rebrands it. */
function resolveReportBranding(override: any, source: string): ReportBranding {
  const consoleBranding = getCtx().getConfig().systemConfig?.branding || {};
  const o = override && typeof override === 'object' ? override : {};
  const orgName = cleanStr(o.orgName ?? o.brandName, 80) || cleanStr(consoleBranding.orgName, 80);
  const accentHex = normalizeAccentHex(o.accent ?? o.primaryColor)
    || normalizeAccentHex(consoleBranding.primaryColor) || BRANDING_ACCENT_HEX.indigo;
  const hidePoweredBy = o.hidePoweredBy !== undefined
    ? o.hidePoweredBy === true : consoleBranding.hidePoweredBy === true;
  const overridden = !!(cleanStr(o.orgName ?? o.brandName, 80)
    || normalizeAccentHex(o.accent ?? o.primaryColor) || o.hidePoweredBy !== undefined);
  return {
    orgName, accentHex, hidePoweredBy,
    source: overridden ? source : (orgName || consoleBranding.primaryColor ? 'console' : 'default'),
  };
}
/** Branding fields persisted on a schedule (validated, may be empty). */
function scheduleBrandingFields(body: any, base: any = {}) {
  const src = body?.branding && typeof body.branding === 'object' ? body.branding : body;
  const pick = (k: string, alt: string) => src?.[k] ?? src?.[alt] ?? base[k] ?? base[alt];
  const accent = normalizeAccentHex(src?.brandAccent ?? src?.accent ?? src?.primaryColor ?? base.brandAccent);
  return {
    brandName: cleanStr(pick('brandName', 'orgName'), 80),
    brandAccent: accent || '',
    brandHidePoweredBy: (src?.hidePoweredBy ?? src?.brandHidePoweredBy ?? base.brandHidePoweredBy) === true,
  };
}
const brandingOverrideOf = (sched: any) => ({
  orgName: sched?.brandName || '', accent: sched?.brandAccent || '',
  hidePoweredBy: sched?.brandHidePoweredBy === true ? true : undefined,
});

export async function generateReport(opts: {
  client?: string; instanceId?: string; periodDays?: number; generatedBy?: string;
  branding?: any; brandingSource?: string;
}) {
  const ctx = getCtx();
  const days = Math.min(Math.max(Number(opts.periodDays || 30), 1), 366);
  const nowMs = Date.now();
  const since = nowMs - days * 86400000;
  const inPeriod = (iso: string) => !!iso && Date.parse(iso) >= since && Date.parse(iso) <= nowMs + 60000;
  const inst = opts.instanceId || 'default';
  const branding = resolveReportBranding(opts.branding, opts.brandingSource || 'request');
  const agents = ctx.getAgents().filter((a) => (a.instanceId || 'default') === inst);
  const alerts = ctx.getAlerts().filter((a) => (a.instanceId || 'default') === inst &&
    inPeriod(a.timestamp?.replace(' ', 'T') || a.createdAt || ''));
  const allCases = ctx.getCases().filter((c) => (c.instanceId || 'default') === inst);
  const cases = allCases.filter((c) => inPeriod(c.createdAt));
  const vulns = ctx.getVulns().filter((v) => recInstance(v) === inst);
  const compliance = getComplianceState();
  const lastScan = (compliance.scans || []).find((x: any) => recInstance(x) === inst) || null;
  const s = await store.load();
  const online = agents.filter((a) => a.lastSeen && nowMs - Date.parse(a.lastSeen) < 15 * 60000).length;
  const stale24h = agents.filter((a) => !a.lastSeen || nowMs - Date.parse(a.lastSeen) >= 86400000).length;
  const neverSeen = agents.filter((a) => !a.lastSeen).length;
  const campaignsInPeriod = s.phishing.campaigns.filter((c) => recInstance(c) === inst && inPeriod(c.createdAt));
  const shadowScans = s.shadow.scans.filter((x) => recInstance(x) === inst);
  const vulnScans = s.vulnScans.filter((x) => recInstance(x) === inst);
  const retentionDays = Number(ctx.getConfig().systemConfig?.logRetentionDays) || 0;
  const lastScanAt = lastScan ? (lastScan.at || lastScan.finishedAt || null) : null;
  const scanAgeDays = lastScanAt ? Math.floor((nowMs - Date.parse(lastScanAt)) / 86400000) : null;

  // Data-completeness honesty: every section states whether it is backed
  // by records, genuinely empty, stale, or not assessed at all -- an
  // empty section is never presented as a clean bill of health.
  const completeness: any[] = [
    { section: 'endpoints', status: !agents.length ? 'empty' : stale24h ? 'partial' : 'ok',
      detail: !agents.length
        ? 'No endpoints are enrolled for this client; endpoint coverage is not assessed.'
        : `${agents.length} enrolled, ${online} online now, ${stale24h} not seen in 24h (${neverSeen} never seen). Counts are current state at generation time.` },
    { section: 'detections', status: retentionDays > 0 && days > retentionDays ? 'partial' : 'ok',
      detail: retentionDays > 0 && days > retentionDays
        ? `Report period (${days}d) exceeds log retention (${retentionDays}d); alerts older than retention may have been pruned, so early-period counts can understate activity.`
        : `${alerts.length} alert(s) recorded in the period. Zero means no alerts were recorded, not proof nothing happened.` },
    { section: 'cases', status: 'ok',
      detail: `${cases.length} case(s) opened in the period; ${allCases.filter((c) => c.status === 'Open').length} open in total now (including earlier periods).` },
    { section: 'vulnerabilities', status: !vulnScans.length && !vulns.length ? 'not-assessed' : 'ok',
      detail: !vulnScans.length && !vulns.length
        ? 'No vulnerability scan has run and no vulnerability records exist; exposure is not assessed.'
        : `Current open/patched state at generation time (${vulnScans.length} scan record(s) on file), not a period delta.` },
    { section: 'compliance', status: !lastScan ? 'not-assessed' : (scanAgeDays !== null && scanAgeDays > days ? 'partial' : 'ok'),
      detail: !lastScan
        ? 'No compliance scan has run; posture not assessed.'
        : `Last scan ${lastScanAt}${scanAgeDays !== null && scanAgeDays > days ? ` (${scanAgeDays}d ago, before this report period -- treat as stale)` : ''}.` },
    { section: 'people', status: !campaignsInPeriod.length && !s.phishing.completions.some((c) => recInstance(c) === inst && inPeriod(c.completedAt)) ? 'empty' : 'ok',
      detail: `${campaignsInPeriod.length} phishing campaign(s) created in the period (${s.phishing.campaigns.filter((c) => recInstance(c) === inst).length} all-time; older campaigns are not counted here).` },
    { section: 'shadow-it', status: !shadowScans.length ? 'not-assessed' : 'ok',
      detail: !shadowScans.length
        ? 'No shadow-IT/asset discovery scan has run; unmanaged-asset count is not assessed, not zero-risk.'
        : `${shadowScans.length} discovery scan(s) on file, latest ${shadowScans[0].finishedAt || shadowScans[0].startedAt || 'unknown'}; asset count is current known state.` },
  ];

  const data: any = {
    client: opts.client || inst, instanceId: inst, periodDays: days,
    periodFrom: new Date(since).toISOString(), periodTo: new Date(nowMs).toISOString(),
    generatedAt: nowIso(), generatedBy: opts.generatedBy || 'operator',
    branding,
    endpoints: { total: agents.length, onlineNow: online, isolated: agents.filter((a) => a.isolated).length,
      stale24h, neverSeen },
    detections: {
      total: alerts.length,
      critical: alerts.filter((a) => Number(a.level) >= 12).length,
      malware: alerts.filter((a) => /malware|ransomware/i.test(`${a.tactic} ${a.rule}`)).length,
      identity: alerts.filter((a) => /identity/i.test(a.tactic || '')).length,
      byRule: Object.entries(alerts.reduce((m: any, a: any) => { m[a.rule || 'other'] = (m[a.rule || 'other'] || 0) + 1; return m; }, {}))
        .sort((a: any, b: any) => b[1] - a[1]).slice(0, 10),
    },
    cases: { opened: cases.length, openFromPeriod: cases.filter((c) => c.status === 'Open').length,
      open: allCases.filter((c) => c.status === 'Open').length },
    vulnerabilities: {
      open: vulns.filter((v) => !/^patched/i.test(v.status || '')).length,
      patchedVerified: vulns.filter((v) => /agent-verified/i.test(v.status || '')).length,
      scansOnFile: vulnScans.length,
    },
    compliance: lastScan
      ? { lastScanAt, summary: lastScan.summary || null, scanAgeDays }
      : { lastScanAt: null, note: 'No compliance scan has run; posture not assessed.' },
    canaryEvents: s.canaryEvents.filter((e) => recInstance(e) === inst && inPeriod(e.receivedAt)).length,
    phishing: campaignsInPeriod.map((c) => ({ name: c.name, createdAt: c.createdAt, stats: campaignStats(c) })),
    trainingCompletions: s.phishing.completions.filter((c) => recInstance(c) === inst && inPeriod(c.completedAt)).length,
    unmanagedAssets: s.shadow.assets.filter((a) => recInstance(a) === inst && !a.managed).length,
    shadowScans: shadowScans.length,
    dataCompleteness: completeness,
    deliveries: [] as any[],
  };
  const complianceLines = data.compliance.lastScanAt
    ? [`- Last scan: ${data.compliance.lastScanAt}`,
       ...(data.compliance.summary && typeof data.compliance.summary === 'object'
         ? Object.entries(data.compliance.summary).slice(0, 12)
             .map(([k, v]) => `- ${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`)
         : data.compliance.summary ? [`- ${data.compliance.summary}`] : [])]
    : [`- Not assessed (no compliance scan has run).`];
  const md = [
    `# Security Value Report — ${data.client}`,
    ...(branding.orgName ? [`Prepared by ${branding.orgName}`] : []),
    ``, `Period: ${data.periodFrom.slice(0, 10)} to ${data.periodTo.slice(0, 10)} (last ${days} days) · Generated ${data.generatedAt} · Source: Cyverax Horus Shield live data (no estimates)`,
    ``, `## Endpoints (current state)`, `- Managed endpoints: ${data.endpoints.total} (${data.endpoints.onlineNow} online now, ${data.endpoints.isolated} isolated, ${stale24h} not seen in 24h)`,
    ``, `## Detections`, `- Total alerts: ${data.detections.total} (${data.detections.critical} critical, ${data.detections.malware} malware/ransomware, ${data.detections.identity} identity)`,
    `- Ransomware canary events: ${data.canaryEvents}`,
    ...data.detections.byRule.map(([r, n]: any) => `- ${r}: ${n}`),
    ``, `## Cases`, `- Opened in period: ${data.cases.opened} · Still open from this period: ${data.cases.openFromPeriod} · Open in total now: ${data.cases.open}`,
    ``, `## Vulnerabilities (current state)`, `- Open: ${data.vulnerabilities.open} · Patched (agent-verified): ${data.vulnerabilities.patchedVerified}`,
    ``, `## Compliance`, ...complianceLines,
    ``, `## People`, `- Training completions in period: ${data.trainingCompletions}`,
    ...data.phishing.map((p: any) => `- Phishing "${p.name}": ${p.stats.clicked}/${p.stats.targets} clicked, ${p.stats.reported} reported`),
    ``, `## Shadow IT`, `- Unmanaged assets discovered: ${data.unmanagedAssets}`,
    ``, `## Data completeness`,
    ...completeness.map((c) => `- ${c.section} [${c.status}]: ${c.detail}`),
    ...(branding.hidePoweredBy ? [] : [``, `Generated by Eyeofhorus.`]),
  ].join('\n');
  const accent = branding.accentHex;
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>${esc(data.client)} — Security Value Report</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 20px;color:#0f172a}h1{font-size:22px}h2{font-size:16px;margin-top:28px;color:${accent}}li{margin:4px 0}.brand{border-top:6px solid ${accent};padding-top:14px;font-weight:700;color:${accent}}@media print{body{margin:0}}</style></head>
<body>${branding.orgName ? `<div class="brand">${esc(branding.orgName)}</div>` : ''}${md.split('\n').map((l) =>
    l.startsWith('# ') ? `<h1>${esc(l.slice(2))}</h1>`
    : l.startsWith('## ') ? `<h2>${esc(l.slice(3))}</h2>`
    : l.startsWith('- ') ? `<li>${esc(l.slice(2))}</li>`
    : l.trim() ? `<p>${esc(l)}</p>` : '').join('\n')}</body></html>`;
  const record = { id: uid('report'), ...data, markdown: md, html };
  await store.mutate((st) => {
    st.reports.generated.unshift(record);
    // Retention is per client instance (50 each): one busy tenant can
    // no longer evict every other client's report history (phase 47
    // removed the global 500 slice that reintroduced that eviction).
    const perInstance = new Map<string, number>();
    st.reports.generated = st.reports.generated.filter((r) => {
      const n = (perInstance.get(recInstance(r)) || 0) + 1;
      perInstance.set(recInstance(r), n);
      return n <= 50;
    });
  });
  return record;
}

// Scheduled reporting: daily / weekly / monthly cadences (monthly was the
// original; existing schedules without a cadence keep monthly behaviour).
// The scheduler ticks hourly and runs each schedule at most once per
// cadence period (UTC day / ISO week / calendar month).
//
// Delivery reliability (Phase 10B): a configured-but-failing SMTP
// delivery is retried in-run (3 attempts, short backoff) and, if it
// still fails, the schedule keeps a pendingDelivery for the SAME report
// record -- the hourly tick retries delivery with growing backoff
// (max 5 rounds) instead of regenerating a new report or silently
// marking the period done. Every attempt is recorded in the schedule's
// deliveryHistory and on the report record. Not-configured SMTP is
// recorded honestly and also stays pending (configuring SMTP later
// lets the pending report go out), bounded by the same round cap.
// Phase 11A: the email carries the real generated PDF as a MIME
// attachment (same render/branding snapshot as the console download),
// attempts are labelled delivered/failed/not_configured, and a
// delivery that exhausts its rounds becomes a dead letter the
// operator can redrive (retry-delivery) instead of a dead end.
type ReportCadence = 'daily' | 'weekly' | 'monthly';
const CADENCE_PERIOD_DAYS: Record<ReportCadence, number> = { daily: 1, weekly: 7, monthly: 30 };
const MAX_DELIVERY_ROUNDS = 5;
function normalizeCadence(v: any): ReportCadence {
  return v === 'daily' || v === 'weekly' ? v : 'monthly';
}
function cadenceKey(cadence: ReportCadence, now: Date): string {
  if (cadence === 'daily') return now.toISOString().slice(0, 10);
  if (cadence === 'weekly') {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    const day = d.getUTCDay() || 7;
    d.setUTCDate(d.getUTCDate() + 4 - day);
    const yearStart = new Date(Date.UTC(d.getUTCFullYear(), 0, 1));
    const week = Math.ceil(((d.getTime() - yearStart.getTime()) / 86400000 + 1) / 7);
    return `${d.getUTCFullYear()}-W${week}`;
  }
  return `${now.getUTCFullYear()}-${now.getUTCMonth() + 1}`;
}
function scheduleDue(sched: any, now: Date): boolean {
  if (!sched.enabled) return false;
  const cadence = normalizeCadence(sched.cadence);
  if (sched.lastRunKey === cadenceKey(cadence, now)) return false;
  // Legacy monthly schedules tracked lastRunMonth instead of lastRunKey.
  if (cadence === 'monthly' && sched.lastRunMonth === cadenceKey('monthly', now)) return false;
  if (cadence === 'weekly' && now.getUTCDay() !== (Number(sched.dayOfWeek) || 1)) return false;
  if (cadence === 'monthly' && now.getUTCDate() < (Number(sched.dayOfMonth) || 1)) return false;
  return true;
}
function nextRunAt(sched: any, now = new Date()): string | null {
  if (!sched.enabled) return null;
  if (scheduleDue(sched, now)) return now.toISOString();
  const cadence = normalizeCadence(sched.cadence);
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1));
  for (let i = 0; i < 370; i++) {
    if (cadence === 'daily') return d.toISOString();
    if (cadence === 'weekly' && d.getUTCDay() === (Number(sched.dayOfWeek) || 1)) return d.toISOString();
    if (cadence === 'monthly' && d.getUTCDate() === (Number(sched.dayOfMonth) || 1)) return d.toISOString();
    d.setUTCDate(d.getUTCDate() + 1);
  }
  return null;
}
const deliveryRetryMs = () =>
  Math.min(Math.max(Number(process.env.REPORT_DELIVERY_RETRY_MS) || 2000, 0), 60000);
const deliveryRoundBaseMs = () =>
  Math.min(Math.max(Number(process.env.REPORT_DELIVERY_ROUND_BASE_MS) || 3600000, 0), 86400000);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Render the report PDF exactly as the console download does:
 *  snapshot branding wins, legacy records use current console branding. */
function reportPdfAttachment(record: any) {
  const branding: ReportBranding = record.branding?.accentHex
    ? record.branding : resolveReportBranding(null, 'console');
  const pdf = renderReportPdf(record, branding);
  return { filename: `eyeofhorus-report-${record.id}.pdf`,
    contentType: 'application/pdf', content: pdf, bytes: pdf.length };
}

/** Email one stored report (PDF attached) with in-run retries; records
 *  every attempt on the report record. Returns last result + attempts. */
async function deliverReportEmail(record: any, to: string, trigger: string) {
  const attempts: any[] = [];
  let delivery: any = null;
  let attachment: any;
  try {
    attachment = reportPdfAttachment(record);
  } catch (e: any) {
    // PDF rendering failed: record an honest failed attempt (nothing
    // was sent, no attachment exists) instead of throwing -- a throw
    // here would lose the delivery record, leave the schedule period
    // unmarked, and regenerate a duplicate report on the next tick.
    // The pending/dead-letter machinery retries/redrives as usual.
    delivery = { channel: 'email', ok: false, configured: true,
      statusLabel: 'failed', attachment: null, attachmentOutcome: 'not_sent',
      error: `Report PDF rendering failed, email not sent: ${e?.message || e}` };
    attempts.push({ at: nowIso(), channel: 'email', to, trigger, attempt: 1,
      ok: false, configured: true, statusLabel: 'failed',
      attachment: null, attachmentOutcome: 'not_sent',
      error: delivery.error, status: null });
    await store.mutate((st) => {
      const r = st.reports.generated.find((x) => x.id === record.id);
      if (r) { r.deliveries = [...(r.deliveries || []), ...attempts].slice(-30); }
    });
    return { delivery, attempts };
  }
  const body = `The Security Value Report for ${record.client} is attached ` +
    `as ${attachment.filename} (PDF).\n\n${record.markdown}`;
  for (let attempt = 1; attempt <= 3; attempt++) {
    delivery = await sendEmail(
      smtpCfg(to, `Security Value Report — ${record.client}`, body, [attachment]),
      { level: 0, rule: 'Scheduled report' });
    attempts.push({ at: nowIso(), channel: 'email', to, trigger, attempt,
      ok: !!delivery?.ok, configured: !!delivery?.configured,
      statusLabel: delivery?.ok ? 'delivered'
        : delivery?.configured ? 'failed' : 'not_configured',
      attachment: { filename: attachment.filename,
        contentType: attachment.contentType, bytes: attachment.bytes },
      // The attachment meta above is what the email carries; the
      // outcome says whether it actually went out. A failed or
      // not-configured attempt sent nothing, attachment included.
      attachmentOutcome: delivery?.ok ? 'attached' : 'not_sent',
      error: delivery?.error || null, status: delivery?.status || null });
    if (delivery?.ok || !delivery?.configured) break; // retrying unconfigured SMTP cannot help in-run
    if (attempt < 3) await sleep(deliveryRetryMs() * attempt);
  }
  if (delivery) {
    delivery.attachment = { filename: attachment.filename,
      contentType: attachment.contentType, bytes: attachment.bytes };
    delivery.attachmentOutcome = delivery.ok ? 'attached' : 'not_sent';
    delivery.statusLabel = delivery.ok ? 'delivered'
      : delivery.configured ? 'failed' : 'not_configured';
  }
  await store.mutate((st) => {
    const r = st.reports.generated.find((x) => x.id === record.id);
    if (r) { r.deliveries = [...(r.deliveries || []), ...attempts].slice(-30); }
  });
  return { delivery, attempts };
}
function appendDeliveryHistory(sc: any, entries: any[]) {
  sc.deliveryHistory = [...(sc.deliveryHistory || []), ...entries].slice(-20);
}
/** After a delivery round: clear, (re)arm pendingDelivery, or park the
 *  delivery as a dead letter once rounds are exhausted. A dead letter
 *  keeps the same report/recipient and can be redriven explicitly
 *  (retry-delivery) after the cause is fixed; it never auto-retries. */
function settlePendingDelivery(sc: any, record: any, to: string, delivery: any, trigger: string) {
  if (delivery?.ok) {
    sc.pendingDelivery = null;
    sc.deadLetterDelivery = null;
    sc.lastDeliveryAt = nowIso();
    return null;
  }
  // A redrive of a dead letter starts a fresh round budget; a pending
  // retry continues its count. A new report always starts at round 1.
  const priorRounds = sc.pendingDelivery?.reportId === record.id
    ? sc.pendingDelivery.rounds : 0;
  const rounds = priorRounds + 1;
  if (rounds >= MAX_DELIVERY_ROUNDS) {
    sc.pendingDelivery = null;
    sc.deliveryFailedAt = nowIso();
    sc.deadLetterDelivery = {
      reportId: record.id, emailTo: to, rounds, status: 'dead_letter',
      failedAt: nowIso(), configured: !!delivery?.configured,
      lastError: delivery?.error || 'unknown error',
      attachment: delivery?.attachment || null,
      attachmentOutcome: delivery?.attachmentOutcome || 'not_sent',
    };
    appendDeliveryHistory(sc, [{ at: nowIso(), channel: 'email', to, trigger,
      ok: false, configured: !!delivery?.configured, gaveUp: true, rounds,
      statusLabel: 'dead_letter',
      error: `Delivery gave up after ${rounds} rounds and is parked as a dead letter: ${delivery?.error || 'unknown error'}` }]);
    return null;
  }
  sc.deadLetterDelivery = null;
  sc.pendingDelivery = {
    reportId: record.id, emailTo: to, rounds,
    status: delivery?.configured ? 'pending_retry' : 'not_configured',
    nextRetryAt: new Date(Date.now() + deliveryRoundBaseMs() * 2 ** (rounds - 1)).toISOString(),
    lastError: delivery?.error || 'unknown error', configured: !!delivery?.configured,
  };
  return sc.pendingDelivery;
}

// One in-flight run per schedule: the hourly tick, run-now and a
// delivery retry can never double-generate or double-send.
const runningSchedules = new Set<string>();
async function runSchedule(sched: any, generatedBy: string, trigger = 'schedule') {
  if (runningSchedules.has(sched.id)) return null;
  runningSchedules.add(sched.id);
  try {
    const cadence = normalizeCadence(sched.cadence);
    const record = await generateReport({
      client: sched.client, instanceId: sched.instanceId,
      periodDays: sched.periodDays || CADENCE_PERIOD_DAYS[cadence], generatedBy,
      branding: brandingOverrideOf(sched), brandingSource: 'schedule',
    });
    let delivery: any = null; let attempts: any[] = [];
    if (sched.emailTo)
      ({ delivery, attempts } = await deliverReportEmail(record, sched.emailTo, trigger));
    const now = new Date();
    let pendingDelivery: any = null; let deadLetterDelivery: any = null;
    await store.mutate((st) => {
      const sc = st.reports.schedules.find((x) => x.id === sched.id);
      if (sc) {
        sc.lastRunKey = cadenceKey(cadence, now);
        sc.lastRunMonth = cadenceKey('monthly', now);
        sc.lastRunAt = nowIso();
        sc.lastReportId = record.id;
        sc.lastDelivery = delivery;
        if (attempts.length) appendDeliveryHistory(sc, attempts);
        if (sched.emailTo) pendingDelivery = settlePendingDelivery(sc, record, sched.emailTo, delivery, trigger);
        deadLetterDelivery = sc.deadLetterDelivery || null;
      }
    });
    getCtx().audit({ auth: { email: generatedBy || 'scheduler' }, instanceId: sched.instanceId || 'default' },
      'reports.schedule-run',
      `${sched.client || sched.instanceId} ${cadence} report ${record.id}` +
      (sched.emailTo ? ` delivery ${delivery?.ok ? 'ok' : `failed (${delivery?.error || 'unknown'})`}` : ' (no email recipient)'));
    return { record, delivery, attempts, pendingDelivery, deadLetterDelivery };
  } finally {
    runningSchedules.delete(sched.id);
  }
}
/** Retry delivery of the pending report, or redrive its dead letter
 *  (never regenerates; a redrive starts a fresh round budget). */
async function retryPendingDelivery(sched: any, trigger: string) {
  const parked = sched.pendingDelivery || sched.deadLetterDelivery;
  if (!parked) return null;
  const isRedrive = !sched.pendingDelivery && !!sched.deadLetterDelivery;
  if (runningSchedules.has(sched.id)) return null;
  runningSchedules.add(sched.id);
  try {
    const s = await store.load();
    const record = s.reports.generated.find((x) => x.id === parked.reportId);
    const to = parked.emailTo || sched.emailTo;
    if (!record || !to) {
      const error = !record
        ? 'Pending report record no longer exists (pruned); delivery abandoned.'
        : 'Pending delivery has no recipient; delivery abandoned.';
      await store.mutate((st) => {
        const sc = st.reports.schedules.find((x) => x.id === sched.id);
        if (sc) {
          appendDeliveryHistory(sc, [{ at: nowIso(), channel: 'email', to: to || '', trigger,
            ok: false, configured: false, gaveUp: true, statusLabel: 'dead_letter', error }]);
          sc.pendingDelivery = null; sc.deadLetterDelivery = null;
          sc.deliveryFailedAt = nowIso();
        }
      });
      return { record: record || null, delivery: { channel: 'email', ok: false, configured: false, error },
        attempts: [], pendingDelivery: null };
    }
    const { delivery, attempts } = await deliverReportEmail(record, to, trigger);
    let pendingDelivery: any = null; let deadLetterDelivery: any = null;
    await store.mutate((st) => {
      const sc = st.reports.schedules.find((x) => x.id === sched.id);
      if (sc) {
        sc.lastDelivery = delivery;
        appendDeliveryHistory(sc, attempts);
        pendingDelivery = settlePendingDelivery(sc, record, to, delivery,
          isRedrive ? 'redrive' : trigger);
        deadLetterDelivery = sc.deadLetterDelivery || null;
      }
    });
    getCtx().audit({ auth: { email: trigger === 'scheduler' ? 'scheduler' : trigger }, instanceId: sched.instanceId || 'default' },
      'reports.delivery-retry',
      `${sched.client || sched.instanceId} report ${record.id} delivery ${delivery?.ok ? 'ok' : `failed (${delivery?.error || 'unknown'})`}`);
    return { record, delivery, attempts, pendingDelivery, deadLetterDelivery };
  } finally {
    runningSchedules.delete(sched.id);
  }
}
function reportCsv(r: any): string {
  const rows: [string, any][] = [
    ['client', r.client], ['instanceId', r.instanceId], ['periodDays', r.periodDays],
    ['periodFrom', r.periodFrom || ''], ['periodTo', r.periodTo || ''],
    ['generatedAt', r.generatedAt], ['generatedBy', r.generatedBy],
    ['branding.orgName', r.branding?.orgName || ''], ['branding.accentHex', r.branding?.accentHex || ''],
    ['branding.source', r.branding?.source || ''],
    ['endpoints.total', r.endpoints?.total], ['endpoints.onlineNow', r.endpoints?.onlineNow],
    ['endpoints.isolated', r.endpoints?.isolated],
    ['endpoints.stale24h', r.endpoints?.stale24h ?? ''],
    ['detections.total', r.detections?.total], ['detections.critical', r.detections?.critical],
    ['detections.malware', r.detections?.malware], ['detections.identity', r.detections?.identity],
    ['cases.opened', r.cases?.opened], ['cases.open', r.cases?.open],
    ['vulnerabilities.open', r.vulnerabilities?.open],
    ['vulnerabilities.patchedVerified', r.vulnerabilities?.patchedVerified],
    ['compliance.lastScanAt', r.compliance?.lastScanAt ?? 'not assessed'],
    ['canaryEvents', r.canaryEvents], ['trainingCompletions', r.trainingCompletions],
    ['unmanagedAssets', r.unmanagedAssets],
    ...(r.detections?.byRule || []).map(([rule, n]: any) => [`detections.byRule.${rule}`, n]),
    ...(r.dataCompleteness || []).map((c: any) => [`completeness.${c.section}`, `${c.status}: ${c.detail}`]),
  ];
  // Shared csvCell: spreadsheet formula-injection guard (=,+,-,@ led
  // client/rule/detail values) as well as quoting (phase 37).
  return ['metric,value', ...rows.map(([k, v]) => `${csvCell(k)},${csvCell(v)}`)].join('\n') + '\n';
}

function registerReports(app: any) {
  app.get('/api/additions/reports', async (req: any, res: any) => {
    const s = await store.load();
    res.json({
      schedules: scopedAdd(req, s.reports.schedules).map((sc: any) => ({
        ...sc, cadence: normalizeCadence(sc.cadence), nextRunAt: nextRunAt(sc),
        deliveryHistory: sc.deliveryHistory || [], pendingDelivery: sc.pendingDelivery || null,
        deadLetterDelivery: sc.deadLetterDelivery || null,
      })),
      generated: scopedAdd(req, s.reports.generated).map(({ html, markdown, ...r }) => r),
      formats: ['pdf', 'html', 'md', 'json', 'csv'],
    });
  });
  app.post('/api/additions/reports/generate', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const record = await generateReport({
      client: cleanStr(req.body?.client, 160), instanceId: createInstanceAdd(req, req.body?.instanceId),
      periodDays: req.body?.periodDays, generatedBy: req.auth?.email || '',
      branding: req.body?.branding, brandingSource: 'request',
    });
    let delivery: any = null; let attempts: any[] = [];
    const to = cleanStr(req.body?.emailTo, 200);
    if (to) ({ delivery, attempts } = await deliverReportEmail(record, to, 'manual'));
    getCtx().audit(req, 'reports.generate',
      `${record.client} report ${record.id} (${record.periodDays}d)` +
      (to ? ` delivery ${delivery?.ok ? 'ok' : `failed (${delivery?.error || 'unknown'})`}` : ''));
    res.status(201).json({ report: record, delivery, attempts });
  });
  const findReport = async (req: any) => {
    const s = await store.load();
    return s.reports.generated.find((x) => x.id === req.params.id && inScopeAdd(req, x));
  };
  app.get('/api/additions/reports/:id.pdf', async (req: any, res: any) => {
    const r = await findReport(req);
    if (!r) return res.status(404).send('Report not found');
    // Same render the email attachment carries (snapshot branding wins;
    // legacy records use current console branding).
    const pdf = reportPdfAttachment(r).content;
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="eyeofhorus-report-${r.id}.pdf"`);
    res.setHeader('Content-Length', String(pdf.length));
    res.send(pdf);
  });
  app.get('/api/additions/reports/:id.html', async (req: any, res: any) => {
    const r = await findReport(req);
    if (!r) return res.status(404).send('Report not found');
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(r.html);
  });
  app.get('/api/additions/reports/:id.md', async (req: any, res: any) => {
    const r = await findReport(req);
    if (!r) return res.status(404).send('Report not found');
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="eyeofhorus-report-${r.id}.md"`);
    res.send(r.markdown);
  });
  app.get('/api/additions/reports/:id.json', async (req: any, res: any) => {
    const r = await findReport(req);
    if (!r) return res.status(404).json({ error: 'Report not found' });
    const { html, markdown, ...data } = r;
    res.setHeader('Content-Disposition', `attachment; filename="eyeofhorus-report-${r.id}.json"`);
    res.json(data);
  });
  app.get('/api/additions/reports/:id.csv', async (req: any, res: any) => {
    const r = await findReport(req);
    if (!r) return res.status(404).send('Report not found');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="eyeofhorus-report-${r.id}.csv"`);
    res.send(reportCsv(r));
  });
  const scheduleFields = (body: any, base: any = {}) => {
    const cadence = normalizeCadence(body?.cadence ?? base.cadence);
    return {
      cadence,
      dayOfMonth: Math.min(Math.max(Number(body?.dayOfMonth ?? base.dayOfMonth ?? 1) || 1, 1), 28),
      dayOfWeek: Math.min(Math.max(Number(body?.dayOfWeek ?? base.dayOfWeek ?? 1) || 0, 0), 6),
      periodDays: Math.min(Math.max(Number(body?.periodDays ?? base.periodDays ?? CADENCE_PERIOD_DAYS[cadence]) || CADENCE_PERIOD_DAYS[cadence], 1), 366),
      ...scheduleBrandingFields(body, base),
    };
  };
  app.post('/api/additions/reports/schedules', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const sched = {
      id: uid('rsched'), client: cleanStr(req.body?.client, 160),
      instanceId: createInstanceAdd(req, req.body?.instanceId),
      ...scheduleFields(req.body),
      emailTo: cleanStr(req.body?.emailTo, 200), enabled: req.body?.enabled !== false,
      createdAt: nowIso(), lastRunMonth: null as string | null,
      lastRunKey: null as string | null, lastRunAt: null as string | null,
      deliveryHistory: [] as any[], pendingDelivery: null as any,
      deadLetterDelivery: null as any,
    };
    const schedCount = (await store.load()).reports.schedules
      .filter((x: any) => recInstance(x) === sched.instanceId).length;
    if (schedCount >= 100)
      return res.status(409).json({ error: 'Report schedule cap reached for this workspace (100). Delete a schedule first.' });
    await store.mutate((s) => { s.reports.schedules.unshift(sched); });
    getCtx().audit(req, 'reports.schedule-create', `${sched.client || sched.instanceId} ${sched.cadence} -> ${sched.emailTo || '(no email)'}`);
    res.status(201).json({ ...sched, nextRunAt: nextRunAt(sched) });
  });
  app.patch('/api/additions/reports/schedules/:id', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    let updated: any = null;
    await store.mutate((s) => {
      const sc = s.reports.schedules.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!sc) return;
      Object.assign(sc, scheduleFields(req.body, sc));
      if (req.body?.enabled !== undefined) sc.enabled = req.body.enabled === true;
      if (req.body?.emailTo !== undefined) sc.emailTo = cleanStr(req.body.emailTo, 200);
      if (req.body?.client !== undefined) sc.client = cleanStr(req.body.client, 160);
      updated = sc;
    });
    if (!updated) return res.status(404).json({ error: 'Schedule not found' });
    res.json({ ...updated, nextRunAt: nextRunAt(updated) });
  });
  app.post('/api/additions/reports/schedules/:id/run', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const s = await store.load();
    const sched = s.reports.schedules.find((x) => x.id === req.params.id && inScopeAdd(req, x));
    if (!sched) return res.status(404).json({ error: 'Schedule not found' });
    const result = await runSchedule(sched, req.auth?.email || 'operator', 'manual');
    if (!result) return res.status(409).json({ error: 'Schedule is already running' });
    res.status(201).json({ report: result.record, delivery: result.delivery,
      attempts: result.attempts, pendingDelivery: result.pendingDelivery,
      deadLetterDelivery: result.deadLetterDelivery || null });
  });
  app.post('/api/additions/reports/schedules/:id/retry-delivery', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const s = await store.load();
    const sched = s.reports.schedules.find((x) => x.id === req.params.id && inScopeAdd(req, x));
    if (!sched) return res.status(404).json({ error: 'Schedule not found' });
    const parked = sched.pendingDelivery || sched.deadLetterDelivery;
    if (!parked)
      return res.status(409).json({ error: 'No pending or dead-letter delivery for this schedule' });
    const result = await retryPendingDelivery(sched, req.auth?.email || 'operator');
    if (!result) return res.status(409).json({ error: 'Schedule is already running' });
    res.status(200).json({ reportId: result.record?.id || parked.reportId,
      delivery: result.delivery, attempts: result.attempts,
      pendingDelivery: result.pendingDelivery,
      deadLetterDelivery: result.deadLetterDelivery || null });
  });
  app.delete('/api/additions/reports/schedules/:id', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    await store.mutate((s) => { s.reports.schedules = s.reports.schedules.filter((x) => !(x.id === req.params.id && inScopeAdd(req, x))); });
    res.json({ success: true });
  });
  let tickRunning = false;
  const tick = async () => {
    // Phase 47: single-flight tick (per-schedule guard already prevents
    // double generation; this stops overlapping sweep iterations).
    if (tickRunning) return;
    tickRunning = true;
    try {
      const s = await store.load();
      const now = new Date();
      for (const sched of s.reports.schedules) {
        // Pending deliveries retry first (same report, no regeneration),
        // then a due schedule generates its next period report.
        if (sched.pendingDelivery && Date.parse(sched.pendingDelivery.nextRetryAt || '') <= now.getTime())
          await retryPendingDelivery(sched, 'scheduler');
        const fresh = (await store.load()).reports.schedules.find((x) => x.id === sched.id) || sched;
        if (scheduleDue(fresh, now)) await runSchedule(fresh, 'scheduler');
      }
    } catch (e) { console.error('[Cyverax Horus Shield] report scheduler:', e); }
    finally { tickRunning = false; }
  };
  const timer = setInterval(tick, 3600000); timer.unref?.();
  setTimeout(tick, 15000).unref?.();
}

// ---------------------------------------------------------------------------
// Cyber-insurance readiness (evidence-based; NOT ASSESSED without evidence)
// ---------------------------------------------------------------------------
const INSURANCE_ITEMS = [
  { id: 'mfa', label: 'MFA enforced for remote/email/admin access', weight: 15, insurer: 'Required by most carriers for remote access & email' },
  { id: 'edr', label: 'EDR/AV on all endpoints', weight: 15, insurer: 'Endpoint detection & response coverage' },
  { id: 'patching', label: 'Patching cadence (critical vulns remediated)', weight: 10, insurer: 'Timely patching of critical vulnerabilities' },
  { id: 'backup', label: 'Backups: offline/immutable + restore-tested', weight: 15, insurer: 'Tested, isolated backups (ransomware)' },
  { id: 'training', label: 'Security awareness + phishing training', weight: 10, insurer: 'Employee training program' },
  { id: 'ir_plan', label: 'Written incident response plan', weight: 10, insurer: 'IR plan documented and exercised' },
  { id: 'access_control', label: 'Least-privilege / privileged access controls', weight: 10, insurer: 'Privileged access management' },
  { id: 'email_security', label: 'Email filtering / anti-phishing controls', weight: 5, insurer: 'Email security gateway' },
  { id: 'logging', label: 'Centralized logging & monitoring (SIEM/SOC)', weight: 5, insurer: 'Logging/monitoring retention' },
  { id: 'vendor', label: 'Vendor / supply-chain risk management', weight: 5, insurer: 'Third-party risk process' },
];
async function insuranceAssessment(instanceId = 'default') {
  const s = await store.load();
  const ctx = getCtx();
  const agents = ctx.getAgents().filter((a) => recInstance(a) === instanceId);
  const vulns = ctx.getVulns().filter((v) => recInstance(v) === instanceId);
  const compliance = getComplianceState();
  const identityUsers = Object.values(s.identity.users).filter((u: any) => recInstance(u) === instanceId);
  const evidence: Record<string, { status: string; detail: string } | null> = {
    mfa: identityUsers.length
      ? { status: identityUsers.every((u: any) => u.mfa !== false) ? 'met' : 'partial',
          detail: `${identityUsers.filter((u: any) => u.mfa === true).length}/${identityUsers.length} tracked identities seen using MFA` }
      : null,
    edr: agents.length
      ? { status: agents.every((a) => a.lastSeen && Date.now() - Date.parse(a.lastSeen) < 86400000) ? 'met' : 'partial',
          detail: `${agents.filter((a) => a.lastSeen && Date.now() - Date.parse(a.lastSeen) < 86400000).length}/${agents.length} endpoints reporting in last 24h` }
      : null,
    patching: vulns.length
      ? { status: vulns.some((v) => !/^patched/i.test(v.status || '') && /critical|high/i.test(v.severity || '')) ? 'partial' : 'met',
          detail: `${vulns.filter((v) => !/^patched/i.test(v.status || '')).length} open vuln record(s), ${vulns.filter((v) => /agent-verified/i.test(v.status || '')).length} agent-verified patched` }
      : null,
    backup: compliance.settings?.lastBackupAt
      ? { status: 'partial', detail: `Last recorded backup ${compliance.settings.lastBackupAt}; restore-test evidence must be attested` }
      : null,
    training: s.phishing.completions.filter((c) => recInstance(c) === instanceId).length || s.phishing.campaigns.filter((c) => recInstance(c) === instanceId).length
      ? { status: s.phishing.completions.filter((c) => recInstance(c) === instanceId).length ? 'met' : 'partial',
          detail: `${s.phishing.completions.filter((c) => recInstance(c) === instanceId).length} training completion(s), ${s.phishing.campaigns.filter((c) => recInstance(c) === instanceId).length} phishing campaign(s)` }
      : null,
    logging: ctx.getAlerts().filter((a) => recInstance(a) === instanceId).length
      ? { status: 'met', detail: `${ctx.getAlerts().filter((a) => recInstance(a) === instanceId).length} alert(s) in console; SIEM ingestion active` }
      : null,
    ir_plan: null, access_control: null, email_security: null, vendor: null,
  };
  const items = INSURANCE_ITEMS.map((item) => {
    const ev = evidence[item.id];
    const answer = s.insurance.answers[`${instanceId}:${item.id}`] || (instanceId === 'default' ? s.insurance.answers[item.id] : undefined);
    const status = ev?.status || (answer ? (answer.met ? 'met (attested)' : 'not met (attested)') : 'NOT ASSESSED');
    const points = status.startsWith('met') ? item.weight : status === 'partial' ? item.weight / 2 : 0;
    return { ...item, status, evidence: ev?.detail || (answer ? `Attested by ${answer.by} at ${answer.at}: ${answer.note || ''}` : 'No evidence collected and no attestation recorded.'), points };
  });
  const assessed = items.filter((i) => i.status !== 'NOT ASSESSED');
  const score = assessed.length
    ? Math.round((assessed.reduce((n, i) => n + i.points, 0) / assessed.reduce((n, i) => n + i.weight, 0)) * 100)
    : null;
  return {
    instanceId, generatedAt: nowIso(), score, assessedItems: assessed.length, totalItems: items.length,
    items, gaps: items.filter((i) => !i.status.startsWith('met')),
    note: 'Score covers assessed items only; NOT ASSESSED items are excluded, never counted as met. This is a readiness aid mapped to common carrier requirements, not a guarantee of insurability or premium.',
  };
}
function registerInsurance(app: any) {
  app.get('/api/additions/insurance', async (req: any, res: any) => res.json(await insuranceAssessment(createInstanceAdd(req, req.query?.instanceId))));
  app.put('/api/additions/insurance/answers', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const answers = req.body?.answers || {};
    const inst = createInstanceAdd(req, req.body?.instanceId);
    await store.mutate((s) => {
      for (const [id, v] of Object.entries<any>(answers)) {
        if (!INSURANCE_ITEMS.some((i) => i.id === id)) continue;
        s.insurance.answers[`${inst}:${id}`] = { met: !!v?.met, note: cleanStr(v?.note, 500), by: req.auth?.email || '', at: nowIso() };
      }
    });
    res.json(await insuranceAssessment(inst));
  });
  app.post('/api/additions/insurance/assess', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const assessment = await insuranceAssessment(createInstanceAdd(req, req.body?.instanceId));
    await store.mutate((s) => { s.insurance.assessments.unshift(assessment); });
    res.status(201).json(assessment);
  });
}

export function registerAdditionsMore(app: any) {
  registerPhishing(app);
  registerShadow(app);
  registerReports(app);
  registerInsurance(app);
}
