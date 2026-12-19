// Outbound alert senders. Every sender performs a real network delivery
// and reports the destination's actual response; unconfigured channels
// report configured:false instead of claiming success.
import net from 'net';
import tls from 'tls';
import { safeFetch, readBodyCapped } from '../security';

export interface DeliveryResult {
  channel: string; ok: boolean; configured: boolean;
  status?: number; error?: string; detail?: string;
}

async function postJson(channel: string, url: string, body: any, headers: any = {}): Promise<DeliveryResult> {
  if (!url) return { channel, ok: false, configured: false, error: `${channel} destination is not configured` };
  try {
    const res = await safeFetch(url, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body), signal: AbortSignal.timeout(10000),
    });
    const text = (await readBodyCapped(res, 100_000).catch(() => '')).slice(0, 300);
    return { channel, ok: res.ok, configured: true, status: res.status, detail: text || undefined,
      error: res.ok ? undefined : `Destination returned HTTP ${res.status}` };
  } catch (e: any) {
    return { channel, ok: false, configured: true, error: `Delivery failed: ${e?.message || e}` };
  }
}

export const alertText = (a: any) =>
  `[Eyeofhorus] Level ${a.level} ${a.rule || 'Alert'} — ${a.description || ''}` +
  `${a.agentName ? ` (host: ${a.agentName})` : ''}${a.technique ? ` [${a.technique}]` : ''}`;

export function sendWebhook(url: string, alert: any) {
  return postJson('webhook', url, { source: 'eyeofhorus', alert });
}
export function sendSlack(url: string, alert: any) {
  return postJson('slack', url, { text: alertText(alert) });
}
export function sendTeams(url: string, alert: any) {
  return postJson('teams', url, {
    '@type': 'MessageCard', '@context': 'https://schema.org/extensions',
    summary: alert.rule || 'Eyeofhorus alert', themeColor: Number(alert.level) >= 12 ? 'FF0000' : 'FFA500',
    title: `Eyeofhorus: ${alert.rule || 'Alert'} (level ${alert.level})`, text: alertText(alert),
  });
}
export function sendPagerDuty(routingKey: string, alert: any) {
  if (!routingKey) return Promise.resolve({ channel: 'pagerduty', ok: false, configured: false, error: 'PagerDuty routing key is not configured' } as DeliveryResult);
  return postJson('pagerduty', 'https://events.pagerduty.com/v2/enqueue', {
    routing_key: routingKey, event_action: 'trigger', dedup_key: `eyeofhorus-${alert.id}`,
    payload: {
      summary: alertText(alert).slice(0, 1024), source: alert.agentName || 'eyeofhorus',
      severity: Number(alert.level) >= 12 ? 'critical' : Number(alert.level) >= 10 ? 'error' : 'warning',
      custom_details: alert,
    },
  });
}
export async function sendJira(cfg: any, alert: any): Promise<DeliveryResult> {
  if (!cfg?.siteUrl || !cfg?.apiToken || !cfg?.projectKey)
    return { channel: 'jira', ok: false, configured: false, error: 'Jira site URL, API token and project key are required' };
  const auth = Buffer.from(`${cfg.userEmail || ''}:${cfg.apiToken}`).toString('base64');
  return postJson('jira', `${String(cfg.siteUrl).replace(/\/$/, '')}/rest/api/3/issue`, {
    fields: {
      project: { key: cfg.projectKey }, issuetype: { name: cfg.issueType || 'Task' },
      summary: `[Eyeofhorus L${alert.level}] ${alert.rule || 'Security alert'}`.slice(0, 250),
      description: { type: 'doc', version: 1, content: [{ type: 'paragraph',
        content: [{ type: 'text', text: alertText(alert) }] }] },
    },
  }, { Authorization: `Basic ${auth}` });
}

/** Minimal real SMTP client (plain / implicit TLS / STARTTLS + AUTH LOGIN). */
export function sendEmail(cfg: any, alert: any): Promise<DeliveryResult> {
  const host = cfg?.host || process.env.SMTP_HOST || '';
  const to = String(cfg?.to || cfg?.adminEmail || '').replace(/[\r\n<>]/g, '');
  const from = String(cfg?.from || cfg?.username || 'eyeofhorus@localhost').replace(/[\r\n<>]/g, '');
  if (!host || !to) return Promise.resolve({ channel: 'email', ok: false, configured: false,
    error: 'SMTP host and recipient are not configured' });
  if (/^(169\.254\.|metadata\.google|100\.100\.100\.200)/i.test(String(host)))
    return Promise.resolve({ channel: 'email', ok: false, configured: true,
      error: 'SMTP host is a link-local/metadata address (SSRF guard)' });
  const port = Number(cfg?.port || process.env.SMTP_PORT || 587);
  const secure = cfg?.secure === true || port === 465;
  const username = cfg?.username || process.env.SMTP_USER || '';
  const password = cfg?.password || process.env.SMTP_PASSWORD || '';
  const cleanHeader = (v: string) => String(v).replace(/[\r\n]+/g, ' ').slice(0, 500);
  const subject = cleanHeader(cfg?.subject || `[Eyeofhorus L${alert.level}] ${alert.rule || 'Security alert'}`);
  const body = cfg?.body || `${alertText(alert)}\r\n\r\n${JSON.stringify(alert, null, 2)}`;
  return new Promise((resolve) => {
    let socket: net.Socket | tls.TLSSocket;
    let buffer = ''; let step = 0; let done = false;
    const finish = (r: DeliveryResult) => { if (!done) { done = true; try { socket?.destroy(); } catch {} resolve(r); } };
    const fail = (e: string) => finish({ channel: 'email', ok: false, configured: true, error: e });
    const send = (line: string) => socket.write(line + '\r\n');
    const onData = (data: Buffer) => {
      buffer += data.toString();
      if (!/\r?\n$/.test(buffer)) return;
      const lines = buffer.trim().split(/\r?\n/); buffer = '';
      const last = lines[lines.length - 1];
      const code = Number(last.slice(0, 3));
      const multiline = /^\d{3}-/.test(last);
      if (multiline) return;
      try {
        if (step === 0) { // greeting
          if (code !== 220) return fail(`SMTP greeting was ${code}`);
          step = 1; send(`EHLO eyeofhorus`);
        } else if (step === 1) { // EHLO reply
          const advertisesTls = lines.join(' ').toUpperCase().includes('STARTTLS');
          if (!secure && advertisesTls && cfg?.starttls !== false) { step = 2; send('STARTTLS'); }
          else { step = 3; authOrMail(); }
        } else if (step === 2) { // STARTTLS accepted -> upgrade
          if (code !== 220) return fail(`STARTTLS refused (${code})`);
          const plain = socket as net.Socket;
          plain.removeAllListeners('data');
          socket = tls.connect({ socket: plain, servername: host }, () => { step = 1; send('EHLO eyeofhorus'); });
          socket.on('data', onData); socket.on('error', (e: any) => fail(`SMTP TLS error: ${e.message}`));
        } else if (step === 3) { // AUTH LOGIN username prompt / or MAIL FROM reply
          if (username && code === 334) { step = 4; send(Buffer.from(username).toString('base64')); }
          else if (code >= 200 && code < 300) { step = 6; send(`RCPT TO:<${to}>`); }
          else return fail(`SMTP step failed (${code}: ${last})`);
        } else if (step === 4) {
          if (code !== 334) return fail(`SMTP auth username rejected (${code})`);
          step = 5; send(Buffer.from(password).toString('base64'));
        } else if (step === 5) {
          if (code !== 235) return fail(`SMTP authentication failed (${code})`);
          step = 3; send(`MAIL FROM:<${from}>`);
        } else if (step === 6) {
          if (code >= 300) return fail(`SMTP RCPT rejected (${code}: ${last})`);
          step = 7; send('DATA');
        } else if (step === 7) {
          if (code !== 354) return fail(`SMTP DATA refused (${code})`);
          step = 8;
          socket.write(`From: ${from}\r\nTo: ${to}\r\nSubject: ${subject}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${body.replace(/\r?\n/g, '\r\n')}\r\n.\r\n`);
        } else if (step === 8) {
          if (code >= 200 && code < 300) { send('QUIT'); finish({ channel: 'email', ok: true, configured: true, status: code, detail: last }); }
          else fail(`SMTP message rejected (${code}: ${last})`);
        }
      } catch (e: any) { fail(`SMTP error: ${e.message}`); }
    };
    const authOrMail = () => {
      if (username) { step = 3; send('AUTH LOGIN'); }
      else { step = 3; send(`MAIL FROM:<${from}>`); }
    };
    socket = secure
      ? tls.connect({ host, port, servername: host })
      : net.connect({ host, port });
    socket.setTimeout(10000, () => fail('SMTP connection timed out'));
    socket.on('data', onData);
    socket.on('error', (e: any) => fail(`SMTP connection failed: ${e.message}`));
  });
}

/** Dispatch to every configured+enabled channel whose threshold is met. */
export async function dispatchAlert(alert: any, systemConfig: any, integrations: any): Promise<DeliveryResult[]> {
  const jobs: Promise<DeliveryResult>[] = [];
  const level = Number(alert.level) || 0;
  if (systemConfig?.webhookEnabled && systemConfig?.webhookUrl && level >= Number(systemConfig.alertThresholdLevel ?? 7))
    jobs.push(sendWebhook(systemConfig.webhookUrl, alert));
  const chat = integrations?.chat || {};
  if (chat.enabled && level >= Number(chat.minAlertLevel || 10)) {
    if (chat.slackWebhook) jobs.push(sendSlack(chat.slackWebhook, alert));
    if (chat.teamsWebhook) jobs.push(sendTeams(chat.teamsWebhook, alert));
    if (chat.pagerdutyKey) jobs.push(sendPagerDuty(chat.pagerdutyKey, alert));
  }
  const jira = integrations?.jira || {};
  if (jira.autoTicket && level >= Number(jira.minAlertLevel || 12)) jobs.push(sendJira(jira, alert));
  if (systemConfig?.emailNotifications)
    jobs.push(sendEmail({ ...(integrations?.email || {}), adminEmail: systemConfig.adminEmail }, alert));
  return Promise.all(jobs);
}

export async function testChannel(channel: string, systemConfig: any, integrations: any): Promise<DeliveryResult> {
  const alert = { id: 'test', level: 12, rule: 'Eyeofhorus test alert',
    description: 'Test delivery requested from the console. This is a test, not a real incident.',
    agentName: '', technique: '', timestamp: new Date().toISOString() };
  switch (channel) {
    case 'webhook': return sendWebhook(systemConfig?.webhookUrl || '', alert);
    case 'slack': return sendSlack(integrations?.chat?.slackWebhook || '', alert);
    case 'teams': return sendTeams(integrations?.chat?.teamsWebhook || '', alert);
    case 'pagerduty': return sendPagerDuty(integrations?.chat?.pagerdutyKey || '', alert);
    case 'jira': return sendJira(integrations?.jira || {}, alert);
    case 'email': return sendEmail({ ...(integrations?.email || {}), adminEmail: systemConfig?.adminEmail }, alert);
    default: return { channel, ok: false, configured: false, error: `Unknown channel "${channel}"` };
  }
}

/** Oracle summary delivery (Phase 8B): scheduled/on-demand briefings and
 *  handovers go out through the same configured alerting channels as
 *  alerts -- webhook, email (SMTP), Slack, Teams. PagerDuty/Jira are
 *  deliberately not summary channels (they page/file incidents; a
 *  briefing is neither). Every requested channel reports its real
 *  result; a channel that is not configured/enabled reports
 *  configured:false instead of claiming delivery. Alert level
 *  thresholds do not apply to summaries. */
export const SUMMARY_CHANNELS = ['webhook', 'email', 'slack', 'teams'] as const;

export function summaryChannelStatus(systemConfig: any, integrations: any) {
  const chat = integrations?.chat || {};
  const email = integrations?.email || {};
  return {
    webhook: { configured: !!(systemConfig?.webhookEnabled && systemConfig?.webhookUrl),
      detail: systemConfig?.webhookUrl
        ? (systemConfig?.webhookEnabled ? 'webhook URL set and enabled' : 'webhook URL set but webhookEnabled is off')
        : 'webhook URL is not configured' },
    email: { configured: !!(systemConfig?.emailNotifications &&
        (email.host || process.env.SMTP_HOST) && (email.to || systemConfig?.adminEmail)),
      detail: !systemConfig?.emailNotifications ? 'emailNotifications is off'
        : !(email.host || process.env.SMTP_HOST) ? 'SMTP host is not configured'
        : !(email.to || systemConfig?.adminEmail) ? 'email recipient (integrations email.to or adminEmail) is not configured'
        : 'SMTP host and recipient configured' },
    slack: { configured: !!(chat.enabled && chat.slackWebhook),
      detail: chat.slackWebhook
        ? (chat.enabled ? 'Slack webhook set and chat integrations enabled' : 'Slack webhook set but chat integrations are disabled')
        : 'Slack webhook is not configured' },
    teams: { configured: !!(chat.enabled && chat.teamsWebhook),
      detail: chat.teamsWebhook
        ? (chat.enabled ? 'Teams webhook set and chat integrations enabled' : 'Teams webhook set but chat integrations are disabled')
        : 'Teams webhook is not configured' },
  };
}

export async function dispatchSummary(summary: any, channels: string[],
  systemConfig: any, integrations: any): Promise<DeliveryResult[]> {
  const status = summaryChannelStatus(systemConfig, integrations);
  const title = String(summary?.title || 'Eyeofhorus Oracle summary').slice(0, 300);
  const text = String(summary?.text || '');
  const jobs: Promise<DeliveryResult>[] = [];
  for (const channel of [...new Set(channels || [])]) {
    if (!(SUMMARY_CHANNELS as readonly string[]).includes(channel)) {
      jobs.push(Promise.resolve({ channel, ok: false, configured: false,
        error: `Unknown summary channel "${channel}" (supported: ${SUMMARY_CHANNELS.join(', ')})` }));
      continue;
    }
    const st = (status as any)[channel];
    if (!st.configured) {
      jobs.push(Promise.resolve({ channel, ok: false, configured: false,
        error: `Not delivered: ${st.detail}` }));
      continue;
    }
    if (channel === 'webhook') jobs.push(postJson('webhook', systemConfig.webhookUrl, {
      source: 'eyeofhorus', type: 'oracle-summary',
      summary: { id: summary.id || null, kind: summary.kind, title,
        generatedAt: summary.generatedAt, lang: summary.lang,
        instanceId: summary.instanceId || 'default', empty: !!summary.empty,
        facts: summary.facts || {}, citations: summary.citations || [], text },
    }));
    else if (channel === 'email') jobs.push(sendEmail({
      ...(integrations?.email || {}), adminEmail: systemConfig.adminEmail,
      subject: `[Eyeofhorus Oracle] ${title}`, body: text,
    }, { level: 0, rule: title }));
    else if (channel === 'slack') jobs.push(postJson('slack', integrations.chat.slackWebhook, {
      text: `*${title}*\n${text.slice(0, 3500)}` +
        (text.length > 3500 ? `\n… (truncated for Slack; full summary ${summary.id || ''} in Oracle history)` : ''),
    }));
    else if (channel === 'teams') jobs.push(postJson('teams', integrations.chat.teamsWebhook, {
      '@type': 'MessageCard', '@context': 'https://schema.org/extensions',
      summary: title, themeColor: '4F46E5', title: `Eyeofhorus Oracle: ${title}`,
      text: text.slice(0, 3500) +
        (text.length > 3500 ? `\n… (truncated for Teams; full summary ${summary.id || ''} in Oracle history)` : ''),
    }));
  }
  return Promise.all(jobs);
}
