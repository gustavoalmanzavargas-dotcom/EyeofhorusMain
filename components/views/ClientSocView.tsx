import React, { useCallback, useEffect, useState } from 'react';
import { PageHeader, Card } from '../UI';
import { t } from '../../services/i18n';
import { authFetch } from '../../services/api';

// Client self-service portal + SOC operations depth (Phase 4E).
// Every panel reads tenant-scoped APIs; empty/not-configured states are
// shown as the server reports them (no placeholder numbers).

async function getJson(path: string): Promise<any> {
  const res = await authFetch(path);
  if (!res.ok) throw new Error((await res.json().catch(() => ({})))?.error || `HTTP ${res.status}`);
  return res.json();
}
async function sendJson(path: string, method: string, body?: any): Promise<any> {
  const res = await authFetch(path, {
    method, headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`);
  return data;
}
async function download(path: string, filename: string) {
  const res = await authFetch(path);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement('a');
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

const inputCls = 'w-full bg-slate-50 dark:bg-gray-800 border border-slate-300 dark:border-gray-700 rounded-xl px-3 py-2 text-xs text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500';
const btnCls = 'bg-indigo-600 hover:bg-indigo-500 text-white font-bold px-3 py-2 rounded-xl text-xs disabled:opacity-50';
const ghostCls = 'bg-slate-100 dark:bg-gray-800 hover:bg-slate-200 dark:hover:bg-gray-700 text-slate-700 dark:text-gray-200 font-bold px-3 py-2 rounded-xl text-xs disabled:opacity-50';
const labelCls = 'block text-[11px] font-bold text-slate-600 dark:text-gray-300 mb-1';

function Stat({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="p-4 bg-slate-50 dark:bg-gray-900/60 rounded-2xl border border-slate-200 dark:border-gray-800">
      <div className="text-[10px] uppercase font-mono font-bold text-slate-400">{t(label)}</div>
      <div className="text-xl font-black text-slate-900 dark:text-white mt-1">{value}</div>
    </div>
  );
}
function Badge({ text, tone }: { text: string; tone: string }) {
  return <span className={`px-2 py-0.5 rounded-full text-[10px] font-black ${tone}`}>{text}</span>;
}
const syncTone = (s: string) => s === 'synced' ? 'bg-emerald-600 text-white'
  : s === 'not_configured' ? 'bg-amber-500 text-slate-950' : 'bg-slate-600 text-white';

export default function ClientSocView() {
  const [tab, setTab] = useState('portal');
  const [me, setMe] = useState<any>(null);
  const [portal, setPortal] = useState<any>(null);
  const [users, setUsers] = useState<any[]>([]);
  const [invites, setInvites] = useState<any[]>([]);
  const [reports, setReports] = useState<any>(null);
  const [tickets, setTickets] = useState<any[]>([]);
  const [supportStatus, setSupportStatus] = useState<any>(null);
  const [workload, setWorkload] = useState<any>(null);
  const [handover, setHandover] = useState<any[]>([]);
  const [templates, setTemplates] = useState<any[]>([]);
  const [cases, setCases] = useState<any[]>([]);
  const [sla, setSla] = useState<any>(null);
  const [mitre, setMitre] = useState<any>(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [inviteForm, setInviteForm] = useState({ email: '', name: '', role: 'viewer' });
  const [lastInvite, setLastInvite] = useState<any>(null);
  const [ticketForm, setTicketForm] = useState({ subject: '', description: '', priority: 'normal' });
  const [ticketComments, setTicketComments] = useState<Record<string, string>>({});
  const [handoverForm, setHandoverForm] = useState({ shift: '', summary: '', openItems: '', watchItems: '' });
  const [templateForm, setTemplateForm] = useState({ name: '', priority: 'MEDIUM', titleTemplate: '', description: '', checklist: '' });
  const [templateVars, setTemplateVars] = useState({ host: '', user: '', subject: '' });
  const [selectedCase, setSelectedCase] = useState('');
  const [evidence, setEvidence] = useState<any[]>([]);
  const [slaForm, setSlaForm] = useState<any>(null);

  const isOperator = me?.role === 'admin' || me?.role === 'operator';
  const isAdmin = me?.role === 'admin';

  const load = useCallback(async () => {
    const [meR, portalR, usersR, invitesR, reportsR, ticketsR, statusR,
      workloadR, handoverR, templatesR, casesR, slaR, mitreR] = await Promise.allSettled([
      getJson('/api/auth/me'), getJson('/api/client/portal'), getJson('/api/client/users'),
      getJson('/api/client/invites'), getJson('/api/additions/reports'),
      getJson('/api/support/tickets'), getJson('/api/integrations/horus-support/status'),
      getJson('/api/soc/workload'), getJson('/api/soc/handover'),
      getJson('/api/soc/case-templates'), getJson('/api/cases'),
      getJson('/api/soc/sla-policy'), getJson('/api/soc/mitre-coverage'),
    ]);
    const val = (r: PromiseSettledResult<any>, fallback: any) =>
      r.status === 'fulfilled' ? r.value : fallback;
    setMe(val(meR, null)?.user || null);
    setPortal(val(portalR, null));
    setUsers(val(usersR, [])); setInvites(val(invitesR, []));
    setReports(val(reportsR, null)); setTickets(val(ticketsR, []));
    setSupportStatus(val(statusR, null)); setWorkload(val(workloadR, null));
    setHandover(val(handoverR, [])); setTemplates(val(templatesR, []));
    const caseList = val(casesR, []); setCases(Array.isArray(caseList) ? caseList : []);
    const slaData = val(slaR, null); setSla(slaData);
    if (slaData?.policy) setSlaForm((prev: any) => prev || slaData.policy);
    setMitre(val(mitreR, null));
    if (portalR.status === 'rejected') setError(String((portalR as any).reason?.message || portalR.reason));
  }, []);
  useEffect(() => { load(); }, [load]);

  const loadEvidence = useCallback(async (caseId: string) => {
    if (!caseId) { setEvidence([]); return; }
    setEvidence(await getJson(`/api/soc/cases/${encodeURIComponent(caseId)}/evidence`).catch(() => []));
  }, []);
  useEffect(() => { loadEvidence(selectedCase); }, [selectedCase, loadEvidence]);

  const act = async (fn: () => Promise<any>, done?: string) => {
    setError(''); setNotice('');
    try { const r = await fn(); if (done) setNotice(done); await load(); return r; }
    catch (e: any) { setError(e?.message || String(e)); return null; }
  };

  const tabs = [
    ['portal', 'Client Portal'], ['users', 'Users & Invites'],
    ['reports', 'Reports & Support Tickets'], ['soc', 'SOC Operations'],
    ['mitre', 'MITRE ATT&CK Coverage'],
  ];

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="Client Portal & SOC Operations" />
      <div className="flex flex-wrap gap-2" role="tablist">
        {tabs.map(([id, label]) => (
          <button key={id} role="tab" aria-selected={tab === id} onClick={() => setTab(id)}
            className={tab === id ? btnCls : ghostCls}>{t(label)}</button>
        ))}
        <button className={ghostCls} onClick={() => load()}>{t('Refresh')}</button>
      </div>
      {error && <div role="alert" className="p-3 rounded-xl bg-red-500/10 text-red-700 dark:text-red-300 text-xs font-bold">{error}</div>}
      {notice && <div className="p-3 rounded-xl bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 text-xs font-bold">{notice}</div>}

      {tab === 'portal' && (
        <div className="space-y-6">
          {!portal ? <Card>{t('Loading client portal…')}</Card> : (<>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <Stat label="Endpoints" value={portal.endpoints.total} />
              <Stat label="Online endpoints" value={portal.endpoints.online} />
              <Stat label="Open alerts" value={portal.alerts.open} />
              <Stat label="Critical open alerts" value={portal.alerts.criticalOpen} />
              <Stat label="Open cases" value={portal.cases.open} />
              <Stat label="SLA-breached cases" value={portal.cases.breached} />
              <Stat label="Open vulnerabilities" value={portal.vulnerabilities.open} />
              <Stat label="Client instance" value={portal.instances.map((i: any) => i.name).join(', ') || t('No data yet')} />
            </div>
            <Card className="space-y-3">
              <h2 className="font-black">{t('License usage (your instance only)')}</h2>
              <p className="text-xs text-slate-600 dark:text-gray-300">
                {portal.license.suite ? `${portal.license.suite.name} · ` : ''}{t('Status')}: {portal.license.status}
                {portal.license.termEnd ? ` · ${t('Term ends')}: ${String(portal.license.termEnd).slice(0, 10)}` : ''}
              </p>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <Stat label="Billable endpoints" value={portal.license.usage.endpoints.billable} />
                <Stat label="Included endpoints" value={portal.license.usage.endpoints.included ?? t('Not configured')} />
                <Stat label="Overage endpoints" value={portal.license.usage.endpoints.overage} />
                <Stat label="Monthly total (USD)" value={portal.license.usage.monthly.totalUsd} />
              </div>
              <p className="text-[11px] text-slate-500">{portal.license.note}</p>
            </Card>
            <div className="grid md:grid-cols-2 gap-6">
              <Card className="space-y-2">
                <h2 className="font-black">{t('Recent alerts')}</h2>
                {portal.alerts.recent.length === 0 && <p className="text-xs">{t('No alerts recorded for your instance.')}</p>}
                {portal.alerts.recent.map((a: any) => (
                  <div key={a.id} className="text-xs border-b border-slate-100 dark:border-gray-800 pb-2">
                    <Badge text={`L${a.level}`} tone={a.level >= 12 ? 'bg-red-600 text-white' : 'bg-slate-600 text-white'} />{' '}
                    <b>{a.rule}</b> — {a.description}
                    <div className="text-slate-500">{a.agentName} · {a.status} · {String(a.timestamp || '').slice(0, 19)}</div>
                  </div>
                ))}
              </Card>
              <Card className="space-y-2">
                <h2 className="font-black">{t('Open cases')}</h2>
                {portal.cases.recentOpen.length === 0 && <p className="text-xs">{t('No open cases for your instance.')}</p>}
                {portal.cases.recentOpen.map((c: any) => (
                  <div key={c.id} className="text-xs border-b border-slate-100 dark:border-gray-800 pb-2">
                    <b>{c.title}</b> <Badge text={c.priority} tone="bg-indigo-600 text-white" />{' '}
                    <Badge text={c.slaStatus} tone={c.slaStatus === 'BREACHED' ? 'bg-red-600 text-white' : 'bg-slate-600 text-white'} />
                    <div className="text-slate-500">{c.id} · {c.owner || t('Unassigned')} · {c.slaTimer}</div>
                  </div>
                ))}
              </Card>
            </div>
          </>)}
        </div>
      )}

      {tab === 'users' && (
        <div className="space-y-6">
          <Card className="space-y-3">
            <h2 className="font-black">{t('Client users')}</h2>
            {users.length === 0 && <p className="text-xs">{t('No users visible in your instance scope.')}</p>}
            {users.map((u: any) => (
              <div key={u.id} className="flex flex-wrap items-center gap-3 text-xs border-b border-slate-100 dark:border-gray-800 pb-2">
                <span className="font-bold">{u.name}</span><span className="font-mono">{u.email}</span>
                <Badge text={u.role} tone="bg-indigo-600 text-white" />
                {u.disabled && <Badge text={t('Disabled')} tone="bg-red-600 text-white" />}
                <span className="text-slate-500">{(u.instanceIds || []).join(', ')}</span>
                {isOperator && u.role !== 'admin' && (
                  <>
                    <select aria-label={t('Role')} className={inputCls + ' !w-auto'} value={u.role}
                      onChange={(e) => act(() => sendJson(`/api/client/users/${u.id}`, 'PUT', { role: e.target.value }), t('User updated.'))}>
                      <option value="operator">{t('Client operator')}</option>
                      <option value="viewer">{t('Client viewer')}</option>
                    </select>
                    <button className={ghostCls}
                      onClick={() => act(() => sendJson(`/api/client/users/${u.id}`, 'PUT', { disabled: !u.disabled }), t('User updated.'))}>
                      {u.disabled ? t('Enable') : t('Disable')}
                    </button>
                  </>
                )}
              </div>
            ))}
          </Card>
          {isOperator && (
            <Card className="space-y-3">
              <h2 className="font-black">{t('Invite a client user')}</h2>
              <div className="grid md:grid-cols-4 gap-3">
                <div><label className={labelCls}>{t('Email')}</label>
                  <input className={inputCls} value={inviteForm.email}
                    onChange={(e) => setInviteForm({ ...inviteForm, email: e.target.value })} /></div>
                <div><label className={labelCls}>{t('Name')}</label>
                  <input className={inputCls} value={inviteForm.name}
                    onChange={(e) => setInviteForm({ ...inviteForm, name: e.target.value })} /></div>
                <div><label className={labelCls}>{t('Role')}</label>
                  <select className={inputCls} value={inviteForm.role}
                    onChange={(e) => setInviteForm({ ...inviteForm, role: e.target.value })}>
                    <option value="viewer">{t('Client viewer')}</option>
                    <option value="operator">{t('Client operator')}</option>
                    {isAdmin && <option value="admin">{t('Administrator')}</option>}
                  </select></div>
                <div className="flex items-end">
                  <button className={btnCls} onClick={async () => {
                    const r = await act(() => sendJson('/api/client/invites', 'POST', inviteForm));
                    if (r) setLastInvite(r);
                  }}>{t('Send invite')}</button></div>
              </div>
              {lastInvite && (
                <div className="text-xs space-y-1 p-3 rounded-xl bg-amber-500/10">
                  <div><b>{t('Invite link (shown once)')}</b>: <span className="font-mono break-all">{lastInvite.acceptPath}</span></div>
                  <div>{t('Email delivery')}: {lastInvite.delivery?.ok ? t('sent')
                    : `${t('not sent')} — ${lastInvite.delivery?.error || t('SMTP not configured')}`}</div>
                  {lastInvite.warning && <div className="font-bold">{lastInvite.warning}</div>}
                </div>
              )}
              <h3 className="font-bold text-sm">{t('Invitations')}</h3>
              {invites.length === 0 && <p className="text-xs">{t('No invitations yet.')}</p>}
              {invites.map((inv: any) => (
                <div key={inv.id} className="flex flex-wrap items-center gap-3 text-xs">
                  <span className="font-mono">{inv.email}</span>
                  <Badge text={inv.expired ? 'expired' : inv.status} tone="bg-slate-600 text-white" />
                  <span>{inv.role} · {inv.instanceId} · {t('expires')} {String(inv.expiresAt).slice(0, 10)}</span>
                  {inv.status === 'pending' && !inv.expired && (
                    <button className={ghostCls}
                      onClick={() => act(() => sendJson(`/api/client/invites/${inv.id}/revoke`, 'POST', {}), t('Invite revoked.'))}>
                      {t('Revoke')}</button>
                  )}
                </div>
              ))}
            </Card>
          )}
        </div>
      )}

      {tab === 'reports' && (
        <div className="space-y-6">
          <Card className="space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="font-black">{t('Client reports')}</h2>
              {isOperator && <button className={btnCls}
                onClick={() => act(() => sendJson('/api/additions/reports/generate', 'POST', {}), t('Report generated.'))}>
                {t('Generate report')}</button>}
            </div>
            {(!reports?.generated?.length) && <p className="text-xs">{t('No reports generated for your instance yet.')}</p>}
            {(reports?.generated || []).map((r: any) => (
              <div key={r.id} className="flex flex-wrap items-center gap-2 text-xs border-b border-slate-100 dark:border-gray-800 pb-2">
                <b>{r.client || r.instanceId}</b>
                <span>{String(r.generatedAt || '').slice(0, 10)} · {r.periodDays} {t('days')}</span>
                {['html', 'md', 'json', 'csv'].map((fmt) => (
                  <button key={fmt} className={ghostCls}
                    onClick={() => download(`/api/additions/reports/${r.id}.${fmt}`, `eyeofhorus-report-${r.id}.${fmt}`).catch((e) => setError(e.message))}>
                    {fmt.toUpperCase()}</button>
                ))}
              </div>
            ))}
          </Card>
          <Card className="space-y-3">
            <h2 className="font-black">{t('Support tickets (Horus Support)')}</h2>
            {supportStatus && supportStatus.status !== 'configured' && (
              <div className="text-xs p-3 rounded-xl bg-amber-500/10">
                {t('Horus Support is not configured yet. Tickets are stored here and stay visibly queued until the connection is set up.')}
                {supportStatus.missing?.length ? ` ${t('Missing')}: ${supportStatus.missing.join(', ')}` : ''}
              </div>
            )}
            {isOperator && (
              <div className="grid md:grid-cols-3 gap-3">
                <div><label className={labelCls}>{t('Subject')}</label>
                  <input className={inputCls} value={ticketForm.subject}
                    onChange={(e) => setTicketForm({ ...ticketForm, subject: e.target.value })} /></div>
                <div><label className={labelCls}>{t('Priority')}</label>
                  <select className={inputCls} value={ticketForm.priority}
                    onChange={(e) => setTicketForm({ ...ticketForm, priority: e.target.value })}>
                    {['low', 'normal', 'high', 'urgent'].map((p) => <option key={p} value={p}>{p}</option>)}
                  </select></div>
                <div><label className={labelCls}>{t('Description')}</label>
                  <input className={inputCls} value={ticketForm.description}
                    onChange={(e) => setTicketForm({ ...ticketForm, description: e.target.value })} /></div>
                <button className={btnCls}
                  onClick={() => act(() => sendJson('/api/support/tickets', 'POST', ticketForm), t('Ticket created.'))}>
                  {t('Create ticket')}</button>
              </div>
            )}
            {tickets.length === 0 && <p className="text-xs">{t('No support tickets for your instance.')}</p>}
            {tickets.map((tk: any) => (
              <div key={tk.id} className="text-xs border-b border-slate-100 dark:border-gray-800 pb-3 space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <b>{tk.subject}</b>
                  <Badge text={tk.status} tone="bg-indigo-600 text-white" />
                  <Badge text={tk.syncStatus} tone={syncTone(tk.syncStatus)} />
                  <span className="text-slate-500">{tk.priority} · {String(tk.createdAt).slice(0, 10)}
                    {tk.assignee ? ` · ${t('Assignee')}: ${tk.assignee}` : ''}</span>
                  <button className={ghostCls}
                    onClick={() => act(() => sendJson(`/api/support/tickets/${tk.id}/sync`, 'POST', {}), t('Sync attempted.'))}>
                    {t('Sync now')}</button>
                  {isOperator && (
                    <select aria-label={t('Ticket status')} className={inputCls + ' !w-auto'} value={tk.status}
                      onChange={(e) => act(() => sendJson(`/api/support/tickets/${tk.id}`, 'PATCH', { status: e.target.value }), t('Ticket updated.'))}>
                      {['open', 'in_progress', 'waiting', 'resolved', 'closed'].map((s) =>
                        <option key={s} value={s}>{s}</option>)}
                    </select>
                  )}
                </div>
                <p>{tk.description}</p>
                {tk.lastSyncError && <p className="text-amber-600 dark:text-amber-400">{tk.lastSyncError}</p>}
                {(tk.comments || []).map((c: any) => (
                  <p key={c.id} className="pl-3 border-l-2 border-slate-200 dark:border-gray-700">
                    <b>{c.author}</b> ({c.source}): {c.body}</p>
                ))}
                {isOperator && (
                  <div className="flex gap-2">
                    <input className={inputCls} placeholder={t('Add a comment')}
                      value={ticketComments[tk.id] || ''}
                      onChange={(e) => setTicketComments({ ...ticketComments, [tk.id]: e.target.value })} />
                    <button className={ghostCls}
                      onClick={() => act(() => sendJson(`/api/support/tickets/${tk.id}/comments`, 'POST',
                        { comment: ticketComments[tk.id] || '' }), t('Comment added.'))}>
                      {t('Comment')}</button>
                  </div>
                )}
              </div>
            ))}
          </Card>
        </div>
      )}

      {tab === 'soc' && (
        <div className="space-y-6">
          <Card className="space-y-3">
            <h2 className="font-black">{t('Analyst workload & queue')}</h2>
            {!workload ? <p className="text-xs">{t('No workload data.')}</p> : (<>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <Stat label="Open alerts" value={workload.queue.openAlerts} />
                <Stat label="Open cases" value={workload.queue.openCases} />
                <Stat label="SLA-breached cases" value={workload.queue.breachedCases} />
                <Stat label="Unassigned queue" value={workload.queue.unassigned} />
              </div>
              {workload.queue.oldestOpen && <p className="text-xs">{t('Oldest open item')}: {workload.queue.oldestOpen.kind} {workload.queue.oldestOpen.id} · {workload.queue.oldestOpen.ageMinutes} {t('minutes')}</p>}
              <div className="overflow-x-auto"><table className="w-full text-xs">
                <thead><tr className="text-left text-slate-500">
                  {[t('Analyst'), t('Open alerts'), t('Critical'), t('Open cases'), t('Breached'), t('Avg ack (min)')].map((h) =>
                    <th key={h} className="p-2">{h}</th>)}
                </tr></thead>
                <tbody>{workload.analysts.map((a: any) => (
                  <tr key={a.analyst} className="border-t border-slate-100 dark:border-gray-800">
                    <td className="p-2 font-bold">{a.analyst}</td><td className="p-2">{a.openAlerts}</td>
                    <td className="p-2">{a.criticalOpenAlerts}</td><td className="p-2">{a.openCases}</td>
                    <td className="p-2">{a.breachedCases}</td>
                    <td className="p-2">{a.avgAckMinutes ?? t('No data yet')}</td>
                  </tr>))}</tbody>
              </table></div>
              <p className="text-[11px] text-slate-500">{workload.note}</p>
            </>)}
          </Card>

          <Card className="space-y-3">
            <h2 className="font-black">{t('Shift handover')}</h2>
            {isOperator && (
              <div className="grid md:grid-cols-2 gap-3">
                <div><label className={labelCls}>{t('Shift')}</label>
                  <input className={inputCls} value={handoverForm.shift}
                    onChange={(e) => setHandoverForm({ ...handoverForm, shift: e.target.value })} /></div>
                <div><label className={labelCls}>{t('Summary')}</label>
                  <input className={inputCls} value={handoverForm.summary}
                    onChange={(e) => setHandoverForm({ ...handoverForm, summary: e.target.value })} /></div>
                <div><label className={labelCls}>{t('Open items (one per line)')}</label>
                  <textarea className={inputCls} rows={3} value={handoverForm.openItems}
                    onChange={(e) => setHandoverForm({ ...handoverForm, openItems: e.target.value })} /></div>
                <div><label className={labelCls}>{t('Watch items (one per line)')}</label>
                  <textarea className={inputCls} rows={3} value={handoverForm.watchItems}
                    onChange={(e) => setHandoverForm({ ...handoverForm, watchItems: e.target.value })} /></div>
                <button className={btnCls} onClick={() => act(() => sendJson('/api/soc/handover', 'POST', {
                  shift: handoverForm.shift, summary: handoverForm.summary,
                  openItems: handoverForm.openItems.split('\n'), watchItems: handoverForm.watchItems.split('\n'),
                }), t('Handover note saved.'))}>{t('Save handover note')}</button>
              </div>
            )}
            {handover.length === 0 && <p className="text-xs">{t('No handover notes yet.')}</p>}
            {handover.map((n: any) => (
              <div key={n.id} className="text-xs border-b border-slate-100 dark:border-gray-800 pb-3 space-y-1">
                <b>{n.shift}</b> · {n.createdBy} · {String(n.createdAt).slice(0, 16).replace('T', ' ')}
                <p>{n.summary}</p>
                <p className="text-slate-500">{t('Queue at handover')}: {n.snapshot.openCases} {t('open cases')},
                  {' '}{n.snapshot.breachedCases} {t('breached')}, {n.snapshot.openAlerts} {t('open alerts')},
                  {' '}{n.snapshot.unassignedAlerts} {t('unassigned')}</p>
                {(n.openItems || []).map((i: string, idx: number) => <p key={idx}>• {i}</p>)}
                {(n.watchItems || []).map((i: string, idx: number) => <p key={idx}>👁 {i}</p>)}
                <p>{t('Acknowledged by')}: {(n.acknowledgedBy || []).map((a: any) => a.by).join(', ') || t('nobody yet')}
                  {isOperator && <button className={ghostCls + ' ml-2'}
                    onClick={() => act(() => sendJson(`/api/soc/handover/${n.id}/ack`, 'POST', {}), t('Handover acknowledged.'))}>
                    {t('Acknowledge')}</button>}</p>
              </div>
            ))}
          </Card>

          <Card className="space-y-3">
            <h2 className="font-black">{t('Case templates')}</h2>
            <div className="grid md:grid-cols-3 gap-3">
              {(['host', 'user', 'subject'] as const).map((key) => (
                <div key={key}><label className={labelCls}>{`{{${key}}}`}</label>
                  <input className={inputCls} value={templateVars[key]}
                    onChange={(e) => setTemplateVars({ ...templateVars, [key]: e.target.value })} /></div>
              ))}
            </div>
            {templates.map((tpl: any) => (
              <div key={tpl.id} className="flex flex-wrap items-center gap-2 text-xs border-b border-slate-100 dark:border-gray-800 pb-2">
                <b>{tpl.name}</b><Badge text={tpl.priority} tone="bg-indigo-600 text-white" />
                {tpl.builtin && <Badge text={t('Built-in')} tone="bg-slate-600 text-white" />}
                <span className="text-slate-500">{(tpl.checklist || []).length} {t('checklist steps')}</span>
                {isOperator && <button className={ghostCls}
                  onClick={() => act(() => sendJson(`/api/soc/case-templates/${tpl.id}/instantiate`, 'POST',
                    { variables: templateVars }), t('Case created from template.'))}>
                  {t('Create case')}</button>}
              </div>
            ))}
            {isOperator && (
              <div className="grid md:grid-cols-2 gap-3 pt-2">
                <div><label className={labelCls}>{t('Template name')}</label>
                  <input className={inputCls} value={templateForm.name}
                    onChange={(e) => setTemplateForm({ ...templateForm, name: e.target.value })} /></div>
                <div><label className={labelCls}>{t('Priority')}</label>
                  <select className={inputCls} value={templateForm.priority}
                    onChange={(e) => setTemplateForm({ ...templateForm, priority: e.target.value })}>
                    {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((p) => <option key={p}>{p}</option>)}
                  </select></div>
                <div><label className={labelCls}>{t('Title template')}</label>
                  <input className={inputCls} value={templateForm.titleTemplate}
                    onChange={(e) => setTemplateForm({ ...templateForm, titleTemplate: e.target.value })} /></div>
                <div><label className={labelCls}>{t('Checklist (one per line)')}</label>
                  <textarea className={inputCls} rows={3} value={templateForm.checklist}
                    onChange={(e) => setTemplateForm({ ...templateForm, checklist: e.target.value })} /></div>
                <button className={btnCls} onClick={() => act(() => sendJson('/api/soc/case-templates', 'POST', {
                  ...templateForm, checklist: templateForm.checklist.split('\n'),
                }), t('Template saved.'))}>{t('Save template')}</button>
              </div>
            )}
          </Card>

          <Card className="space-y-3">
            <h2 className="font-black">{t('Case evidence & checklist')}</h2>
            <select aria-label={t('Case')} className={inputCls} value={selectedCase}
              onChange={(e) => setSelectedCase(e.target.value)}>
              <option value="">{t('Select a case')}</option>
              {cases.map((c: any) => <option key={c.id} value={c.id}>{c.id} — {c.title}</option>)}
            </select>
            {selectedCase && (() => {
              const found = cases.find((c: any) => c.id === selectedCase);
              return (<div className="space-y-3">
                {(found?.checklist || []).map((item: any, idx: number) => (
                  <label key={idx} className="flex items-center gap-2 text-xs">
                    <input type="checkbox" checked={!!item.done} disabled={!isOperator}
                      onChange={(e) => act(() => sendJson(
                        `/api/soc/cases/${encodeURIComponent(selectedCase)}/checklist/${idx}`, 'POST',
                        { done: e.target.checked }))} />
                    <span className={item.done ? 'line-through text-slate-400' : ''}>{item.item}</span>
                    {item.doneBy && <span className="text-slate-500">{item.doneBy}</span>}
                  </label>
                ))}
                {isOperator && (
                  <div><label className={labelCls}>{t('Attach evidence file (max 1 MB, SHA-256 recorded)')}</label>
                    <input type="file" className="text-xs" onChange={async (e) => {
                      const file = e.target.files?.[0];
                      if (!file) return;
                      const buf = new Uint8Array(await file.arrayBuffer());
                      let binary = '';
                      buf.forEach((b) => { binary += String.fromCharCode(b); });
                      const r = await act(() => sendJson(
                        `/api/soc/cases/${encodeURIComponent(selectedCase)}/evidence`, 'POST', {
                          filename: file.name, contentType: file.type || 'application/octet-stream',
                          contentBase64: btoa(binary),
                        }), t('Evidence attached.'));
                      if (r) loadEvidence(selectedCase);
                    }} /></div>
                )}
                {evidence.length === 0 && <p className="text-xs">{t('No evidence attached to this case.')}</p>}
                {evidence.map((ev: any) => (
                  <div key={ev.id} className="flex flex-wrap items-center gap-2 text-xs">
                    <b>{ev.filename}</b><span>{ev.sizeBytes} B</span>
                    <span className="font-mono break-all">sha256:{ev.sha256}</span>
                    <span className="text-slate-500">{ev.uploadedBy}</span>
                    <button className={ghostCls}
                      onClick={() => download(`/api/soc/evidence/${ev.id}/download`, ev.filename).catch((err) => setError(err.message))}>
                      {t('Download')}</button>
                  </div>
                ))}
              </div>);
            })()}
          </Card>

          <Card className="space-y-3">
            <h2 className="font-black">{t('SLA escalation automation')}</h2>
            {slaForm && (
              <div className="grid md:grid-cols-4 gap-3">
                <div><label className={labelCls}>{t('Escalate to (owner/assignee)')}</label>
                  <input className={inputCls} value={slaForm.escalateTo || ''} disabled={!isAdmin}
                    onChange={(e) => setSlaForm({ ...slaForm, escalateTo: e.target.value })} /></div>
                <div><label className={labelCls}>{t('At-risk window (minutes)')}</label>
                  <input type="number" className={inputCls} value={slaForm.atRiskMinutes ?? 60} disabled={!isAdmin}
                    onChange={(e) => setSlaForm({ ...slaForm, atRiskMinutes: Number(e.target.value) })} /></div>
                <label className="flex items-center gap-2 text-xs">
                  <input type="checkbox" checked={slaForm.enabled !== false} disabled={!isAdmin}
                    onChange={(e) => setSlaForm({ ...slaForm, enabled: e.target.checked })} />{t('Enabled')}</label>
                <label className="flex items-center gap-2 text-xs">
                  <input type="checkbox" checked={slaForm.dispatch !== false} disabled={!isAdmin}
                    onChange={(e) => setSlaForm({ ...slaForm, dispatch: e.target.checked })} />{t('Dispatch to alert channels')}</label>
              </div>
            )}
            <div className="flex gap-2">
              {isAdmin && <button className={btnCls}
                onClick={() => act(() => sendJson('/api/soc/sla-policy', 'PUT', slaForm), t('SLA policy saved.'))}>
                {t('Save SLA policy')}</button>}
              {isOperator && <button className={ghostCls}
                onClick={() => act(() => sendJson('/api/soc/sla/run', 'POST', {}), t('SLA sweep complete.'))}>
                {t('Run SLA sweep now')}</button>}
            </div>
            {(sla?.escalations || []).length === 0 && <p className="text-xs">{t('No SLA escalations recorded yet.')}</p>}
            {(sla?.escalations || []).map((esc: any) => (
              <div key={esc.id} className="text-xs border-b border-slate-100 dark:border-gray-800 pb-2">
                <Badge text={esc.stage} tone={esc.stage === 'breached' ? 'bg-red-600 text-white' : 'bg-amber-500 text-slate-950'} />{' '}
                {esc.kind} {esc.recordId} · {esc.slaTimer} · {t('owner')}: {esc.owner || t('Unassigned')}
                <div className="text-slate-500">{esc.dispatchNote}</div>
              </div>
            ))}
          </Card>
        </div>
      )}

      {tab === 'mitre' && (
        <div className="space-y-6">
          {!mitre ? <Card>{t('No coverage data.')}</Card> : (<>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <Stat label="Library rules" value={mitre.library.rules} />
              <Stat label="Installed in your instance" value={mitre.library.installedInScope} />
              <Stat label="Techniques covered" value={`${mitre.summary.techniquesCovered}/${mitre.summary.techniquesReferenced}`} />
              <Stat label="Tactics with coverage" value={`${mitre.summary.tacticsCovered}/14`} />
            </div>
            {mitre.summary.tacticsGap.length > 0 && (
              <div className="text-xs p-3 rounded-xl bg-red-500/10">
                <b>{t('Coverage gaps (no library or installed rule)')}</b>: {mitre.summary.tacticsGap.join(', ')}
              </div>
            )}
            <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
              {mitre.tactics.map((tac: any) => (
                <Card key={tac.tactic} className="space-y-2">
                  <div className="flex items-center justify-between">
                    <h3 className="font-black text-sm">{tac.tactic}</h3>
                    <Badge text={tac.status} tone={tac.status === 'covered' ? 'bg-emerald-600 text-white'
                      : tac.status === 'partial' ? 'bg-amber-500 text-slate-950' : 'bg-red-600 text-white'} />
                  </div>
                  {tac.techniques.length === 0 && <p className="text-xs text-slate-500">{t('No rule references this tactic.')}</p>}
                  {tac.techniques.map((tech: any) => (
                    <div key={tech.technique} className="text-xs">
                      <Badge text={tech.technique} tone={tech.status === 'covered' ? 'bg-emerald-600 text-white'
                        : tech.status === 'library-available-not-installed' ? 'bg-amber-500 text-slate-950'
                        : 'bg-slate-600 text-white'} />{' '}
                      <span>{tech.installedRules[0] || tech.libraryRules[0] || t('Observed on alerts only')}</span>
                      {tech.observedAlerts > 0 && <span className="text-slate-500"> · {tech.observedAlerts} {t('alerts')}</span>}
                    </div>
                  ))}
                </Card>
              ))}
            </div>
            <p className="text-[11px] text-slate-500">{mitre.note}</p>
          </>)}
        </div>
      )}
    </div>
  );
}
