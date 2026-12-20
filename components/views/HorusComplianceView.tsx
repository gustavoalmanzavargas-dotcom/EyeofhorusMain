import React, { useState, useEffect } from 'react';
import {
  ShieldCheck, Download, Loader2, Play, FileText, Sparkles, CheckCircle, AlertTriangle, Clock,
} from 'lucide-react';
import { PageHeader } from '../UI';
import { t } from '../../services/i18n';
import { api, authFetch } from '../../services/api';

// Built-in compliance automation: select framework(s) -> scan the whole
// host/system -> gap list -> one-click "I can do that for you" remediation
// (with approval) -> generate all compliance documentation.
// All figures come from the real scan API; NOT ASSESSED means no evidence
// was collected. Nothing here claims certification.
export const HorusComplianceView: React.FC = () => {
  const [status, setStatus] = useState<any>(null);
  const [selected, setSelected] = useState<string[]>(['soc2', 'iso27001']);
  const [scan, setScan] = useState<any>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [guidance, setGuidance] = useState<Record<string, string>>({});
  const [showAllChecks, setShowAllChecks] = useState(false);

  const load = async () => {
    try {
      const s = await api.getComplianceStatus();
      setStatus(s);
      if (s.latestScan && !scan) {
        // Latest scan detail (checks/gaps) for display.
        const scansRes = await authFetch('/api/compliance/scans/' + s.latestScan.id).catch(() => null);
        if (scansRes?.ok) setScan(await scansRes.json());
      }
    } catch (e: any) {
      setMessage(`Failed to load compliance status: ${e?.message || e}`);
    }
  };
  useEffect(() => { load(); }, []);

  const toggle = (id: string) =>
    setSelected((prev) => (prev.includes(id) ? prev.filter((f) => f !== id) : [...prev, id]));

  const runScan = async () => {
    if (!selected.length) { setMessage(t('Select at least one framework first.')); return; }
    setBusy('scan'); setMessage(null);
    try {
      const result = await api.runComplianceScan(selected);
      setScan(result);
      setMessage(`Scan complete on ${result.host.hostname}: ${result.checks.filter((c: any) => c.status === 'PASS').length} PASS, ${result.checks.filter((c: any) => c.status === 'FAIL').length} FAIL, ${result.checks.filter((c: any) => c.status === 'NOT_ASSESSED').length} NOT ASSESSED. ${result.host.scope}`);
      await load();
    } catch (e: any) { setMessage(`Scan failed: ${e?.message || e}`); }
    finally { setBusy(null); }
  };

  const remediate = async (check: any) => {
    const ok = window.confirm(
      `I can do that for you — approve this change?\n\n${check.title}\n${check.remediation.description}\n\nThis changes real console/host configuration and is audit-logged. The check is re-run afterwards to verify.`,
    );
    if (!ok) return;
    setBusy(check.id); setMessage(null);
    try {
      const r = await api.remediateCompliance(check.id);
      setMessage(`${r.remediation.detail} Verification: ${r.remediation.verification.status} — ${r.remediation.verification.evidence} Re-run the scan to refresh the gap list.`);
      await load();
    } catch (e: any) { setMessage(`Remediation not executed: ${e?.message || e}`); }
    finally { setBusy(null); }
  };

  const askGuidance = async (check: any) => {
    setBusy('guide-' + check.id);
    try {
      const r = await api.getComplianceGuidance(check.id);
      setGuidance((g) => ({ ...g, [check.id]: `${r.source === 'gemini' ? 'AI guidance (Gemini)' : 'Built-in guidance (no AI key configured)'}: ${r.guidance}` }));
    } catch (e: any) {
      setGuidance((g) => ({ ...g, [check.id]: `Guidance unavailable: ${e?.message || e}` }));
    } finally { setBusy(null); }
  };

  const generateDocs = async () => {
    setBusy('docs'); setMessage(null);
    try {
      const r = await api.generateComplianceDocs(selected.length ? selected : (scan?.frameworks || ['soc2']));
      setMessage(`Documentation pack generated (${r.pack.files.length} files: policies, evidence pack, gap & readiness reports, CSV). Drafts pending human approval — download below.`);
      await load();
    } catch (e: any) { setMessage(`Documentation not generated: ${e?.message || e}`); }
    finally { setBusy(null); }
  };

  const attest = async (framework: string, control: any) => {
    const note = window.prompt(
      `Record a self-attestation for ${control.id} ${control.title}?\nIt will be labelled self-reported/unverified in every report.\nDescribe the evidence (where it lives):`,
    );
    if (!note) return;
    try {
      await api.attestCompliance(framework, control.id, note);
      setMessage(`Self-attestation recorded for ${control.id} (unverified). Re-run the scan to refresh coverage.`);
      await load();
    } catch (e: any) { setMessage(`Attestation not recorded: ${e?.message || e}`); }
  };

  const frameworks = status?.frameworks || [];
  const gaps = (scan?.checks || []).filter(
    (c: any) => c.status !== 'PASS' && (scan.frameworks || []).some((fw: string) => c.mappings[fw]),
  );
  const statusBadge = (s: string) =>
    s === 'PASS'
      ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300 border-emerald-300 dark:border-emerald-800'
      : s === 'FAIL'
        ? 'bg-red-100 dark:bg-red-950 text-red-800 dark:text-red-300 border-red-300 dark:border-red-800'
        : 'bg-amber-100 dark:bg-amber-950 text-amber-800 dark:text-amber-300 border-amber-300 dark:border-amber-800';

  return (
    <div className="p-8 space-y-6">
      <PageHeader title="HORUS COMPLIANCE — Security Framework Audit Dashboard">
        <div className="flex items-center space-x-2">
          <button
            onClick={() => api.downloadComplianceFile('/api/compliance/export.csv', 'compliance-gap-register.csv')
              .catch((e: any) => setMessage(`Export unavailable: ${e?.message || e}`))}
            className="bg-emerald-600 hover:bg-emerald-500 text-white font-bold py-2.5 px-4 rounded-xl flex items-center text-xs shadow-md shadow-emerald-600/30 transition-all hover:scale-[1.01]"
          >
            <Download size={15} className="mr-1.5" /> {t('Export Audit Report')}
          </button>
          <button
            onClick={generateDocs} disabled={busy === 'docs' || !scan}
            className="bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-bold py-2.5 px-4 rounded-xl flex items-center text-xs shadow-md shadow-indigo-600/30 transition-all hover:scale-[1.01]"
          >
            {busy === 'docs' ? <Loader2 size={15} className="mr-1.5 animate-spin" /> : <FileText size={15} className="mr-1.5" />}
            {t('Generate All Documentation')}
          </button>
        </div>
      </PageHeader>

      <div className="bg-white dark:bg-gray-900 rounded-2xl border border-slate-200 dark:border-gray-800 p-6 shadow-xl space-y-4">
        <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-wider flex items-center">
          <ShieldCheck size={18} className="mr-2 text-indigo-500" /> {t('1. Select framework(s) & scan the whole host/system')}
        </h3>
        <div className="flex flex-wrap gap-2">
          {frameworks.map((f: any) => (
            <button
              key={f.id} onClick={() => toggle(f.id)} title={`${f.version} — ${f.description}`}
              className={`px-3 py-2 rounded-xl text-xs font-bold border transition-all ${selected.includes(f.id)
                ? 'bg-indigo-600 text-white border-indigo-600'
                : 'bg-slate-50 dark:bg-gray-950 text-slate-700 dark:text-gray-300 border-slate-200 dark:border-gray-800'}`}
            >
              {f.name}
            </button>
          ))}
        </div>
        <div className="flex items-center space-x-3">
          <button
            onClick={runScan} disabled={busy === 'scan'}
            className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-bold py-2.5 px-5 rounded-xl flex items-center text-xs shadow-md shadow-emerald-600/30 transition-all hover:scale-[1.01]"
          >
            {busy === 'scan' ? <Loader2 size={15} className="mr-1.5 animate-spin" /> : <Play size={15} className="mr-1.5" />}
            {busy === 'scan' ? t('Scanning host…') : t('Run Compliance Scan')}
          </button>
          <span className="text-[11px] text-slate-500 dark:text-gray-400">
            {t('Evidence-based checks on this host + agent-reported inventory. NOT ASSESSED = no evidence collected, never a guessed score.')}
            {status && !status.aiConfigured ? t(' AI guidance: not configured (set GEMINI_API_KEY); built-in guidance is used and labelled.') : ''}
          </span>
        </div>
        {message && (
          <p className="text-xs text-slate-700 dark:text-gray-200 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl p-3">{message}</p>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
        {frameworks.map((f: any) => {
          const s = scan?.summary?.[f.id] || f.summary;
          const assessed = !!s;
          return (
            <div key={f.id} className="p-6 bg-white dark:bg-gray-900 rounded-2xl border border-slate-200 dark:border-gray-800 shadow-xl space-y-3 text-center">
              <span className="text-xs font-bold text-slate-500 dark:text-gray-400 uppercase tracking-wider block">{f.name}</span>
              <p className="text-4xl font-black text-emerald-500 dark:text-emerald-400">
                {assessed ? (s.readinessPercent === null ? 'n/a' : `${s.readinessPercent}%`) : t('No data yet')}
              </p>
              <span className="text-[11px] font-mono text-slate-500 dark:text-gray-400 block">
                {assessed
                  ? `${s.pass} pass · ${s.fail} gaps · ${s.notAssessed} not assessed · coverage ${s.coveragePercent}%`
                  : t('No controls assessed yet')}
              </span>
              <span className={`inline-block px-3 py-1 rounded-full text-[10px] font-black border ${statusBadge(assessed ? (s.fail ? 'FAIL' : 'PASS') : 'NOT_ASSESSED')}`}>
                {assessed ? (s.fail ? `${s.fail} ${t('GAPS TO CLOSE')}` : t('NO AUTOMATED GAPS')) : t('NOT ASSESSED')}
              </span>
              {assessed && s.stalePass > 0 && (
                <span className="block text-[11px] font-bold text-amber-600 dark:text-amber-400">
                  {s.stalePass} {t('PASS result(s) rest on expired evidence — re-run the scan')}
                </span>
              )}
            </div>
          );
        })}
      </div>

      {scan && (
        <div className="bg-white dark:bg-gray-900 rounded-2xl border border-slate-200 dark:border-gray-800 p-6 shadow-xl space-y-4">
          <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-wider flex items-center">
            <AlertTriangle size={18} className="mr-2 text-indigo-500" />
            {t('2. What must be done — gap list')} ({gaps.length}) · {scan.host.hostname} · {new Date(scan.finishedAt).toLocaleString()}
          </h3>
          <p className="text-[11px] text-slate-500 dark:text-gray-400">{scan.host.scope}</p>
          {gaps.length === 0 && <p className="text-xs text-emerald-600 dark:text-emerald-400 flex items-center"><CheckCircle size={14} className="mr-1.5" /> {t('No automated gaps in the selected frameworks. Manual-only controls below still require human evidence.')}</p>}
          <div className="space-y-3">
            {gaps.map((c: any) => (
              <div key={c.id} className="p-4 bg-slate-50 dark:bg-gray-950 rounded-xl border border-slate-200 dark:border-gray-800 text-xs space-y-2">
                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-2">
                    <span className="font-mono font-bold text-indigo-600 dark:text-indigo-400">{c.severity.toUpperCase()}</span>
                    <span className="font-bold text-slate-900 dark:text-white">{c.title}</span>
                  </div>
                  <span className={`px-2.5 py-1 rounded-full font-extrabold text-[10px] border shrink-0 ${statusBadge(c.status)}`}>{c.status}</span>
                </div>
                <p className="text-slate-500 dark:text-gray-400 text-[11px]">{c.evidence}{c.detail ? ` ${c.detail}` : ''}</p>
                <p className="text-[11px] font-mono text-slate-500 dark:text-gray-400">
                  {Object.entries(c.mappings).filter(([fw]) => scan.frameworks.includes(fw))
                    .map(([fw, cs]: any) => `${fw}: ${cs.join(', ')}`).join(' · ')}
                </p>
                {guidance[c.id] && <p className="text-[11px] text-slate-700 dark:text-gray-200 whitespace-pre-wrap">{guidance[c.id]}</p>}
                <div className="flex items-center space-x-2">
                  {c.remediation.kind === 'automated' ? (
                    <button
                      onClick={() => remediate(c)} disabled={busy === c.id}
                      className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-bold py-2 px-3 rounded-xl flex items-center text-[11px] shadow-md shadow-emerald-600/30 transition-all"
                    >
                      {busy === c.id ? <Loader2 size={13} className="mr-1 animate-spin" /> : <Sparkles size={13} className="mr-1" />}
                      {t('I can do that for you')}
                    </button>
                  ) : (
                    <span className="px-2.5 py-1 rounded-full bg-amber-100 dark:bg-amber-950 text-amber-800 dark:text-amber-300 font-extrabold text-[10px] border border-amber-300 dark:border-amber-800">
                      {t('MANUAL ACTION REQUIRED')} — {c.remediation.label}
                    </span>
                  )}
                  <button
                    onClick={() => askGuidance(c)} disabled={busy === 'guide-' + c.id}
                    className="bg-slate-100 dark:bg-gray-800 hover:bg-slate-200 dark:hover:bg-gray-700 text-slate-700 dark:text-gray-200 font-bold py-2 px-3 rounded-xl text-[11px] transition-all"
                  >
                    {t('How do I fix this?')}
                  </button>
                </div>
              </div>
            ))}
          </div>

          <button onClick={() => setShowAllChecks((v) => !v)} className="text-xs font-bold text-indigo-600 dark:text-indigo-400">
            {showAllChecks ? t('Hide') : t('Show')} {t('all checks & evidence')} ({scan.checks.length})
          </button>
          {showAllChecks && (
            <div className="space-y-3">
              {scan.checks.map((c: any) => (
                <div key={c.id} className="p-4 bg-slate-50 dark:bg-gray-950 rounded-xl border border-slate-200 dark:border-gray-800 flex items-center justify-between text-xs">
                  <div className="space-y-0.5">
                    <div className="flex items-center space-x-2">
                      <span className="font-mono font-bold text-indigo-600 dark:text-indigo-400">{c.id}</span>
                      <span className="font-bold text-slate-900 dark:text-white">{c.title}</span>
                    </div>
                    <p className="text-slate-500 dark:text-gray-400 text-[11px]">{c.evidence}</p>
                  </div>
                  <span className={`px-2.5 py-1 rounded-full font-extrabold text-[10px] border shrink-0 ${statusBadge(c.status)}`}>{c.status}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {scan && (
        <div className="bg-white dark:bg-gray-900 rounded-2xl border border-slate-200 dark:border-gray-800 p-6 shadow-xl space-y-4">
          <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-wider flex items-center">
            <Clock size={18} className="mr-2 text-indigo-500" /> {t('Manual-only controls (human evidence / auditor required)')}
          </h3>
          {(scan.frameworks || []).map((fw: string) => (
            <div key={fw} className="space-y-2">
              <p className="text-xs font-black text-slate-900 dark:text-white uppercase">{fw}</p>
              <ManualControls framework={fw} attestations={status?.attestations || []} onAttest={attest} />
            </div>
          ))}
        </div>
      )}

      {status?.docPacks?.length > 0 && (
        <div className="bg-white dark:bg-gray-900 rounded-2xl border border-slate-200 dark:border-gray-800 p-6 shadow-xl space-y-4">
          <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-wider flex items-center">
            <FileText size={18} className="mr-2 text-indigo-500" /> {t('3. Generated compliance documentation')}
          </h3>
          {status.docPacks.slice(0, 3).map((pack: any) => (
            <div key={pack.id} className="space-y-2">
              <p className="text-[11px] font-mono text-slate-500 dark:text-gray-400">
                Pack {pack.id} · {new Date(pack.generatedAt).toLocaleString()} · frameworks: {pack.frameworks.join(', ')} · drafts pending human approval
              </p>
              <div className="flex flex-wrap gap-2">
                {pack.files.map((file: string) => (
                  <button
                    key={file}
                    onClick={() => api.downloadComplianceFile(`/api/compliance/docs/${pack.id}/${file}`, file)
                      .catch((e: any) => setMessage(`Download failed: ${e?.message || e}`))}
                    className="bg-slate-100 dark:bg-gray-800 hover:bg-slate-200 dark:hover:bg-gray-700 text-slate-700 dark:text-gray-200 font-bold py-1.5 px-3 rounded-xl text-[11px] flex items-center transition-all"
                  >
                    <Download size={12} className="mr-1" /> {file}
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

// Manual controls are fetched from the frameworks endpoint (catalog), so the
// UI never hardcodes control lists.
const ManualControls: React.FC<{ framework: string; attestations: any[]; onAttest: (fw: string, c: any) => void }> = ({ framework, attestations, onAttest }) => {
  const [controls, setControls] = useState<any[]>([]);
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await authFetch('/api/compliance/frameworks');
        if (!res.ok) return;
        const data = await res.json();
        if (!cancelled) setControls(data.manualControls?.[framework] || []);
      } catch { /* leave empty */ }
    })();
    return () => { cancelled = true; };
  }, [framework]);
  return (
    <div className="space-y-2">
      {controls.map((c: any) => {
        const att = attestations.find((a) => a.framework === framework && a.controlId === c.id);
        return (
          <div key={c.id} className="p-3 bg-slate-50 dark:bg-gray-950 rounded-xl border border-slate-200 dark:border-gray-800 flex items-center justify-between text-xs">
            <div className="space-y-0.5">
              <span className="font-mono font-bold text-indigo-600 dark:text-indigo-400">{c.id}</span>{' '}
              <span className="font-bold text-slate-900 dark:text-white">{c.title}</span>
              <p className="text-slate-500 dark:text-gray-400 text-[11px]">{att ? `Self-attested by ${att.actor}: ${att.note} (unverified)` : c.guidance}</p>
            </div>
            {att ? (
              <span className="px-2.5 py-1 rounded-full bg-amber-100 dark:bg-amber-950 text-amber-800 dark:text-amber-300 font-extrabold text-[10px] border border-amber-300 dark:border-amber-800 shrink-0">{t('SELF-ATTESTED')}</span>
            ) : (
              <button onClick={() => onAttest(framework, c)} className="bg-slate-100 dark:bg-gray-800 hover:bg-slate-200 dark:hover:bg-gray-700 text-slate-700 dark:text-gray-200 font-bold py-1.5 px-3 rounded-xl text-[11px] shrink-0 transition-all">
                {t('Record attestation')}
              </button>
            )}
          </div>
        );
      })}
    </div>
  );
};
