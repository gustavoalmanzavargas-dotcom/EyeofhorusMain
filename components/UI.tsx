import React, { useEffect, useId, useRef, useState } from 'react';
import { Loader2, XCircle, ArrowLeft, CheckCircle, Info, X } from 'lucide-react';
import { TOAST_EVENT, ToastEvent } from '../services/toast';
import { t, useLanguage } from '../services/i18n';

export const LoadingSpinner: React.FC = () => {
  useLanguage();
  return (
    <div className="flex items-center justify-center h-full w-full" role="status" aria-label={t('Loading')}>
      <Loader2 className="animate-spin text-[#007aff]" size={48} aria-hidden="true" />
    </div>
  );
};

// Phase 57 shared loading / empty partials: one honest presentation
// for "still loading" and "loaded, nothing here" so views stop
// hand-rolling spinners and blank panels. Same design tokens as the
// rest of the console; no layout or styling change to existing views
// that do not opt in.
export const LoadingState: React.FC<{ label?: string }> = ({ label }) => {
  useLanguage();
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-10 w-full"
      role="status" aria-live="polite" aria-label={label || t('Loading')}>
      <Loader2 className="animate-spin text-[#007aff]" size={28} aria-hidden="true" />
      <p className="text-xs font-semibold text-slate-500 dark:text-gray-400">
        {label || t('Loading…')}
      </p>
    </div>
  );
};

export const EmptyState: React.FC<{
  title?: string; message?: string; children?: React.ReactNode;
}> = ({ title, message, children }) => {
  useLanguage();
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-6 px-6 w-full text-center"
      role="status">
      <Info className="text-slate-400 dark:text-gray-500" size={28} aria-hidden="true" />
      <p className="text-sm font-bold text-slate-700 dark:text-gray-200">
        {title || t('Nothing here yet')}
      </p>
      {message && (
        <p className="text-xs text-slate-500 dark:text-gray-400 max-w-sm">{message}</p>
      )}
      {children}
    </div>
  );
};

export const ErrorDisplay: React.FC<{ message: string }> = ({ message }) => {
  useLanguage();
  return (
    <div role="alert" className="flex flex-col items-center justify-center h-full w-full bg-red-500/10 dark:bg-red-900/20 text-red-700 dark:text-red-300 p-8 rounded-2xl border border-red-200 dark:border-red-900/30">
      <XCircle size={48} className="mb-4 text-red-600 dark:text-red-400" />
      <h3 className="text-xl font-bold">{t('An Error Occurred')}</h3>
      <p className="text-sm mt-1">{message}</p>
    </div>
  );
};


// Phase 62: every page gets the sidebar's clear title + one plain
// purpose line (approved Apple design), whatever legacy title the
// view passes. No shouty jargon titles reach the screen.
const PAGE_META: Record<string, [string, string]> = {
  'Dashboard': ['Dashboard', 'Your security at a glance — what needs attention first.'],
  'HORUS SOC — Analyst Incident Queues & Case Management': ['SOC', 'What needs attention first: severity 7+ needs Gustavo, severity 1–6 is handled by AI.'],
  'HORUS SIEM': ['SIEM', 'Live log and event stream, sources and ingestion health. Nothing here is simulated.'],
  'HORUS INCIDENT GRAPH — Cross-Domain Correlated Attack Graph': ['Incidents', 'Related alerts grouped into incidents so you see the whole attack.'],
  'Cases': ['Cases', 'Analyst case work: owner, status and SLA.'],
  'Security Events Log': ['Hunt', 'Search alerts and events to hunt for threats.'],
  'HORUS AUTOMATE — SOAR Visual Playbook Engine': ['Automation', 'Playbooks that respond automatically when their trigger fires.'],
  'Vulnerability Management & CVEs': ['Exposure', 'Known vulnerabilities and CVEs on your assets, worst first.'],
  'Assets': ['Assets', 'Everything Horus knows about: devices, software and owners.'],
  'Agents Management': ['Endpoints / Sentinel', 'Enrolled endpoints and Sentinel agent health. Enroll an endpoint to begin.'],
  'Client Portal & SOC Operations': ['Clients', 'Client workspaces and their endpoints. Each client sees only its own.'],
  'Web Threat Shield, DNS Filtering & Threat Intel Hash Database': ['Intelligence', 'Threat intelligence: feeds, blocklists and the web/DNS shield.'],
  'Threat Map': ['Threat Map', 'Real verified threat feeds on a map.'],
  'HORUS COMPLIANCE — Security Framework Audit Dashboard': ['Compliance', 'Framework readiness evidence — NOT ASSESSED until evidenced, never a certification.'],
  'Enterprise Integrations': ['Integrations', 'Connect Horus to your suite apps, email and external tools.'],
  'HORUS ORACLE — AI Security Assistant & Root Cause Summarizer': ['Oracle', 'Ask Horus AI about your security data. Horus-system only; ticketing is HorusSupport.'],
  'Reports': ['Reports', 'Generate and download reports from real stored data.'],
  'Billing': ['Billing', 'Per-endpoint plan, 2-month trial and invoices. No free tier, no 15-device lock in Horus.'],
  'User Account Management': ['Users', 'People who can sign in, and their roles.'],
  'System Configuration': ['Settings', 'Server and console configuration.'],
  'Help': ['Help', 'Guides and support.'],
  'HORUS SEARCH & ANALYTICS — Enterprise Distributed Security Query Engine': ['Horus Search & HQL', 'Search all stored security data with HQL.'],
  'HORUS INVESTIGATION TIMELINE — Unified Chronological Threat Workspace': ['Investigation Timeline', 'Everything that happened, in time order, for one investigation.'],
  'HORUS ATTACK DISCOVERY & ML SECURITY ANALYTICS': ['Attack Discovery & ML', 'Patterns the AI found across your alerts. Severity 1–6 AI, 7+ Gustavo.'],
  'HORUS ENTITY ANALYTICS & UEBA — Behavioral Risk Scoring & Peer Group Baselines': ['Entity Analytics & UEBA', 'Risk scores for users and hosts versus their normal behaviour.'],
  'HORUS LIVE QUERY — Real-Time Fleet Osquery Interrogation Engine': ['Live Query', 'Ask enrolled endpoints a question right now and see real answers.'],
  'HORUS DETECTION ENGINE & DETECTION-AS-CODE (DAC)': ['Detections & Code', 'Detection rules as code: write, test and deploy them.'],
  'ALERT SUPPRESSION, SECURITY EXCEPTIONS & INGESTION FILTERING': ['Suppression & Filters', 'What Horus intentionally does not alert on, and why.'],
  'HORUS VISUALIZE & SOC DASHBOARD SUITE': ['Horus Visualize', 'Charts and dashboards built from your stored data.'],
  'DATA MANAGEMENT, INGESTION HEALTH & RETENTION LIFECYCLE': ['Data Health & Schema', 'Is data arriving, is it healthy, and how long is it kept?'],
  'CYVERAX SECURITY CONTENT PACKS & MARKETPLACE': ['Content Marketplace', 'Ready-made detection and compliance content packs.'],
  'File Integrity Monitoring (FIM)': ['File Integrity (FIM)', 'Files that changed on enrolled endpoints.'],
  'MITRE ATT&CK Framework Analysis': ['MITRE ATT&CK Matrix', 'Which attacker techniques your alerts map to.'],
  'SCA - CIS Hardening & Security Configuration Assessment': ['SCA CIS Hardening', 'Configuration hardening checks against CIS benchmarks.'],
  'Persistent Footholds & Ransomware Canary Traps': ['Footholds & Canaries', 'Persistence mechanisms and ransomware canary traps.'],
  'Role-Based Access Control (RBAC)': ['Roles & RBAC', 'What each role is allowed to do.'],
  'Access Control Policies': ['Access Policies', 'Who can reach what, under which conditions.'],
  'Rules Management': ['Detection Rules', 'Rules that turn events into alerts.'],
  'Log Decoders': ['Log Decoders', 'How raw logs are parsed into fields Horus understands.'],
  'CDB Lists & IP Blacklist / Whitelist Firewall Management': ['CDB Lookup Lists', 'Allow and block lists used by detection rules.'],
  'Developer & Security Testing Suite': ['Dev & Rule Tester', 'Test rules and simulate events before they go live. Nothing is stored.'],
  'My Account': ['My Account', 'Your profile, password and two-factor authentication.'],
  'Cyverax Suites & Services': ['Cyverax Suites & Services', 'Your Cyverax suite plan and services.'],
  'Advanced Protection Additions': ['Advanced Protection Additions', 'Extra protections: canaries, identity and phishing defence.'],
  'Custom Branding & Whitelabel Settings': ['Branding & Whitelabel', 'Your name, logo and colours on the console.'],
  'API Credentials & Documentation': ['API Keys', 'Keys other systems use to talk to Horus. Keep them secret.'],
};
export const pageMeta = (title: string) => PAGE_META[title];

export const PageHeader: React.FC<{
  title: string; purpose?: string; children?: React.ReactNode;
}> = ({ title, purpose, children }) => {
  useLanguage();
  const meta = PAGE_META[title];
  const clearTitle = meta ? meta[0] : title;
  const clearPurpose = purpose || (meta ? meta[1] : '');
  return (
    <div className="mb-1">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[26px] md:text-[30px] font-extrabold text-slate-900 dark:text-white tracking-[-0.022em]">{t(clearTitle)}</h1>
        <div>{children}</div>
      </div>
      {clearPurpose && (
        <p className="mt-0.5 max-w-3xl text-[13px] text-slate-500 dark:text-slate-400">{t(clearPurpose)}</p>
      )}
    </div>
  );
};

export const PageShell: React.FC<{ children: React.ReactNode; className?: string }> =
  ({ children, className = '' }) => (
    <div className={`mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7 ${className}`}>{children}</div>
  );

export const KpiCard: React.FC<{
  label: string; value: React.ReactNode; sub?: string; onClick?: () => void;
}> = ({ label, value, sub, onClick }) => {
  useLanguage();
  const body = (<>
    <p className="text-[11px] font-bold uppercase tracking-[0.07em] text-slate-500 dark:text-slate-400">{t(label)}</p>
    <p className="mt-1 text-[28px] font-extrabold leading-none tracking-tight text-slate-900 dark:text-white">{value}</p>
    {sub && <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">{t(sub)}</p>}
  </>);
  return onClick
    ? <button type="button" onClick={onClick} className="eoh-glass-soft rounded-[20px] p-5 text-left transition-transform hover:scale-[1.01]">{body}</button>
    : <div className="eoh-glass-soft rounded-[20px] p-5">{body}</div>;
};


export const Card: React.FC<{ children: React.ReactNode; className?: string }> = ({ children, className = '' }) => (
  <div className={`eoh-glass-soft text-slate-900 dark:text-gray-100 rounded-[20px] p-6 ${className}`}>
    {children}
  </div>
);

interface ModalProps {
  isOpen: boolean;
  onClose: () => void;
  title: string;
  children: React.ReactNode;
}

export const Modal: React.FC<ModalProps> = ({ isOpen, onClose, title, children }) => {
  useLanguage();
  const titleId = useId();
  const closeRef = useRef<HTMLButtonElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const previouslyFocused = useRef<Element | null>(null);
  // Phase 64: callers pass inline onClose closures, so its identity
  // changes on every render -- including every keystroke in a form
  // inside the modal (Deploy New Security Agent). Depending on it
  // re-ran the open effect per keystroke: cleanup restored focus to
  // the opener, then the effect focused the close (x) button, so the
  // next Space/Enter "clicked" close and typing appeared to close
  // the modal. Keep the latest callback in a ref and run the open
  // effect only when the modal actually opens/closes.
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  // Backdrop close only when the press AND release both land on the
  // backdrop itself; selecting text in an input and releasing
  // outside must not close the modal mid-typing.
  const backdropPress = useRef(false);
  useEffect(() => {
    if (!isOpen) return;
    previouslyFocused.current = document.activeElement;
    // Focus the first field so typing works immediately; never steal
    // focus again while the modal stays open.
    const firstField = dialogRef.current?.querySelector<HTMLElement>(
      'input:not([type="hidden"]), select, textarea');
    (firstField || closeRef.current)?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCloseRef.current();
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      (previouslyFocused.current as HTMLElement | null)?.focus?.();
    };
  }, [isOpen]);
  if (!isOpen) return null;
  return (
    <div className="fixed inset-0 bg-slate-900/35 dark:bg-black/60 backdrop-blur-md z-50 flex items-center justify-center p-4"
      onPointerDown={e => { backdropPress.current = e.target === e.currentTarget; }}
      onClick={e => {
        if (backdropPress.current && e.target === e.currentTarget) onCloseRef.current();
        backdropPress.current = false;
      }}>
      <div ref={dialogRef} role="dialog" aria-modal="true" aria-labelledby={titleId}
        className="eoh-glass text-slate-900 dark:text-gray-100 rounded-[24px] w-full max-w-md p-6" onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between mb-4 pb-3 border-b border-slate-100 dark:border-gray-800">
          <h2 id={titleId} className="text-lg font-bold text-slate-900 dark:text-white">{t(title)}</h2>
          <button type="button" ref={closeRef} onClick={() => onCloseRef.current()} aria-label={t('Close')}
            className="text-slate-400 hover:text-slate-700 dark:text-gray-400 dark:hover:text-white text-2xl leading-none">&times;</button>
        </div>
        {children}
      </div>
    </div>
  );
};

export const BackButton: React.FC<{ onClick: () => void }> = ({ onClick }) => {
  useLanguage();
  return (
    <button onClick={onClick} aria-label={t('Back')} className="mr-3 rounded-full border border-[var(--eoh-hairline)] bg-white/60 p-2 transition-colors hover:text-[#007aff] dark:bg-white/10">
        <ArrowLeft size={18} className="text-slate-700 dark:text-gray-200" aria-hidden="true" />
    </button>
  );
};

// Honest-result toasts (see services/toast.ts). Fixed overlay; does not
// alter the console layout/design.
interface ToastItem extends ToastEvent {
  id: number;
}

export const ToastViewport: React.FC = () => {
  useLanguage();
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  useEffect(() => {
    let nextId = 1;
    const onToast = (e: Event) => {
      const detail = (e as CustomEvent<ToastEvent>).detail;
      if (!detail?.message) return;
      const id = nextId++;
      setToasts((prev) => [...prev.slice(-4), { ...detail, id }]);
      setTimeout(() => setToasts((prev) => prev.filter((toast) => toast.id !== id)), 7000);
    };
    window.addEventListener(TOAST_EVENT, onToast);
    return () => window.removeEventListener(TOAST_EVENT, onToast);
  }, []);

  if (toasts.length === 0) return null;
  return (
    <div className="fixed bottom-4 right-4 z-[100] flex flex-col gap-2 max-w-sm w-[calc(100vw-2rem)]" role="status" aria-live="polite">
      {toasts.map((toast) => (
        <div
          key={toast.id}
          className={`flex items-start gap-2.5 p-3.5 rounded-2xl border shadow-2xl text-xs font-semibold ${
            toast.kind === 'error'
              ? 'bg-red-50 dark:bg-red-950/90 border-red-300 dark:border-red-500/40 text-red-800 dark:text-red-200'
              : toast.kind === 'success'
                ? 'bg-emerald-50 dark:bg-emerald-950/90 border-emerald-300 dark:border-emerald-500/40 text-emerald-800 dark:text-emerald-200'
                : 'bg-white dark:bg-gray-900 border-slate-300 dark:border-gray-700 text-slate-800 dark:text-gray-200'
          }`}
        >
          {toast.kind === 'error'
            ? <XCircle size={16} className="shrink-0 mt-0.5" />
            : toast.kind === 'success'
              ? <CheckCircle size={16} className="shrink-0 mt-0.5" />
              : <Info size={16} className="shrink-0 mt-0.5" />}
          <span className="flex-1">{t(toast.message)}</span>
          <button
            onClick={() => setToasts((prev) => prev.filter((item) => item.id !== toast.id))}
            className="shrink-0 opacity-60 hover:opacity-100"
            aria-label={t('Dismiss')}
          >
            <X size={14} />
          </button>
        </div>
      ))}
    </div>
  );
};
