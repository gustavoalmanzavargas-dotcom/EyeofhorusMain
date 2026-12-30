import React, { useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  LayoutDashboard, Shield, Radar, TriangleAlert, Briefcase, Crosshair,
  Workflow, ScanSearch, Boxes, MonitorSmartphone, Users, Lightbulb,
  Globe2, ShieldCheck, PlugZap, Sparkles, FileBarChart, CreditCard,
  UserRound, Settings, CircleHelp, Search, ChevronDown, ChevronRight,
  PanelLeftClose, PanelLeftOpen, Wrench, Network, Clock, ShieldAlert,
  Cpu, SlidersHorizontal, BarChart3, Database, Package, FileCheck,
  Target, CheckSquare, Zap, KeyRound, AlertTriangle, BookOpen, List,
  Code2, Award, Layers, FileText, Download,
} from 'lucide-react';
import { HorusLogo } from './HorusLogo';
import { t, useLanguage } from '../services/i18n';

interface SidebarProps {
  isOpen: boolean;
  setIsOpen: (isOpen: boolean) => void;
  currentView: string;
  setView: (view: string) => void;
  currentUser?: { email: string; name: string } | null;
  agentsOnline?: number;
  agentsTotal?: number;
  criticalAlerts?: number;
}

// Phase 60 (v0.60.0) Liquid Glass sidebar (Gustavo approved
// 2026-12-30): the complete console in the mock's order —
// Dashboard, SOC, SIEM, Incidents, Cases, Hunt, Automation,
// Exposure, Assets, Endpoints/Sentinel, Clients, Intelligence,
// Threat Map, Compliance, Integrations, Oracle, Reports, Billing,
// Users, Settings, Help — every item a real window on real data.
// Logo appears once, top-left, exact asset unchanged; the only
// collapse control sits next to the Eye of Horus name. Secondary
// tools stay reachable under "More tools" so nothing was removed.
const PRIMARY: { section: string; items: { icon: React.ReactNode; text: string; viewId: string; badge?: 'critical' | 'agents' }[] }[] = [
  { section: 'Overview', items: [
    { icon: <LayoutDashboard size={17} />, text: 'Dashboard', viewId: 'dashboard' },
    { icon: <Shield size={17} />, text: 'SOC', viewId: 'socQueue', badge: 'critical' },
    { icon: <Radar size={17} />, text: 'SIEM', viewId: 'horusSiem' },
    { icon: <TriangleAlert size={17} />, text: 'Incidents', viewId: 'incidentGraph' },
    { icon: <Briefcase size={17} />, text: 'Cases', viewId: 'cases' },
  ]},
  { section: 'Detect & Respond', items: [
    { icon: <Crosshair size={17} />, text: 'Hunt', viewId: 'hunt' },
    { icon: <Workflow size={17} />, text: 'Automation', viewId: 'automate' },
    { icon: <ScanSearch size={17} />, text: 'Exposure', viewId: 'vulnerabilities' },
    { icon: <Boxes size={17} />, text: 'Assets', viewId: 'assets' },
    { icon: <MonitorSmartphone size={17} />, text: 'Endpoints / Sentinel', viewId: 'agents', badge: 'agents' },
    { icon: <Users size={17} />, text: 'Clients', viewId: 'clientSoc' },
  ]},
  { section: 'Intelligence', items: [
    { icon: <Lightbulb size={17} />, text: 'Intelligence', viewId: 'intelligence' },
    { icon: <Globe2 size={17} />, text: 'Threat Map', viewId: 'threatMap' },
    { icon: <ShieldCheck size={17} />, text: 'Compliance', viewId: 'compliance' },
    { icon: <PlugZap size={17} />, text: 'Integrations', viewId: 'integrations' },
    { icon: <Sparkles size={17} />, text: 'Oracle', viewId: 'oracle' },
  ]},
  { section: 'Manage', items: [
    { icon: <FileBarChart size={17} />, text: 'Reports', viewId: 'reports' },
    { icon: <CreditCard size={17} />, text: 'Billing', viewId: 'billing' },
    { icon: <UserRound size={17} />, text: 'Users', viewId: 'users' },
    { icon: <Settings size={17} />, text: 'Settings', viewId: 'configuration' },
    { icon: <CircleHelp size={17} />, text: 'Help', viewId: 'help' },
  ]},
];

const MORE: { icon: React.ReactNode; text: string; viewId: string }[] = [
  { icon: <Search size={15} />, text: 'Horus Search & HQL', viewId: 'horusSearch' },
  { icon: <Clock size={15} />, text: 'Investigation Timeline', viewId: 'horusTimeline' },
  { icon: <ShieldAlert size={15} />, text: 'Attack Discovery & ML', viewId: 'horusAttackDiscovery' },
  { icon: <Users size={15} />, text: 'Entity Analytics & UEBA', viewId: 'horusEntityAnalytics' },
  { icon: <Cpu size={15} />, text: 'Live Query', viewId: 'horusLiveQuery' },
  { icon: <Wrench size={15} />, text: 'Detections & Code', viewId: 'horusDetections' },
  { icon: <SlidersHorizontal size={15} />, text: 'Suppression & Filters', viewId: 'horusSuppression' },
  { icon: <BarChart3 size={15} />, text: 'Horus Visualize', viewId: 'horusVisualize' },
  { icon: <Database size={15} />, text: 'Data Health & Schema', viewId: 'horusDataPlatform' },
  { icon: <Package size={15} />, text: 'Content Marketplace', viewId: 'horusContentPacks' },
  { icon: <BarChart3 size={15} />, text: 'Security Events', viewId: 'securityEvents' },
  { icon: <FileCheck size={15} />, text: 'File Integrity (FIM)', viewId: 'fim' },
  { icon: <Target size={15} />, text: 'MITRE ATT&CK Matrix', viewId: 'mitre' },
  { icon: <CheckSquare size={15} />, text: 'SCA CIS Hardening', viewId: 'wazuhSca' },
  { icon: <Zap size={15} />, text: 'Footholds & Canaries', viewId: 'huntress' },
  { icon: <Globe2 size={15} />, text: 'Web & DNS Shield', viewId: 'webroot' },
  { icon: <ShieldCheck size={15} />, text: 'Roles & RBAC', viewId: 'roles' },
  { icon: <KeyRound size={15} />, text: 'Access Policies', viewId: 'policies' },
  { icon: <AlertTriangle size={15} />, text: 'Detection Rules', viewId: 'rules' },
  { icon: <BookOpen size={15} />, text: 'Log Decoders', viewId: 'decoders' },
  { icon: <List size={15} />, text: 'CDB Lookup Lists', viewId: 'cdb' },
  { icon: <Code2 size={15} />, text: 'Dev & Rule Tester', viewId: 'devtools' },
  { icon: <Award size={15} />, text: 'My Account', viewId: 'myAccount' },
  { icon: <Layers size={15} />, text: 'Cyverax Suites & Services', viewId: 'suites' },
  { icon: <Shield size={15} />, text: 'Advanced Protection Additions', viewId: 'additions' },
  { icon: <Network size={15} />, text: 'Branding & Whitelabel', viewId: 'branding' },
  { icon: <FileText size={15} />, text: 'System Config', viewId: 'configuration' },
  { icon: <Download size={15} />, text: 'API Keys', viewId: 'api' },
];

const Sidebar: React.FC<SidebarProps> = ({
  isOpen, setIsOpen, currentView, setView, currentUser,
  agentsOnline = 0, agentsTotal = 0, criticalAlerts = 0,
}) => {
  useLanguage();
  const [filter, setFilter] = useState('');
  const [moreOpen, setMoreOpen] = useState<boolean>(() => {
    try { return localStorage.getItem('eoh_sidebar_more') === 'true'; } catch { return false; }
  });
  const navRef = useRef<HTMLElement | null>(null);
  const navScrollTop = useRef<number>(0);
  useLayoutEffect(() => {
    const nav = navRef.current;
    if (!nav) return;
    if (navScrollTop.current === 0) {
      try { navScrollTop.current = Number(sessionStorage.getItem('eoh_sidebar_scroll')) || 0; } catch { /* ignore */ }
    }
    if (navScrollTop.current > 0 && nav.scrollTop !== navScrollTop.current) {
      nav.scrollTop = navScrollTop.current;
    }
  }, [currentView, isOpen, moreOpen]);

  const q = filter.trim().toLowerCase();
  const sections = useMemo(() => PRIMARY.map((s) => ({
    ...s,
    items: q ? s.items.filter((i) => i.text.toLowerCase().includes(q)) : s.items,
  })).filter((s) => s.items.length > 0), [q]);
  const moreItems = useMemo(
    () => (q ? MORE.filter((i) => i.text.toLowerCase().includes(q)) : MORE), [q]);

  const badgeFor = (kind?: string) => {
    if (kind === 'critical' && criticalAlerts > 0) return criticalAlerts;
    if (kind === 'agents' && agentsTotal > 0) return agentsTotal;
    return null;
  };

  const renderItem = (item: { icon: React.ReactNode; text: string; viewId: string; badge?: string }) => {
    const active = currentView === item.viewId;
    const badge = badgeFor(item.badge);
    return (
      <button key={item.viewId + item.text} type="button"
        onClick={() => setView(item.viewId)}
        title={!isOpen ? t(item.text) : undefined}
        aria-label={t(item.text)}
        aria-current={active ? 'page' : undefined}
        className={`group relative flex w-full items-center rounded-[13px] text-left transition-all duration-200 ${
          isOpen ? 'gap-2.5 px-3 py-[7px]' : 'justify-center px-0 py-2'
        } ${active
          ? 'eoh-pill-active font-semibold'
          : 'text-slate-700 hover:bg-white/60 hover:text-slate-950 dark:text-slate-300 dark:hover:bg-white/10 dark:hover:text-white'}`}
      >
        <span className={`flex h-5 w-5 shrink-0 items-center justify-center ${active ? 'text-white' : 'text-slate-500 dark:text-slate-400 group-hover:text-[#007aff]'}`}>
          {item.icon}
        </span>
        {isOpen && <span className="min-w-0 flex-1 truncate text-[13px] tracking-[-0.01em]">{t(item.text)}</span>}
        {isOpen && badge !== null && (
          <span className={`shrink-0 rounded-full px-1.5 py-px text-[10px] font-bold ${
            item.badge === 'critical'
              ? 'bg-red-500/15 text-red-600 dark:text-red-300'
              : 'bg-[#007aff]/10 text-[#007aff] dark:text-sky-300'}`}>
            {badge}
          </span>
        )}
        {!isOpen && (
          <span className="pointer-events-none absolute left-full z-50 ml-3 whitespace-nowrap rounded-lg border border-white/20 bg-slate-900/90 px-2.5 py-1 text-xs font-semibold text-white opacity-0 shadow-xl backdrop-blur transition-opacity group-hover:opacity-100">
            {t(item.text)}
          </span>
        )}
      </button>
    );
  };

  const initials = currentUser?.name
    ? currentUser.name.split(' ').map((n) => n[0]).join('').substring(0, 2).toUpperCase()
    : (currentUser?.email ? currentUser.email.substring(0, 2).toUpperCase() : '—');

  return (
    <div className={`eoh-glass fixed left-0 top-0 z-40 flex h-dvh flex-col select-none pt-[env(safe-area-inset-top)] transition-all duration-300 ease-in-out ${isOpen ? 'w-64' : 'w-[76px]'}`}
      style={{ borderLeft: 'none', borderTop: 'none', borderBottom: 'none' }}>
      <div className={`flex h-[68px] shrink-0 items-center ${isOpen ? 'justify-between px-4' : 'flex-col justify-center gap-1 px-2'}`}>
        <button type="button" onClick={() => setView('dashboard')}
          aria-label={t('Eye of Horus — Dashboard')} className="flex min-w-0 items-center overflow-hidden">
          <HorusLogo size={38} showText={isOpen} />
        </button>
        <button type="button" onClick={() => setIsOpen(!isOpen)}
          title={isOpen ? t('Collapse Sidebar') : t('Expand Sidebar')}
          aria-label={isOpen ? t('Collapse Sidebar') : t('Expand Sidebar')}
          aria-expanded={isOpen}
          className="shrink-0 rounded-full border border-[var(--eoh-hairline)] bg-white/50 p-1.5 text-slate-500 transition-all hover:text-[#007aff] dark:bg-white/10 dark:text-slate-300">
          {isOpen ? <PanelLeftClose size={15} /> : <PanelLeftOpen size={15} />}
        </button>
      </div>

      {isOpen && (
        <div className="px-3 pb-1">
          <label className="flex items-center gap-2 rounded-[12px] border border-[var(--eoh-hairline)] bg-white/55 px-2.5 py-[7px] dark:bg-white/[0.07]">
            <Search size={14} className="shrink-0 text-slate-400" aria-hidden="true" />
            <input value={filter} onChange={(e) => setFilter(e.target.value)}
              placeholder={t('Search…')} aria-label={t('Filter navigation')}
              className="w-full min-w-0 bg-transparent text-[13px] text-slate-900 outline-none placeholder:text-slate-400 dark:text-white" />
            {filter && (
              <button type="button" onClick={() => setFilter('')} aria-label={t('Clear search')}
                className="shrink-0 text-xs font-bold text-slate-400 hover:text-slate-700 dark:hover:text-white">×</button>
            )}
          </label>
        </div>
      )}

      <nav ref={navRef} aria-label={t('Primary')}
        onScroll={() => {
          if (navRef.current) {
            navScrollTop.current = navRef.current.scrollTop;
            try { sessionStorage.setItem('eoh_sidebar_scroll', String(navScrollTop.current)); } catch { /* ignore */ }
          }
        }}
        className={`flex-1 overflow-y-auto pb-3 ${isOpen ? 'px-3' : 'px-2.5'}`}>
        {sections.map((section) => (
          <div key={section.section} className="mt-3 first:mt-1">
            {isOpen && (
              <p className="px-3 pb-1 text-[10px] font-bold uppercase tracking-[0.09em] text-slate-400 dark:text-slate-500">
                {t(section.section)}
              </p>
            )}
            <div className="space-y-[2px]">{section.items.map(renderItem)}</div>
          </div>
        ))}
        {q && sections.length === 0 && moreItems.length === 0 && (
          <p className="px-3 py-4 text-xs italic text-slate-400">{t('No matching items found for')} “{filter}”</p>
        )}

        <div className="mt-4 border-t border-[var(--eoh-hairline)] pt-2">
          <button type="button"
            onClick={() => {
              if (!isOpen) { setIsOpen(true); setMoreOpen(true); return; }
              const next = !moreOpen;
              setMoreOpen(next);
              try { localStorage.setItem('eoh_sidebar_more', String(next)); } catch { /* ignore */ }
            }}
            aria-expanded={isOpen ? moreOpen || !!q : undefined}
            aria-label={t('More tools')}
            className={`flex w-full items-center rounded-[13px] text-slate-600 transition-colors hover:bg-white/60 hover:text-slate-950 dark:text-slate-300 dark:hover:bg-white/10 dark:hover:text-white ${isOpen ? 'justify-between px-3 py-[7px]' : 'justify-center px-0 py-2'}`}>
            <span className="flex items-center gap-2.5">
              <Wrench size={16} className="text-slate-500 dark:text-slate-400" />
              {isOpen && <span className="text-[13px] font-semibold">{t('More tools')}</span>}
            </span>
            {isOpen && ((moreOpen || q) ? <ChevronDown size={14} /> : <ChevronRight size={14} />)}
          </button>
          {isOpen && (moreOpen || q) && (
            <div className="mt-1 space-y-[2px]">{moreItems.map(renderItem)}</div>
          )}
        </div>
      </nav>

      <div className={`shrink-0 space-y-2 pb-[max(0.75rem,env(safe-area-inset-bottom))] ${isOpen ? 'px-3' : 'px-2.5'}`}>
        <button type="button" onClick={() => setView('agents')}
          aria-label={t('Endpoints / Sentinel')}
          className={`eoh-glass-soft flex w-full items-center rounded-2xl text-left ${isOpen ? 'gap-2.5 px-3 py-2.5' : 'justify-center px-0 py-2.5'}`}>
          <span className={`h-2 w-2 shrink-0 rounded-full ${agentsOnline > 0 ? 'bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,.8)]' : 'bg-slate-400'}`} />
          {isOpen && (
            <span className="min-w-0">
              <span className="block truncate text-xs font-bold text-slate-800 dark:text-white">
                {agentsTotal > 0 ? t('Sentinel fleet') : t('No endpoints yet')}
              </span>
              <span className="block truncate text-[11px] text-slate-500 dark:text-slate-400">
                {agentsTotal > 0
                  ? `${agentsOnline} ${t('online')} · ${agentsTotal} ${t('enrolled')}`
                  : t('Enroll an endpoint to begin')}
              </span>
            </span>
          )}
        </button>
        <button type="button" onClick={() => setView('myAccount')}
          aria-label={t('My Account')}
          className={`flex w-full items-center rounded-2xl text-left transition-colors hover:bg-white/60 dark:hover:bg-white/10 ${isOpen ? 'gap-2.5 px-2 py-1.5' : 'justify-center px-0 py-1.5'}`}>
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-[#007aff] to-[#00c7be] text-[11px] font-extrabold text-white shadow-md">
            {initials}
          </span>
          {isOpen && (
            <span className="min-w-0 flex-1">
              <span className="block truncate text-[13px] font-bold text-slate-800 dark:text-white">
                {currentUser?.name || currentUser?.email || t('No data yet')}
              </span>
              <span className="block truncate text-[11px] text-slate-500 dark:text-slate-400">
                {currentUser?.email || ''}
              </span>
            </span>
          )}
          {isOpen && <ChevronRight size={14} className="shrink-0 text-slate-400" />}
        </button>
      </div>
    </div>
  );
};

export default Sidebar;
