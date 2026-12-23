import React, { createContext, useContext, useLayoutEffect, useRef, useState } from 'react';
import { 
  Shield, BarChart2, Bug, FileCheck, Target, HardDrive, 
  Server, Users, ShieldCheck, Key, AlertTriangle, BookOpen, 
  List, Code, FileText, Download, Home, ChevronDown, ChevronRight, Settings, Wrench, Cpu, Network, Award,
  CheckSquare, Zap, Globe, Play, Search, Bot, Layers, CheckCircle, Clock, ShieldAlert, Sliders, Database, Package,
  PanelLeftClose, PanelLeftOpen, ChevronLeft
} from 'lucide-react';
import { HorusLogo } from './HorusLogo';
import { t, useLanguage } from '../services/i18n';

interface SidebarProps {
  isOpen: boolean;
  setIsOpen: (isOpen: boolean) => void;
  currentView: string;
  setView: (view: string) => void;
}


// Phase 32: NavGroup/NavItem live at MODULE scope. They used to be
// defined inside Sidebar's render, so every render (clicking an item
// changes currentView in App; the 30s agent refresh re-renders too)
// created brand-new component types and React unmounted/remounted the
// whole nav subtree. The scrollable <nav> lost its content for a
// commit, the browser clamped its scrollTop to 0, and the sidebar
// jumped back to the top on every click (focus was lost too).
// Module-scope components keep their DOM nodes across renders, so
// scroll position, focus, and group state survive navigation.
// Design unchanged: same markup, classes, and items.
interface SidebarNavState {
  isOpen: boolean;
  currentView: string;
  setView: (view: string) => void;
  openModules: Record<string, boolean>;
  toggleModule: (module: string) => void;
}
const SidebarNavContext = createContext<SidebarNavState>({
  isOpen: true, currentView: 'dashboard', setView: () => undefined,
  openModules: {}, toggleModule: () => undefined,
});

const NavGroup: React.FC<{ title: string, icon: React.ReactNode, moduleKey: string, children: React.ReactNode }> = ({ title, icon, moduleKey, children }) => {
  const { isOpen, openModules, toggleModule } = useContext(SidebarNavContext);
  return (
  <div className="mb-2">
    <button type="button"
      onClick={() => toggleModule(moduleKey)}
      title={!isOpen ? t(title) : undefined}
      aria-expanded={isOpen ? !!openModules[moduleKey] : undefined}
      aria-label={t(title)}
      className={`flex w-full text-left items-center ${isOpen ? 'justify-between px-3' : 'justify-center px-0'} py-2 rounded-xl cursor-pointer text-slate-700 dark:text-gray-300 hover:bg-slate-100 dark:hover:bg-gray-800/80 hover:text-slate-900 dark:hover:text-white transition-colors group relative`}
    >
      <div className={`flex items-center ${isOpen ? 'gap-2.5' : 'justify-center'}`}>
        <div className="shrink-0 flex items-center justify-center w-6 h-6">{icon}</div>
        {isOpen && <span className="font-extrabold text-[11px] uppercase tracking-wider truncate">{t(title)}</span>}
      </div>
      {isOpen && (openModules[moduleKey] ? <ChevronDown size={14} /> : <ChevronRight size={14} />)}

      {/* Collapsed Tooltip */}
      {!isOpen && (
        <div className="absolute left-full ml-2 px-2.5 py-1 bg-slate-900 text-white text-xs font-semibold rounded-lg whitespace-nowrap opacity-0 pointer-events-none group-hover:opacity-100 group-hover:pointer-events-auto transition-opacity z-50 shadow-xl border border-slate-700">
          {t(title)}
        </div>
      )}
    </button>

    {isOpen && openModules[moduleKey] && (
      <div className="mt-1 ml-3.5 pl-2.5 border-l border-slate-200 dark:border-gray-800 space-y-0.5">
        {children}
      </div>
    )}
  </div>
);
};

const NavItem: React.FC<{ icon: React.ReactNode, text: string, viewId: string }> = ({ icon, text, viewId }) => {
  const { isOpen, currentView, setView } = useContext(SidebarNavContext);
  return (
  <button type="button"
    onClick={() => setView(viewId)}
    title={!isOpen ? t(text) : undefined}
    aria-label={t(text)}
    aria-current={currentView === viewId ? 'page' : undefined}
    className={`relative flex w-full text-left items-center ${isOpen ? 'py-2.5 md:py-1.5 px-3' : 'py-2 px-0 justify-center'} rounded-xl cursor-pointer transition-all duration-200 group ${currentView === viewId ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/30 font-semibold' : 'text-slate-600 dark:text-gray-400 hover:bg-slate-100 dark:hover:bg-gray-800/60 hover:text-slate-900 dark:hover:text-white'}`}
  >
    <span className={`shrink-0 flex items-center justify-center w-5 h-5 ${currentView === viewId ? 'text-white' : 'text-slate-400 dark:text-gray-400 group-hover:text-slate-900 dark:group-hover:text-white'}`}>
      {icon}
    </span> 
    {isOpen && <span className="ml-2.5 text-xs tracking-tight truncate">{t(text)}</span>}

    {/* Floating Tooltip when Sidebar is Collapsed */}
    {!isOpen && (
      <div className="absolute left-full ml-3.5 px-3 py-1.5 bg-slate-900 dark:bg-slate-800 text-white text-xs font-medium rounded-lg whitespace-nowrap opacity-0 pointer-events-none group-hover:opacity-100 group-hover:pointer-events-auto transition-opacity duration-150 z-50 shadow-2xl border border-slate-700/80">
        {t(text)}
      </div>
    )}
  </button>
);
};

const Sidebar: React.FC<SidebarProps> = ({ isOpen, setIsOpen, currentView, setView }) => {
  useLanguage();
  // Group open/closed state survives navigation and reloads (phase 32);
  // defaults are exactly the pre-fix defaults.
  const [openModules, setOpenModules] = useState<Record<string, boolean>>(() => {
    const defaults: Record<string, boolean> = {
      commandSuite: true,
      horusSearch: true,
      modules: true,
      agents: true,
      userManagement: false,
      settings: false
    };
    try {
      const saved = JSON.parse(localStorage.getItem('eoh_sidebar_modules') || 'null');
      if (saved && typeof saved === 'object') {
        for (const k of Object.keys(saved)) {
          if (typeof saved[k] === 'boolean') defaults[k] = saved[k];
        }
      }
    } catch { /* corrupted/blocked storage: keep defaults */ }
    return defaults;
  });

  const updateOpenModules = (updater: (prev: Record<string, boolean>) => Record<string, boolean>) => {
    setOpenModules(prev => {
      const next = updater(prev);
      try { localStorage.setItem('eoh_sidebar_modules', JSON.stringify(next)); } catch { /* storage unavailable */ }
      return next;
    });
  };

  const toggleModule = (module: string) => {
    if (!isOpen) {
      setIsOpen(true);
      updateOpenModules(prev => ({ ...prev, [module]: true }));
      return;
    }
    updateOpenModules(prev => ({ ...prev, [module]: !prev[module] }));
  };

  // Sidebar scroll preservation (phase 32): remember where the operator
  // scrolled the nav to and restore it after any render that could
  // disturb it (view change, group toggle, collapse/expand, reload).
  // With module-scope NavItem/NavGroup the DOM nodes already persist;
  // this is the belt-and-braces guarantee that a click never sends
  // the sidebar back to the top.
  const navRef = useRef<HTMLElement | null>(null);
  const navScrollTop = useRef<number>(0);
  const handleNavScroll = () => {
    if (navRef.current) {
      navScrollTop.current = navRef.current.scrollTop;
      try { sessionStorage.setItem('eoh_sidebar_scroll', String(navScrollTop.current)); } catch { /* storage unavailable */ }
    }
  };
  useLayoutEffect(() => {
    const nav = navRef.current;
    if (!nav) return;
    if (navScrollTop.current === 0) {
      try { navScrollTop.current = Number(sessionStorage.getItem('eoh_sidebar_scroll')) || 0; } catch { /* storage unavailable */ }
    }
    if (navScrollTop.current > 0 && nav.scrollTop !== navScrollTop.current) {
      nav.scrollTop = navScrollTop.current;
    }
  }, [currentView, isOpen, openModules]);

  return (
    <div className={`bg-white dark:bg-gray-950 text-slate-900 dark:text-white border-r border-slate-200 dark:border-gray-800/80 transition-all duration-300 ease-in-out w-64 ${isOpen ? 'translate-x-0 md:w-64' : '-translate-x-full md:translate-x-0 md:w-20'} h-dvh flex flex-col fixed top-0 left-0 z-40 shadow-xl dark:shadow-2xl select-none pt-[env(safe-area-inset-top)]`}>
      {/* Brand Header & Main Collapse Button */}
      <div className={`flex items-center ${isOpen ? 'justify-between px-3.5' : 'justify-center px-2'} h-16 border-b border-slate-200 dark:border-gray-800/80 shrink-0`}>
        <button type="button" className="flex items-center overflow-hidden cursor-pointer"
          onClick={() => setView('dashboard')} aria-label={t('HORUS COMMAND')}>
          <HorusLogo size={36} showText={isOpen} />
        </button>

        <button 
          onClick={() => setIsOpen(!isOpen)} 
          title={isOpen ? t('Collapse Sidebar') : t('Expand Sidebar')}
          aria-label={isOpen ? t('Collapse Sidebar') : t('Expand Sidebar')}
          aria-expanded={isOpen}
          className={`p-1.5 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-gray-800 text-slate-500 dark:text-gray-400 hover:text-indigo-600 dark:hover:text-indigo-400 transition-all ${!isOpen ? 'hidden' : 'flex items-center'}`}
        >
          <PanelLeftClose size={16} />
        </button>
      </div>
      
      {/* Navigation Links */}
      <SidebarNavContext.Provider value={{ isOpen, currentView, setView, openModules, toggleModule }}>
      <nav ref={navRef} onScroll={handleNavScroll} aria-label={t('Primary')} className={`flex-1 ${isOpen ? 'px-3' : 'px-2'} py-3 space-y-1 overflow-y-auto custom-scrollbar`}>
        <NavItem icon={<Home size={16} />} text="HORUS COMMAND" viewId="dashboard" />
        
        {/* HORUS XDR SUITE GROUP */}
        <NavGroup title="HORUS SUITE" icon={<Shield size={16} className="text-amber-400" />} moduleKey="commandSuite">
            <NavItem icon={<Network size={15} className="text-indigo-400" />} text="HORUS INCIDENT GRAPH" viewId="incidentGraph" />
            <NavItem icon={<Shield size={15} className="text-red-400" />} text="HORUS SOC" viewId="socQueue" />
            <NavItem icon={<Users size={15} className="text-teal-400" />} text="Client Portal & SOC Ops" viewId="clientSoc" />
            <NavItem icon={<Search size={15} className="text-cyan-400" />} text="HORUS HUNT" viewId="hunt" />
            <NavItem icon={<Play size={15} className="text-emerald-400" />} text="HORUS AUTOMATE (SOAR)" viewId="automate" />
            <NavItem icon={<Bug size={15} className="text-amber-400" />} text="HORUS EXPOSURE" viewId="vulnerabilities" />
            <NavItem icon={<HardDrive size={15} className="text-purple-400" />} text="HORUS ASSETS" viewId="inventory" />
            <NavItem icon={<Globe size={15} className="text-blue-400" />} text="HORUS INTELLIGENCE" viewId="intelligence" />
            <NavItem icon={<CheckCircle size={15} className="text-emerald-400" />} text="HORUS COMPLIANCE" viewId="compliance" />
            <NavItem icon={<Bot size={15} className="text-indigo-400" />} text="HORUS ORACLE AI" viewId="oracle" />
        </NavGroup>

        {/* ELASTIC-CLASS HORUS SEARCH & ANALYTICS */}
        <NavGroup title="SEARCH & ANALYTICS" icon={<Search size={16} className="text-indigo-400" />} moduleKey="horusSearch">
            <NavItem icon={<Search size={15} className="text-indigo-400" />} text="Horus Search & HQL" viewId="horusSearch" />
            <NavItem icon={<Clock size={15} className="text-cyan-400" />} text="Investigation Timeline" viewId="horusTimeline" />
            <NavItem icon={<ShieldAlert size={15} className="text-red-400" />} text="Attack Discovery & ML" viewId="horusAttackDiscovery" />
            <NavItem icon={<Users size={15} className="text-purple-400" />} text="Entity Analytics & UEBA" viewId="horusEntityAnalytics" />
            <NavItem icon={<Cpu size={15} className="text-emerald-400" />} text="Live Query" viewId="horusLiveQuery" />
            <NavItem icon={<Wrench size={15} className="text-amber-400" />} text="Detections & Code" viewId="horusDetections" />
            <NavItem icon={<Sliders size={15} className="text-blue-400" />} text="Suppression & Filters" viewId="horusSuppression" />
            <NavItem icon={<BarChart2 size={15} className="text-pink-400" />} text="Horus Visualize" viewId="horusVisualize" />
            <NavItem icon={<Database size={15} className="text-teal-400" />} text="Data Health & Schema" viewId="horusDataPlatform" />
            <NavItem icon={<Package size={15} className="text-orange-400" />} text="Content Marketplace" viewId="horusContentPacks" />
        </NavGroup>

        <NavGroup title="SECURITY MODULES" icon={<Layers size={16} />} moduleKey="modules">
            <NavItem icon={<BarChart2 size={15} />} text="Security Events" viewId="securityEvents" />
            <NavItem icon={<FileCheck size={15} />} text="File Integrity (FIM)" viewId="fim" />
            <NavItem icon={<Target size={15} />} text="MITRE ATT&CK Matrix" viewId="mitre" />
            <NavItem icon={<CheckSquare size={15} />} text="SCA CIS Hardening" viewId="wazuhSca" />
            <NavItem icon={<Zap size={15} />} text="Footholds & Canaries" viewId="huntress" />
            <NavItem icon={<Globe size={15} />} text="Web & DNS Shield" viewId="webroot" />
        </NavGroup>

        <NavGroup title="AGENTS & FLEET" icon={<Server size={16} />} moduleKey="agents">
            <NavItem icon={<HardDrive size={15} />} text="All Endpoints & Agents" viewId="agents" />
        </NavGroup>
        
        <NavGroup title="IDENTITY & ACCESS" icon={<Users size={16} />} moduleKey="userManagement">
            <NavItem icon={<Users size={15} />} text="Users & Identities" viewId="users" />
            <NavItem icon={<ShieldCheck size={15} />} text="Roles & RBAC" viewId="roles" />
            <NavItem icon={<Key size={15} />} text="Access Policies" viewId="policies" />
        </NavGroup>

        <NavGroup title="DETECTION ENGINE" icon={<Wrench size={16} />} moduleKey="management">
            <NavItem icon={<AlertTriangle size={15} />} text="Detection Rules" viewId="rules" />
            <NavItem icon={<BookOpen size={15} />} text="Log Decoders" viewId="decoders" />
            <NavItem icon={<List size={15} />} text="CDB Lookup Lists" viewId="cdb" />
        </NavGroup>

        <NavGroup title="TOOLS & DEV" icon={<Cpu size={16} />} moduleKey="tools">
            <NavItem icon={<Code size={15} />} text="Dev & Rule Tester" viewId="devtools" />
        </NavGroup>

        <NavGroup title="ADMIN & SETTINGS" icon={<Settings size={16} />} moduleKey="settings">
            <NavItem icon={<Award size={15} className="text-amber-400" />} text="My Account" viewId="myAccount" />
            <NavItem icon={<ShieldCheck size={15} className="text-emerald-400" />} text="Cyverax Suites & Services" viewId="suites" />
            <NavItem icon={<Shield size={15} className="text-rose-400" />} text="Advanced Protection Additions" viewId="additions" />
            <NavItem icon={<Shield size={15} className="text-indigo-400" />} text="Branding & Whitelabel" viewId="branding" />
            <NavItem icon={<Network size={15} />} text="Integrations & LDAPS" viewId="integrations" />
            <NavItem icon={<FileText size={15} />} text="System Config" viewId="configuration" />
            <NavItem icon={<Download size={15} />} text="API Keys" viewId="api" />
        </NavGroup>
      </nav>
      </SidebarNavContext.Provider>

      {/* Bottom Sticky Collapse / Expand Toggle Button */}
      <div className="p-2 border-t border-slate-200 dark:border-gray-800/80 shrink-0 bg-slate-50/50 dark:bg-slate-900/30">
        <button
          onClick={() => setIsOpen(!isOpen)}
          title={isOpen ? t('Collapse Sidebar') : t('Expand Sidebar')}
          aria-label={isOpen ? t('Collapse Sidebar') : t('Expand Sidebar')}
          aria-expanded={isOpen}
          className={`w-full flex items-center ${isOpen ? 'justify-between px-3' : 'justify-center px-0'} py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:text-indigo-600 dark:hover:text-indigo-400 hover:border-indigo-300 dark:hover:border-indigo-700 transition-all text-xs font-semibold shadow-2xs group`}
        >
          {isOpen ? (
            <>
              <span className="flex items-center gap-2">
                <PanelLeftClose size={15} className="text-indigo-500" />
                <span>{t('Collapse Sidebar')}</span>
              </span>
              <ChevronLeft size={14} className="text-slate-400 group-hover:-translate-x-0.5 transition-transform" />
            </>
          ) : (
            <PanelLeftOpen size={18} className="text-indigo-500 group-hover:scale-110 transition-transform" />
          )}
        </button>
      </div>
    </div>
  );
};

export default Sidebar;
