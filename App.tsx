import React, { useState, useEffect, useCallback } from 'react';
import Sidebar from './components/Sidebar';
import Header from './components/Header';
import LoginView from './components/LoginView';
import { LoadingSpinner, ErrorDisplay, ToastViewport } from './components/UI';
import DashboardView from './components/views/DashboardView';
import AgentsView from './components/views/AgentsView';
import InventoryView from './components/views/InventoryView';
import { SecurityEventsView, VulnerabilitiesView, FimView, MitreView } from './components/views/SecurityModules';
import { ScaView, HuntressView, WebrootShieldView } from './components/views/XdrIntegrationsView';
import { 
  HorusIncidentGraphView, 
  HorusSocQueueView, 
  HorusAutomateView, 
  HorusOracleView, 
  HorusComplianceView 
} from './components/views/HorusSuiteViews';
import { UsersView, RolesView, PoliciesView } from './components/views/AdminModules';
import { RulesView, DecodersView, CdbListsView } from './components/views/ManagementModules';
import DevToolsView from './components/views/DevToolsView';
import { ConfigurationView, ApiView } from './components/views/SettingsModules';
import IntegrationsView from './components/views/IntegrationsView';
import MyAccountView from './components/views/MyAccountView';
import BrandingView from './components/views/BrandingView';
import SuitesView from './components/views/SuitesView';
import AdditionsView from './components/views/AdditionsView';
import ClientSocView from './components/views/ClientSocView';
import { CasesView, AssetsView, ThreatMapView, ReportsView, BillingView, HelpView } from './components/views/GlassViews';

// Elastic-Class Horus Search & Analytics Suite
import { HorusSearchView } from './components/views/HorusSearchView';
import { HorusSiemView } from './components/views/HorusSiemView';
import { HorusTimelineView } from './components/views/HorusTimelineView';
import { HorusAttackDiscoveryView } from './components/views/HorusAttackDiscoveryView';
import { HorusEntityAnalyticsView } from './components/views/HorusEntityAnalyticsView';
import { HorusLiveQueryView } from './components/views/HorusLiveQueryView';
import { HorusDetectionsView } from './components/views/HorusDetectionsView';
import { HorusSuppressionView } from './components/views/HorusSuppressionView';
import { HorusVisualizeView } from './components/views/HorusVisualizeView';
import { HorusDataPlatformView } from './components/views/HorusDataPlatformView';
import { HorusContentPacksView } from './components/views/HorusContentPacksView';

import { LayoutDashboard, Shield, Radar, MonitorSmartphone, Menu } from 'lucide-react';
import { api } from './services/api';
import { t, useLanguage } from './services/i18n';
import { fetchCurrentUser, logout } from './services/auth';
import { DashboardData } from './types';

export default function App() {
  useLanguage(); // re-render console when EN/ES toggles
  const [sidebarOpen, setSidebarOpen] = useState<boolean>(() => {
    // Phones start with the off-canvas nav closed (phase 25); the
    // saved desktop preference still applies on larger screens.
    if (typeof window !== 'undefined' && window.innerWidth < 768) return false;
    const saved = localStorage.getItem('eoh_sidebar_open');
    return saved !== null ? saved === 'true' : true;
  });
  const [currentView, setCurrentView] = useState('dashboard');
  const [selectedAgent, setSelectedAgent] = useState<any>(null);
  // Global-search deep link: the specific item to open/highlight in the
  // destination view (nonce so repeat clicks on the same item re-fire).
  const [focusItem, setFocusItem] = useState<{ view: string; id: string; nonce: number } | null>(null);

  const handleToggleSidebar = (newState?: boolean) => {
    setSidebarOpen(prev => {
      const next = typeof newState === 'boolean' ? newState : !prev;
      localStorage.setItem('eoh_sidebar_open', String(next));
      return next;
    });
  };
  
  const [data, setData] = useState<Record<string, any>>({});
  const [isLoading, setIsLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [themeMode, setThemeMode] = useState<'dark' | 'light' | 'auto'>(() => {
    // Phase 61: first run follows the system (approved light mock
    // on light systems); the operator's saved choice still wins.
    const stored = localStorage.getItem('eoh_theme_mode');
    return stored === 'dark' || stored === 'light' || stored === 'auto'
      ? stored : 'auto';
  });

  // Session is established only by the server (see fetchCurrentUser below).
  // A value in localStorage alone must never grant access.
  const [currentUser, setCurrentUser] = useState<{ email: string; name: string; uid?: string; emailVerified?: boolean; mfaEnrollmentRequired?: boolean } | null>(null);
  const [isAuthChecking, setIsAuthChecking] = useState(true);

  // Sync theme to document element
  useEffect(() => {
    const applyTheme = () => {
      let isDark = true;
      if (themeMode === 'light') {
        isDark = false;
      } else if (themeMode === 'auto') {
        isDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
      }

      if (isDark) {
        document.documentElement.classList.add('dark');
      } else {
        document.documentElement.classList.remove('dark');
      }
    };

    applyTheme();
    localStorage.setItem('eoh_theme_mode', themeMode);

    const mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
    const handleSystemChange = () => {
      if (themeMode === 'auto') applyTheme();
    };
    mediaQuery.addEventListener('change', handleSystemChange);
    return () => mediaQuery.removeEventListener('change', handleSystemChange);
  }, [themeMode]);

  // Validate any stored session token against the server on load.
  useEffect(() => {
    let cancelled = false;
    fetchCurrentUser().then((user) => {
      if (cancelled) return;
      setCurrentUser(user);
      if (user?.mfaEnrollmentRequired) setCurrentView('myAccount');
      setIsAuthChecking(false);
    });
    return () => { cancelled = true; };
  }, []);

  const handleLogout = async () => {
    await logout();
    setCurrentUser(null);
  };

  const reloadData = useCallback(async () => {
    try {
      const [
        dashboard,
        securityEvents,
        vulnerabilities,
        fim,
        mitre,
        agents,
        users,
        roles,
        policies,
        rules,
        decoders,
        cdb
      ] = await Promise.all([
        api.getDashboard().catch(() => null),
        api.getSecurityEvents().catch(() => []),
        api.getVulnerabilities().catch(() => []),
        api.getFimEvents().catch(() => []),
        api.getMitre().catch(() => []),
        api.getAgents().catch(() => []),
        api.getUsers().catch(() => []),
        api.getRoles().catch(() => []),
        api.getPolicies().catch(() => []),
        api.getRules().catch(() => []),
        api.getDecoders().catch(() => []),
        api.getCdbLists().catch(() => [])
      ]);

      const asArray = (v: any) => (Array.isArray(v) ? v : []);
      setData({
        dashboard: dashboard || null,
        securityEvents: asArray(securityEvents),
        vulnerabilities: asArray(vulnerabilities),
        fim: asArray(fim),
        mitre: asArray(mitre),
        agents: asArray(agents),
        users: asArray(users),
        roles: asArray(roles),
        policies: asArray(policies),
        rules: asArray(rules),
        decoders: asArray(decoders),
        cdb: asArray(cdb)
      });
      setErrorMsg(null);
    } catch (err: any) {
      console.error('Error fetching backend data:', err);
      setErrorMsg('Failed to load telemetry data from Cyverax Horus Shield server.');
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    if (currentUser?.mfaEnrollmentRequired) {
      // Phase 57 restricted admin session: console data APIs refuse
      // until MFA enrollment; My Account is the way through.
      setIsLoading(false);
      return;
    }
    if (currentUser) {
      reloadData();
      // Agents live in the server database now; refresh periodically so
      // enrollments from other sessions/hosts show up without a reload.
      const interval = setInterval(() => {
        api.getAgents()
          .then((agents) => setData(prev => ({ ...prev, agents })))
          .catch(() => undefined);
      }, 30000);
      return () => clearInterval(interval);
    }
  }, [currentUser, reloadData]);

  if (isAuthChecking) {
    return (
      <div className="min-h-screen bg-gray-950 flex items-center justify-center">
        <LoadingSpinner />
      </div>
    );
  }

  if (!currentUser) {
    return (
      <>
      <ToastViewport />
      <LoginView 
        themeMode={themeMode}
        onThemeChange={setThemeMode}
        onLoginSuccess={(u) => {
          setCurrentUser(u);
          if (u.mfaEnrollmentRequired) setCurrentView('myAccount');
          localStorage.setItem('eoh_operator_user', JSON.stringify(u));
        }} 
      />
      </>
    );
  }

  const handleAgentSelect = (agent: any) => {
    setSelectedAgent(agent);
    setCurrentView('inventory');
  };

  const handleBackToAgents = () => {
    setSelectedAgent(null);
    setCurrentView('agents');
  };

  const renderView = () => {
    if (isLoading && !data.dashboard) {
      return (
        <div className="p-6 h-[calc(100vh-4rem)] flex items-center justify-center">
          <LoadingSpinner />
        </div>
      );
    }

    if (errorMsg) {
      return (
        <div className="p-6 h-[calc(100vh-4rem)]">
          <ErrorDisplay message={errorMsg} />
        </div>
      );
    }

    switch (currentView) {
      case 'dashboard':
        return <DashboardView data={data.dashboard as DashboardData} onRefresh={reloadData} onNavigate={setCurrentView} />;
      case 'incidentGraph':
        return <HorusIncidentGraphView />;
      case 'socQueue':
        return <HorusSocQueueView />;
      case 'horusSiem':
        return <HorusSiemView />;
      case 'hunt':
        return <SecurityEventsView data={data.securityEvents || []} onRefresh={reloadData} focusAlertId={focusItem?.view === 'securityEvents' ? focusItem.id : undefined} focusNonce={focusItem?.nonce} />;
      case 'automate':
        return <HorusAutomateView />;
      case 'oracle':
        return <HorusOracleView />;
      case 'compliance':
        return <HorusComplianceView />;
      case 'intelligence':
        return <WebrootShieldView onRefresh={reloadData} />;

      // ELASTIC-CLASS HORUS SEARCH & ANALYTICS VIEWS
      case 'horusSearch':
        return <HorusSearchView />;
      case 'horusTimeline':
        return <HorusTimelineView />;
      case 'horusAttackDiscovery':
        return <HorusAttackDiscoveryView />;
      case 'horusEntityAnalytics':
        return <HorusEntityAnalyticsView />;
      case 'horusLiveQuery':
        return <HorusLiveQueryView />;
      case 'horusDetections':
        return <HorusDetectionsView />;
      case 'horusSuppression':
        return <HorusSuppressionView />;
      case 'horusVisualize':
        return <HorusVisualizeView />;
      case 'horusDataPlatform':
        return <HorusDataPlatformView />;
      case 'horusContentPacks':
        return <HorusContentPacksView />;
      case 'securityEvents':
        return <SecurityEventsView data={data.securityEvents || []} onRefresh={reloadData} focusAlertId={focusItem?.view === 'securityEvents' ? focusItem.id : undefined} focusNonce={focusItem?.nonce} />;
      case 'vulnerabilities':
        return <VulnerabilitiesView data={data.vulnerabilities || []} onRefresh={reloadData} focusId={focusItem?.view === 'vulnerabilities' ? focusItem.id : undefined} />;
      case 'fim':
        return <FimView data={data.fim || []} onRefresh={reloadData} />;
      case 'mitre':
        return <MitreView data={data.mitre || []} />;
      case 'wazuhSca':
        return <ScaView onRefresh={reloadData} />;
      case 'huntress':
        return <HuntressView onRefresh={reloadData} />;
      case 'webroot':
        return <WebrootShieldView onRefresh={reloadData} />;
      case 'agents':
        return <AgentsView data={data.agents || []} onAgentSelect={handleAgentSelect} onRefresh={reloadData} focusId={focusItem?.view === 'agents' ? focusItem.id : undefined} />;
      case 'inventory':
        return selectedAgent ? (
          <InventoryView agent={selectedAgent} onBack={handleBackToAgents} userId="admin" />
        ) : (
          <AgentsView data={data.agents || []} onAgentSelect={handleAgentSelect} onRefresh={reloadData} />
        );
      case 'users':
        return <UsersView data={data.users || []} roles={data.roles || []} onRefresh={reloadData} />;
      case 'roles':
        return <RolesView data={data.roles || []} policies={data.policies || []} onRefresh={reloadData} />;
      case 'policies':
        return <PoliciesView data={data.policies || []} roles={data.roles || []} onRefresh={reloadData} />;
      case 'rules':
        return <RulesView data={data.rules || []} onRefresh={reloadData} focusId={focusItem?.view === 'rules' ? focusItem.id : undefined} />;
      case 'decoders':
        return <DecodersView data={data.decoders || []} onRefresh={reloadData} />;
      case 'cdb':
        return <CdbListsView data={data.cdb || []} onRefresh={reloadData} />;
      case 'devtools':
        return <DevToolsView />;
      case 'myAccount':
        return <MyAccountView currentUser={currentUser} />;
      case 'suites':
        return <SuitesView />;
      case 'additions':
        return <AdditionsView />;
      case 'clientSoc':
        return <ClientSocView />;
      case 'cases':
        return <CasesView />;
      case 'assets':
        return <AssetsView />;
      case 'threatMap':
        return <ThreatMapView />;
      case 'reports':
        return <ReportsView />;
      case 'billing':
        return <BillingView />;
      case 'help':
        return <HelpView onNavigate={setCurrentView} version="0.69.0" />;
      case 'branding':
        return <BrandingView />;
      case 'configuration':
        return <ConfigurationView />;
      case 'integrations':
        return <IntegrationsView />;
      case 'api':
        return <ApiView />;
      default:
        return <DashboardView data={data.dashboard as DashboardData} onRefresh={reloadData} onNavigate={setCurrentView} />;
    }
  };

  return (
    <div className="flex h-dvh text-slate-900 dark:text-gray-100 font-sans overflow-hidden">
      <a href="#main-content" className="skip-link">{t('Skip to main content')}</a>
      {/* Phone backdrop for the off-canvas nav (phase 25) */}
      {sidebarOpen && (
        <button
          type="button"
          aria-label={t('Close navigation')}
          onClick={() => handleToggleSidebar(false)}
          className="fixed inset-0 z-30 bg-slate-950/60 backdrop-blur-[2px] md:hidden"
        />
      )}
      <Sidebar
        isOpen={sidebarOpen}
        setIsOpen={handleToggleSidebar}
        currentView={currentView}
        setView={(v) => {
          if (v !== 'inventory') setSelectedAgent(null);
          setCurrentView(v);
          // Navigating on a phone closes the off-canvas nav.
          if (window.innerWidth < 768) setSidebarOpen(false);
        }}
        currentUser={currentUser}
        agentsTotal={(data.agents || []).length}
        agentsOnline={(data.agents || []).filter((a: any) => /^(online|active)$/i.test(String(a.status || '').trim()) && !a.isolated).length}
        criticalAlerts={(data.securityEvents || []).filter((a: any) => Number(a.level) >= 12).length}
      />
      <div className={`flex flex-col flex-1 min-w-0 transition-all duration-300 ease-in-out ml-0 ${sidebarOpen ? 'md:ml-64' : 'md:ml-[76px]'} h-full`}>
        <Header
          onNavigate={(v, itemId) => {
            if (itemId) setFocusItem({ view: v, id: itemId, nonce: Date.now() });
            setCurrentView(v);
          }} 
          currentUser={currentUser} 
          onLogout={handleLogout}
          themeMode={themeMode}
          onThemeChange={setThemeMode}
        />
        <main id="main-content" tabIndex={-1} className="flex-1 overflow-y-auto overflow-x-hidden relative pb-[calc(4.75rem+env(safe-area-inset-bottom))] md:pb-[env(safe-area-inset-bottom)]">
          {currentUser.mfaEnrollmentRequired && currentView !== 'myAccount' && (
            <div role="alert" className="mx-5 mt-4 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-full border border-amber-200 bg-amber-50 px-4 py-2 text-xs font-semibold text-amber-800 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200 md:mx-9">
              <span>{t('Administrator two-factor authentication is required.')}</span>
              <button type="button" onClick={() => setCurrentView('myAccount')}
                className="font-bold text-[#007aff] hover:underline">
                {t('Enroll an authenticator app in My Account')}
              </button>
            </div>
          )}
          {renderView()}
        </main>
        {/* Phase 67 mobile bottom nav (<=768px only; desktop sidebar preserved) */}
        <nav aria-label={t('Mobile')} className="eoh-mobile-nav fixed inset-x-0 bottom-0 z-40 grid grid-cols-5 md:hidden">
          {([
            { view: 'dashboard', label: 'Dashboard', Icon: LayoutDashboard },
            { view: 'socQueue', label: 'SOC', Icon: Shield },
            { view: 'horusSiem', label: 'SIEM', Icon: Radar },
            { view: 'agents', label: 'Endpoints', Icon: MonitorSmartphone },
          ] as const).map(({ view, label, Icon }) => (
            <button key={view} type="button" aria-current={currentView === view ? 'page' : undefined}
              onClick={() => { setCurrentView(view); setSidebarOpen(false); }}
              className={`flex min-h-[56px] flex-col items-center justify-center gap-0.5 text-[10px] font-semibold ${currentView === view ? 'text-[#007aff]' : 'text-slate-500 dark:text-slate-400'}`}>
              <Icon size={20} aria-hidden="true" />{t(label)}
            </button>
          ))}
          <button type="button" aria-expanded={sidebarOpen} aria-label={t('Menu')}
            onClick={() => handleToggleSidebar(true)}
            className="flex min-h-[56px] flex-col items-center justify-center gap-0.5 text-[10px] font-semibold text-slate-500 dark:text-slate-400">
            <Menu size={20} aria-hidden="true" />{t('Menu')}
          </button>
        </nav>
        <ToastViewport />
      </div>
    </div>
  );
}
