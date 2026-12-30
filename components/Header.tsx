import React, { useState, useEffect, useRef } from 'react';
import { Search, Bell, ChevronDown, RefreshCw, AlertTriangle, Shield, Server, Bug, X, LogOut, Sun, Moon, Monitor, CircleHelp, Plus } from 'lucide-react';
import { api } from '../services/api';
import { t, useLanguage, setLanguage, Language } from '../services/i18n';
import { notify } from '../services/toast';

interface HeaderProps {
  onNavigate?: (view: string, itemId?: string) => void;
  currentUser?: { email: string; name: string } | null;
  onLogout?: () => void;
  themeMode?: 'dark' | 'light' | 'auto';
  onThemeChange?: (mode: 'dark' | 'light' | 'auto') => void;
}

export const Header: React.FC<HeaderProps> = ({
  onNavigate, 
  currentUser, 
  onLogout,
  themeMode = 'auto',
  onThemeChange
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState<{ agents: any[]; alerts: any[]; rules: any[]; vulnerabilities: any[] } | null>(null);
  const [isSearching, setIsSearching] = useState(false);
  const [showSearchDropdown, setShowSearchDropdown] = useState(false);

  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [instances, setInstances] = useState<any[]>([]);
  const [instanceId, setInstanceId] = useState(() => localStorage.getItem('eoh-instance-id') || 'default');
  useEffect(() => {
    api.getInstances().then((list) => {
      const visible = Array.isArray(list) ? list : [];
      setInstances(visible);
      // Tenant correctness: a stored instance selection from a previous
      // account/session must not stick when this user cannot access it
      // (every request would 403 / show another client's scope label).
      const stored = localStorage.getItem('eoh-instance-id') || 'default';
      if (visible.length && stored !== 'all' && !visible.some((i: any) => i.id === stored)) {
        localStorage.setItem('eoh-instance-id', visible[0].id);
        setInstanceId(visible[0].id);
        window.location.reload();
      }
    }).catch(() => {});
  }, []);
  const [alertsList, setAlertsList] = useState<any[]>([]);
  const language = useLanguage();
  
  const [profileOpen, setProfileOpen] = useState(false);

  const searchRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault(); searchInputRef.current?.focus(); searchInputRef.current?.select();
      }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, []);
  const notifRef = useRef<HTMLDivElement>(null);
  const profileRef = useRef<HTMLDivElement>(null);

  const userInitials = currentUser?.name
    ? currentUser.name.split(' ').map(n => n[0]).join('').substring(0, 2).toUpperCase()
    : (currentUser?.email ? currentUser.email.substring(0, 2).toUpperCase() : '—');

  const userName = currentUser?.name || (currentUser?.email ? currentUser.email.split('@')[0] : t('No data yet'));
  const userEmail = currentUser?.email || t('No data yet');

  // Close dropdowns when clicking outside
  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (searchRef.current && !searchRef.current.contains(event.target as Node)) {
        setShowSearchDropdown(false);
      }
      if (notifRef.current && !notifRef.current.contains(event.target as Node)) {
        setNotificationsOpen(false);
      }
      if (profileRef.current && !profileRef.current.contains(event.target as Node)) {
        setProfileOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  // Live search effect
  useEffect(() => {
    if (!searchQuery.trim()) {
      setSearchResults(null);
      setShowSearchDropdown(false);
      return;
    }

    const timer = setTimeout(async () => {
      setIsSearching(true);
      try {
        const results = await api.globalSearch(searchQuery);
        setSearchResults(results);
        setShowSearchDropdown(true);
      } catch (err) {
        console.error(err);
      } finally {
        setIsSearching(false);
      }
    }, 250);

    return () => clearTimeout(timer);
  }, [searchQuery]);

  // Load notifications from the server (read state persists there).
  const fetchNotifications = async () => {
    try {
      const data = await api.getNotifications();
      const list = Array.isArray(data?.notifications) ? data.notifications : [];
      setAlertsList(list.filter((a: any) => !a.read));
    } catch (e) {
      console.error(e);
    }
  };

  const clearNotifications = async () => {
    try { await api.markNotificationsRead(); } catch (e) { console.error(e); }
    setAlertsList([]);
  };

  useEffect(() => {
    fetchNotifications();
  }, []);

  const handleSelectResult = (view: string, itemId?: string) => {
    setShowSearchDropdown(false);
    setSearchQuery('');
    if (onNavigate) onNavigate(view, itemId);
  };

  return (
    <header className="eoh-glass text-slate-800 dark:text-gray-100 z-30 transition-all duration-300 ease-in-out select-none" style={{ borderLeft: 'none', borderRight: 'none', borderTop: 'none' }}>
      <div className="flex items-center justify-between h-16 px-3 sm:px-4 md:px-6 gap-2">
        
        {/* Left Section: Global Search */}
        <div className="flex items-center space-x-2 sm:space-x-3 md:space-x-4 min-w-0 flex-1">
          
          {/* Search Input with Live Dropdown */}
          <div className="relative min-w-0 flex-1 sm:flex-none" ref={searchRef}>
            <div className="flex items-center bg-white/60 dark:bg-white/[0.07] border border-[var(--eoh-hairline)] rounded-full px-3.5 py-1.5 transition-colors w-full min-w-0 max-w-[11rem] sm:max-w-none sm:w-64 md:w-80">
              <Search className="text-slate-400 dark:text-gray-400 shrink-0" size={16} />
              <input
                ref={searchInputRef}
                type="text" 
                placeholder={t('Search CVEs, rules, IP, agents...')}
                aria-label={t('Search CVEs, rules, IP, agents...')}
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onFocus={() => searchQuery.trim() && setShowSearchDropdown(true)}
                className="bg-transparent text-slate-900 dark:text-white ml-2.5 focus:outline-none w-full text-xs placeholder-slate-400 dark:placeholder-gray-500 font-medium" 
              />
              {isSearching ? (
                <RefreshCw className="animate-spin text-indigo-500 dark:text-indigo-400 shrink-0" size={14} />
              ) : searchQuery ? (
                <button onClick={() => setSearchQuery('')} aria-label={t('Clear search')} className="text-slate-400 hover:text-slate-700 dark:text-gray-400 dark:hover:text-white">
                  <X size={14} />
                </button>
              ) : (
                <kbd className="hidden shrink-0 rounded-md border border-[var(--eoh-hairline)] bg-white/70 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-400 dark:bg-white/10 sm:block">⌘K</kbd>
              )}
            </div>

            {/* Search Dropdown Popover */}
            {showSearchDropdown && searchResults && (
              <div className="absolute top-11 left-0 w-[min(24rem,calc(100vw-1.5rem))] eoh-glass rounded-[20px] p-3 z-50 max-h-96 overflow-y-auto space-y-3">
                {searchResults.agents.length > 0 && (
                  <div>
                    <div className="text-[10px] font-bold text-slate-400 dark:text-gray-400 uppercase tracking-wider mb-1.5 flex items-center">
                      <Server size={12} className="mr-1 text-indigo-500 dark:text-indigo-400" /> {t('Agents')}
                    </div>
                    <div className="space-y-1">
                      {searchResults.agents.slice(0, 3).map(agent => (
                        <div 
                          key={agent.id} 
                          onClick={() => handleSelectResult('agents', agent.id)}
                          className="p-2 hover:bg-slate-100 dark:hover:bg-gray-800 rounded-xl cursor-pointer transition-colors text-xs flex justify-between items-center"
                        >
                          <span className="font-bold text-slate-800 dark:text-white">{agent.name}</span>
                          <span className="text-slate-400 dark:text-gray-400 font-mono text-[10px]">{agent.ip}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {searchResults.rules.length > 0 && (
                  <div>
                    <div className="text-[10px] font-bold text-slate-400 dark:text-gray-400 uppercase tracking-wider mb-1.5 flex items-center">
                      <Shield size={12} className="mr-1 text-amber-500 dark:text-amber-400" /> {t('Detection Rules')}
                    </div>
                    <div className="space-y-1">
                      {searchResults.rules.slice(0, 3).map(rule => (
                        <div 
                          key={rule.id} 
                          onClick={() => handleSelectResult('rules', rule.id)}
                          className="p-2 hover:bg-slate-100 dark:hover:bg-gray-800 rounded-xl cursor-pointer transition-colors text-xs flex justify-between items-center"
                        >
                          <span className="font-bold text-indigo-600 dark:text-indigo-400 font-mono">#{rule.id}</span>
                          <span className="text-slate-700 dark:text-gray-300 truncate max-w-[200px]">{rule.description}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {searchResults.vulnerabilities.length > 0 && (
                  <div>
                    <div className="text-[10px] font-bold text-slate-400 dark:text-gray-400 uppercase tracking-wider mb-1.5 flex items-center">
                      <Bug size={12} className="mr-1 text-red-500 dark:text-red-400" /> {t('Vulnerabilities')}
                    </div>
                    <div className="space-y-1">
                      {searchResults.vulnerabilities.slice(0, 3).map(v => (
                        <div 
                          key={v.id} 
                          onClick={() => handleSelectResult('vulnerabilities', v.id)}
                          className="p-2 hover:bg-slate-100 dark:hover:bg-gray-800 rounded-xl cursor-pointer transition-colors text-xs flex justify-between items-center"
                        >
                          <span className="font-bold text-red-600 dark:text-red-400 font-mono">{v.cve}</span>
                          <span className="text-slate-500 dark:text-gray-400">{v.package}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {searchResults.alerts.length > 0 && (
                  <div>
                    <div className="text-[10px] font-bold text-slate-400 dark:text-gray-400 uppercase tracking-wider mb-1.5 flex items-center">
                      <AlertTriangle size={12} className="mr-1 text-red-500 dark:text-red-400" /> {t('Security Alerts')}
                    </div>
                    <div className="space-y-1">
                      {searchResults.alerts.slice(0, 3).map(alert => (
                        <div
                          key={alert.id}
                          onClick={() => handleSelectResult('securityEvents', alert.id)}
                          className="p-2 hover:bg-slate-100 dark:hover:bg-gray-800 rounded-xl cursor-pointer transition-colors text-xs flex justify-between items-center"
                        >
                          <span className="font-bold text-slate-800 dark:text-white truncate max-w-[220px]">{alert.rule || alert.description}</span>
                          <span className="text-red-500 dark:text-red-400 font-mono text-[10px] shrink-0">{t('Lvl')} {alert.level}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {searchResults.agents.length === 0 && searchResults.alerts.length === 0 && searchResults.rules.length === 0 && searchResults.vulnerabilities.length === 0 && (
                  <div className="p-4 text-center text-xs text-slate-400 dark:text-gray-400 italic">
                    {t('No matching items found for')} "{searchQuery}"
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Right Section: Theme Switcher, Notifications, Profile */}
        <div className="flex items-center space-x-2 sm:space-x-3 md:space-x-4 min-w-0 flex-1">
          
          {/* Language Toggle (EN/ES core navigation & labels) */}
          <div
            className="hidden min-[420px]:flex items-center bg-white/60 dark:bg-white/[0.07] border border-[var(--eoh-hairline)] rounded-full p-1 shadow-xs"
            title={t('Language / Idioma')}
          >
            {(['en', 'es'] as Language[]).map((lang) => (
              <button
                key={lang}
                onClick={() => setLanguage(lang)}
                className={`px-2 py-1 rounded-lg text-[11px] font-black uppercase transition-all ${
                  language === lang
                    ? 'bg-indigo-600 text-white shadow-md'
                    : 'text-slate-500 dark:text-gray-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {lang}
              </button>
            ))}
          </div>

          {/* Appearance: Dark / Light / System segmented control (phase 60) */}
          <div className="eoh-segmented flex items-center gap-0.5" role="group" aria-label={t('Appearance Mode')}>
            {([
              { id: 'light', label: t('Light Mode'), icon: <Sun size={14} /> },
              { id: 'dark', label: t('Dark Mode'), icon: <Moon size={14} /> },
              { id: 'auto', label: t('System Auto'), icon: <Monitor size={14} /> },
            ] as const).map((mode) => (
              <button key={mode.id} type="button" title={mode.label} aria-label={mode.label}
                aria-pressed={themeMode === mode.id}
                onClick={() => onThemeChange?.(mode.id)}
                className="p-1.5 text-slate-500 hover:text-[#007aff] dark:text-slate-300">
                {mode.icon}
              </button>
            ))}
          </div>

          {instances.length > 1 && (
            <select value={instanceId} title={t('Instance')} aria-label={t('Instance')}
              onChange={(e) => { setInstanceId(e.target.value); localStorage.setItem('eoh-instance-id', e.target.value); window.location.reload(); }}
              className="hidden sm:block max-w-[9rem] bg-white/60 dark:bg-white/[0.07] border border-[var(--eoh-hairline)] rounded-full px-2 py-2 text-xs font-bold text-slate-700 dark:text-gray-300">
              <option value="all">{t('All instances')}</option>
              {instances.map((i: any) => <option key={i.id} value={i.id}>{i.name}</option>)}
            </select>
          )}

          {/* Notifications Bell */}
          <div className="relative" ref={notifRef}>
            <button
              onClick={() => { fetchNotifications(); setNotificationsOpen(!notificationsOpen); }}
              aria-label={t('Critical Alerts')}
              aria-expanded={notificationsOpen}
              aria-haspopup="true"
              className="relative p-2 bg-white/60 dark:bg-white/[0.07] border border-[var(--eoh-hairline)] rounded-full hover:border-indigo-500 transition-colors shadow-xs"
            >
              <Bell size={18} className="text-slate-600 hover:text-indigo-600 dark:text-gray-400 dark:hover:text-indigo-400" />
              {alertsList.length > 0 && (
                <span className="absolute top-1 right-1 h-2.5 w-2.5 bg-red-500 rounded-full animate-ping"></span>
              )}
            </button>

            {/* Notifications Dropdown */}
            {notificationsOpen && (
              <div className="absolute right-0 top-11 w-[min(20rem,calc(100vw-1.5rem))] eoh-glass rounded-[20px] p-4 z-50 space-y-3">
                <div className="flex items-center justify-between border-b border-slate-100 dark:border-gray-800 pb-2">
                  <span className="text-xs font-bold text-slate-900 dark:text-white flex items-center">
                    <AlertTriangle size={14} className="text-red-500 dark:text-red-400 mr-2" /> {t('Critical Alerts')} ({alertsList.length})
                  </span>
                  <button onClick={clearNotifications} className="text-[11px] text-slate-400 hover:text-slate-700 dark:text-gray-400 dark:hover:text-white">{t('Clear')}</button>
                </div>

                <div className="max-h-64 overflow-y-auto space-y-2">
                  {alertsList.length > 0 ? (
                    alertsList.slice(0, 5).map(alert => (
                      <div key={alert.id} className="p-2.5 bg-red-50/50 dark:bg-gray-950/80 rounded-xl border border-red-200 dark:border-red-500/20 space-y-1">
                        <div className="flex justify-between text-xs">
                          <span className="font-bold text-red-600 dark:text-red-400">{alert.rule || '—'}</span>
                          <span className="text-slate-400 dark:text-gray-500 font-mono text-[10px]">{alert.time}</span>
                        </div>
                        <p className="text-xs text-slate-600 dark:text-gray-300 line-clamp-2">{alert.description}</p>
                      </div>
                    ))
                  ) : (
                    <div className="text-center py-6 text-xs text-slate-400 dark:text-gray-500 italic">{t('No unread critical alerts')}</div>
                  )}
                </div>
              </div>
            )}
          </div>

          <button type="button" onClick={() => onNavigate?.('help')}
            aria-label={t('Help')} title={t('Help')}
            className="hidden rounded-full border border-[var(--eoh-hairline)] bg-white/60 p-2 text-slate-600 transition-colors hover:text-[#007aff] dark:bg-white/[0.07] dark:text-slate-300 sm:block">
            <CircleHelp size={17} />
          </button>
          <button type="button" onClick={() => onNavigate?.('socQueue')}
            className="hidden items-center gap-1.5 rounded-full bg-indigo-600 px-4 py-2 text-xs font-bold text-white transition-all hover:bg-indigo-700 md:flex">
            <Plus size={14} />{t('New Incident')}
          </button>

          {/* User Profile */}
          <div className="relative" ref={profileRef}>
            <button type="button"
              onClick={() => setProfileOpen(!profileOpen)}
              aria-label={t('My Account')}
              aria-expanded={profileOpen}
              aria-haspopup="menu"
              className="flex items-center space-x-2.5 cursor-pointer bg-white/60 dark:bg-white/[0.07] border border-[var(--eoh-hairline)] p-1.5 px-2.5 rounded-full transition-all hover:border-indigo-500 shadow-xs"
            >
              <div className="w-7 h-7 rounded-full bg-gradient-to-br from-[#007aff] to-[#00c7be] flex items-center justify-center font-extrabold text-xs text-white shadow-md">
                {userInitials}
              </div>
              <span className="hidden md:inline text-xs font-bold text-slate-800 dark:text-gray-200">{userName}</span>
              <ChevronDown size={12} className="text-gray-500" aria-hidden="true" />
            </button>

            {profileOpen && (
              <div className="absolute right-0 top-11 w-56 eoh-glass rounded-[20px] p-2 z-50 text-xs space-y-1">
                <div className="px-3 py-2 border-b border-slate-100 dark:border-gray-800">
                  <p className="font-bold text-slate-900 dark:text-white truncate">{userName}</p>
                  <p className="text-slate-400 dark:text-gray-400 text-[10px] truncate font-mono">{userEmail}</p>
                </div>
                <button 
                  onClick={() => { setProfileOpen(false); if (onNavigate) onNavigate('myAccount'); }}
                  className="w-full text-left px-3 py-2 text-slate-700 dark:text-gray-300 hover:bg-slate-100 dark:hover:bg-gray-800 rounded-xl transition-colors font-bold text-amber-600 dark:text-amber-400 flex items-center justify-between"
                >
                  <span>{t('My Account')}</span>
                </button>
                <button 
                  onClick={() => { setProfileOpen(false); if (onNavigate) onNavigate('branding'); }}
                  className="w-full text-left px-3 py-2 text-slate-700 dark:text-gray-300 hover:bg-slate-100 dark:hover:bg-gray-800 rounded-xl transition-colors font-medium"
                >
                  {t('Branding & Whitelabel')}
                </button>
                <button 
                  onClick={() => { setProfileOpen(false); if (onNavigate) onNavigate('integrations'); }}
                  className="w-full text-left px-3 py-2 text-slate-700 dark:text-gray-300 hover:bg-slate-100 dark:hover:bg-gray-800 rounded-xl transition-colors font-medium"
                >
                  {t('Enterprise Integrations & LDAPS')}
                </button>
                <button 
                  onClick={() => { setProfileOpen(false); if (onNavigate) onNavigate('configuration'); }}
                  className="w-full text-left px-3 py-2 text-slate-700 dark:text-gray-300 hover:bg-slate-100 dark:hover:bg-gray-800 rounded-xl transition-colors font-medium"
                >
                  {t('System Settings')}
                </button>
                <button 
                  onClick={() => { setProfileOpen(false); if (onNavigate) onNavigate('api'); }}
                  className="w-full text-left px-3 py-2 text-slate-700 dark:text-gray-300 hover:bg-slate-100 dark:hover:bg-gray-800 rounded-xl transition-colors font-medium"
                >
                  {t('API Keys')}
                </button>
                {onLogout && (
                  <button 
                    onClick={() => { setProfileOpen(false); onLogout(); }}
                    className="w-full text-left px-3 py-2 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/50 rounded-xl transition-colors font-bold flex items-center"
                  >
                    <LogOut size={14} className="mr-2" /> {t('Log Out')}
                  </button>
                )}
              </div>
            )}
          </div>

        </div>
      </div>
    </header>
  );
};

export default Header;
