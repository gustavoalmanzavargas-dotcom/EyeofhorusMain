import React, { useState, useEffect } from 'react';
import { Server, CheckCircle } from 'lucide-react';
import { PageHeader, Card } from '../UI';
import { t } from '../../services/i18n';
import { api } from '../../services/api';

interface MyAccountViewProps {
  currentUser?: { email: string; name: string; uid?: string } | null;
}

export const MyAccountView: React.FC<MyAccountViewProps> = ({ currentUser }) => {
  const name = currentUser?.name || (currentUser?.email ? currentUser.email.split('@')[0] : t('No data yet'));
  const email = currentUser?.email || t('No data yet');
  const [agentCount, setAgentCount] = useState<number | null>(null);

  useEffect(() => {
    api.getAgents()
      .then((agents) => setAgentCount(Array.isArray(agents) ? agents.length : 0))
      .catch(() => setAgentCount(null));
  }, []);

  return (
    <div className="p-8 space-y-8 max-w-6xl mx-auto">
      <PageHeader title="My Account" />

      {/* Profile Overview Card */}
      <Card className="border border-slate-200 dark:border-gray-800 p-6 space-y-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 pb-6 border-b border-slate-100 dark:border-gray-800">
          <div className="flex items-center space-x-4">
            <div className="w-16 h-16 rounded-2xl bg-gradient-to-tr from-amber-500 via-indigo-600 to-purple-600 flex items-center justify-center text-white font-black text-2xl shadow-xl">
              {name.split(' ').map(n => n[0]).join('').substring(0, 2).toUpperCase()}
            </div>
            <div>
              <h2 className="text-xl font-black text-slate-900 dark:text-white">{name}</h2>
              <p className="text-sm font-mono text-slate-500 dark:text-gray-400 mt-0.5">{email}</p>
            </div>
          </div>

          <div className="flex items-center space-x-3">
            <div className="bg-slate-100 dark:bg-gray-800/80 p-3 rounded-2xl border border-slate-200 dark:border-gray-700 text-center min-w-[120px]">
              <div className="text-[10px] uppercase font-mono font-bold text-slate-400 dark:text-gray-400">{t('Membership Tier')}</div>
              <div className="text-sm font-extrabold text-slate-900 dark:text-white mt-0.5">{t('No plan configured')}</div>
            </div>
          </div>
        </div>

        {/* Account Details Grid */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="p-4 bg-slate-50 dark:bg-gray-900/60 rounded-2xl border border-slate-200 dark:border-gray-800">
            <div className="text-slate-400 dark:text-gray-500 font-mono font-bold uppercase text-[10px] mb-1">{t('Organization')}</div>
            <div className="font-bold text-slate-900 dark:text-white text-sm">{t('No data yet')}</div>
          </div>
          <div className="p-4 bg-slate-50 dark:bg-gray-900/60 rounded-2xl border border-slate-200 dark:border-gray-800">
            <div className="text-slate-400 dark:text-gray-500 font-mono font-bold uppercase text-[10px] mb-1">{t('Authentication')}</div>
            <div className="font-bold text-slate-900 dark:text-white text-sm flex items-center gap-1.5">
              <CheckCircle size={14} className="text-emerald-500" /> {t('Local account')}
            </div>
          </div>
          <div className="p-4 bg-slate-50 dark:bg-gray-900/60 rounded-2xl border border-slate-200 dark:border-gray-800">
            <div className="text-slate-400 dark:text-gray-500 font-mono font-bold uppercase text-[10px] mb-1">{t('Primary Region')}</div>
            <div className="font-bold text-slate-900 dark:text-white text-sm">{t('No data yet')}</div>
          </div>
        </div>
      </Card>

      {/* Membership & Subscription Details Banner */}
      <Card className="border border-slate-200 dark:border-gray-800 p-6 space-y-6 shadow-xl relative overflow-hidden">
        <div>
          <div className="font-black text-lg text-slate-900 dark:text-white">{t('Membership')}</div>
          <p className="text-xs text-slate-600 dark:text-gray-300 font-medium mt-1">
            {t('No subscription or membership plan is configured for this account.')}
          </p>
        </div>

        <div className="space-y-2 p-4 bg-white/80 dark:bg-gray-950/80 rounded-2xl border border-slate-200 dark:border-gray-800 backdrop-blur-md">
          <div className="flex justify-between text-xs font-bold">
            <span className="text-slate-700 dark:text-gray-300 flex items-center gap-1.5">
              <Server size={14} className="text-indigo-500" />
              {t('Registered Agents')}
            </span>
            <span className="text-indigo-600 dark:text-indigo-400 font-mono">
              {agentCount === null ? t('No data yet') : `${agentCount} ${t(agentCount === 1 ? 'agent' : 'agents')}`}
            </span>
          </div>
          <div className="text-[11px] text-slate-500 dark:text-gray-400">
            {agentCount === 0 ? t('Connect an agent to start collecting telemetry.') : t('As returned by the server.')}
          </div>
        </div>
      </Card>
    </div>
  );
};

export default MyAccountView;
