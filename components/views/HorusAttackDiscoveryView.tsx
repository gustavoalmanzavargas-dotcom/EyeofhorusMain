import React, { useState, useEffect } from 'react';
import { t } from '../../services/i18n';
import { 
  ShieldAlert, GitCommit, ChevronRight, AlertTriangle, CheckCircle, 
  BrainCircuit, Activity, Lock, Users, Monitor, Globe, ArrowRight, 
  Sparkles, RefreshCw, Zap, Shield, Play
} from 'lucide-react';
import { PageHeader, Card, Modal } from '../UI';
import { api } from '../../services/api';
import { AttackDiscoveryStory, MlAnomalyRecord } from '../../types';

export const HorusAttackDiscoveryView: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'stories' | 'ml' | 'graph'>('stories');
  const [stories, setStories] = useState<AttackDiscoveryStory[]>([]);
  const [selectedStory, setSelectedStory] = useState<AttackDiscoveryStory | null>(null);
  const [mlAnomalies, setMlAnomalies] = useState<MlAnomalyRecord[]>([]);
  const [containmentResult, setContainmentResult] = useState<string | null>(null);
  const [isGeneratingAiAnalysis, setIsGeneratingAiAnalysis] = useState(false);
  const [aiReport, setAiReport] = useState<string | null>(null);
  const [graphStatus, setGraphStatus] = useState<any>(null);
  const [graphMsg, setGraphMsg] = useState<string | null>(null);
  const [pathFrom, setPathFrom] = useState('');
  const [pathTo, setPathTo] = useState('');
  const [pathResult, setPathResult] = useState<any>(null);
  const loadGraph = async () => {
    try { setGraphStatus(await api.getGraphStatus()); }
    catch (e) { setGraphMsg('Graph status unavailable: ' + String((e as any)?.message || e)); }
  };
  const handleRebuildGraph = async () => {
    try {
      const r = await api.rebuildGraph();
      setGraphMsg(`Graph rebuilt from stored records: ${r.nodes} node(s), ${r.edges} edge(s).`);
      loadGraph();
    } catch (e) { setGraphMsg('Rebuild failed (admin required): ' + String((e as any)?.message || e)); }
  };
  const handleGraphPath = async () => {
    try { setPathResult(await api.getGraphPath(pathFrom.trim(), pathTo.trim())); }
    catch (e) { setGraphMsg('Path query failed: ' + String((e as any)?.message || e)); }
  };

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    try {
      const [storyData, mlData] = await Promise.all([
        api.getAttackDiscoveryStories(),
        api.getMlAnomalies()
      ]);
      setStories(Array.isArray(storyData) ? storyData : []);
      if (storyData.length > 0) setSelectedStory(storyData[0]);
      setMlAnomalies(Array.isArray(mlData) ? mlData : []);
    } catch (e) {
      console.error(e);
    }
  };

  const handleContainAttack = async (id: string) => {
    try {
      await api.containAttackStory(id);
      setContainmentResult(`Containment request submitted for Attack Story ${id}.`);
      loadData();
    } catch (e) {
      console.error(e);
    }
  };

  const handleGenerateAiAnalysis = async (story: AttackDiscoveryStory) => {
    setIsGeneratingAiAnalysis(true);
    setAiReport(null);
    try {
      const res = await api.askOracle(`Analyze this Attack Discovery Story:
Title: ${story.title}
Threat Actor: ${story.threatActor}
Stages: ${story.stages.map(s => `Stage ${s.stageNumber}: ${s.tactic} - ${s.description}`).join('; ')}
Provide an executive breach briefing and concrete 4-step remediation plan.`);
      setAiReport(res.reply);
    } catch (e) {
      console.error(e);
    } finally {
      setIsGeneratingAiAnalysis(false);
    }
  };

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="HORUS ATTACK DISCOVERY & ML SECURITY ANALYTICS">
        <div className="flex items-center gap-3">
          <button
            onClick={() => setActiveTab('stories')}
            className={`px-4 py-2 rounded-xl text-xs font-bold transition-all flex items-center gap-2 ${
              activeTab === 'stories' 
                ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/30' 
                : 'bg-white dark:bg-gray-900 border border-slate-200 dark:border-gray-800 text-slate-700 dark:text-gray-300 hover:bg-slate-50'
            }`}
          >
            <ShieldAlert size={14} />
            <span>Attack Discovery Stories ({stories.length})</span>
          </button>
          <button
            onClick={() => setActiveTab('ml')}
            className={`px-4 py-2 rounded-xl text-xs font-bold transition-all flex items-center gap-2 ${
              activeTab === 'ml' 
                ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/30' 
                : 'bg-white dark:bg-gray-900 border border-slate-200 dark:border-gray-800 text-slate-700 dark:text-gray-300 hover:bg-slate-50'
            }`}
          >
            <BrainCircuit size={14} />
            <span>ML Anomaly Detections ({mlAnomalies.length})</span>
          </button>
          <button
            onClick={() => { setActiveTab('graph'); loadGraph(); }}
            className={`px-4 py-2 rounded-xl text-xs font-bold transition-all flex items-center gap-2 ${
              activeTab === 'graph'
                ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/30'
                : 'bg-white dark:bg-gray-900 border border-slate-200 dark:border-gray-800 text-slate-700 dark:text-gray-300 hover:bg-slate-50'
            }`}
          >
            <GitCommit size={14} />
            <span>Graph Core (Attack Paths)</span>
          </button>
        </div>
      </PageHeader>

      {containmentResult && (
        <div className="p-4 bg-emerald-950/80 border border-emerald-500 rounded-2xl flex items-center justify-between text-xs text-emerald-200 font-bold">
          <div className="flex items-center space-x-2">
            <CheckCircle size={16} className="text-emerald-400 shrink-0" />
            <span>{containmentResult}</span>
          </div>
          <button onClick={() => setContainmentResult(null)} className="text-emerald-400 hover:text-white">{t('Dismiss')}</button>
        </div>
      )}

      {activeTab === 'graph' ? (
        <GraphCorePanel status={graphStatus} msg={graphMsg} pathFrom={pathFrom} pathTo={pathTo}
          setPathFrom={setPathFrom} setPathTo={setPathTo} pathResult={pathResult}
          onRebuild={handleRebuildGraph} onPath={handleGraphPath} onRefresh={loadGraph} />
      ) : activeTab === 'stories' ? (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Stories List */}
          <div className="space-y-4">
            <h3 className="text-xs font-black uppercase tracking-wider text-slate-500 dark:text-gray-400">
              Coalesced Attack Stories
            </h3>
            <div className="space-y-3">
              {stories.length === 0 && (
                <p className="text-xs text-slate-400 dark:text-gray-500 italic py-8 text-center">No data yet — connect an agent.</p>
              )}
              {stories.map((story) => (
                <div
                  key={story.id}
                  onClick={() => setSelectedStory(story)}
                  className={`p-4 rounded-2xl border cursor-pointer transition-all ${
                    selectedStory?.id === story.id
                      ? 'bg-indigo-600/10 border-indigo-500 shadow-md'
                      : 'bg-white dark:bg-gray-900 border-slate-200 dark:border-gray-800 hover:border-slate-300'
                  }`}
                >
                  <div className="flex items-center justify-between text-[10px] font-mono mb-2">
                    <span className="font-bold text-red-500 bg-red-100 dark:bg-red-950/80 px-2 py-0.5 rounded-full">
                      {story.id} • {story.confidence}
                    </span>
                    <span className="text-slate-400">{story.lastUpdate}</span>
                  </div>
                  <h4 className="text-xs font-bold text-slate-900 dark:text-white line-clamp-2">
                    {story.title}
                  </h4>
                  <div className="flex items-center justify-between mt-3 text-[11px]">
                    <span className="text-slate-500 dark:text-gray-400 font-mono">{story.stages.length} Killchain Stages</span>
                    <span className={`px-2 py-0.5 rounded font-bold text-[10px] ${
                      story.status === 'Active Attack' ? 'bg-red-500 text-white animate-pulse' : 'bg-emerald-500 text-white'
                    }`}>
                      {story.status}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Detailed Story View */}
          {selectedStory && (
            <div className="lg:col-span-2 space-y-6">
              <Card className="p-6 space-y-6">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-slate-100 dark:border-gray-800">
                  <div>
                    <div className="flex items-center gap-2 text-xs font-mono mb-1">
                      <span className="font-black text-red-500">STORY ID: {selectedStory.id}</span>
                      <span>•</span>
                      <span className="text-indigo-600 dark:text-indigo-400 font-bold">Threat Actor: {selectedStory.threatActor}</span>
                    </div>
                    <h2 className="text-lg font-black text-slate-900 dark:text-white">
                      {selectedStory.title}
                    </h2>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleGenerateAiAnalysis(selectedStory)}
                      disabled={isGeneratingAiAnalysis}
                      className="px-3.5 py-2 bg-indigo-50 dark:bg-indigo-950/80 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-600 hover:text-white rounded-xl text-xs font-bold flex items-center gap-1.5 transition-all"
                    >
                      {isGeneratingAiAnalysis ? <RefreshCw className="animate-spin" size={13} /> : <Sparkles size={13} />}
                      <span>{t('Oracle Briefing')}</span>
                    </button>
                    <button
                      onClick={() => handleContainAttack(selectedStory.id)}
                      disabled={selectedStory.status === 'Contained'}
                      className={`px-4 py-2 rounded-xl text-xs font-bold flex items-center gap-1.5 shadow-md transition-all ${
                        selectedStory.status === 'Contained'
                          ? 'bg-emerald-600 text-white cursor-not-allowed'
                          : 'bg-red-600 hover:bg-red-700 text-white shadow-red-600/30'
                      }`}
                    >
                      <Zap size={14} />
                      <span>{selectedStory.status === 'Contained' ? 'Threat Contained' : '1-Click Contain Fleet'}</span>
                    </button>
                  </div>
                </div>

                {/* AI Briefing Box */}
                {aiReport && (
                  <div className="p-4 bg-indigo-950/60 border border-indigo-500/40 rounded-2xl space-y-2 text-xs text-indigo-100">
                    <div className="flex items-center justify-between font-bold text-indigo-300">
                      <span className="flex items-center gap-1.5"><Sparkles size={14} /> Horus Oracle AI Executive Briefing</span>
                      <button onClick={() => setAiReport(null)} className="text-indigo-400 hover:text-white">{t('Dismiss')}</button>
                    </div>
                    <div className="whitespace-pre-line text-[11px] leading-relaxed font-mono">
                      {aiReport}
                    </div>
                  </div>
                )}

                {/* Summary & Entities */}
                <div className="space-y-4">
                  <p className="text-xs text-slate-600 dark:text-gray-300 leading-relaxed">
                    {selectedStory.summary}
                  </p>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 bg-slate-50 dark:bg-gray-950 p-4 rounded-xl border border-slate-200 dark:border-gray-800 text-xs">
                    <div>
                      <div className="text-[10px] font-bold text-slate-400 uppercase flex items-center gap-1">
                        <Users size={12} /> Impacted Users
                      </div>
                      <div className="font-mono font-bold text-slate-800 dark:text-gray-200 mt-1">
                        {selectedStory.affectedEntities.users.join(', ')}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] font-bold text-slate-400 uppercase flex items-center gap-1">
                        <Monitor size={12} /> Impacted Endpoints
                      </div>
                      <div className="font-mono font-bold text-slate-800 dark:text-gray-200 mt-1">
                        {selectedStory.affectedEntities.endpoints.join(', ')}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] font-bold text-slate-400 uppercase flex items-center gap-1">
                        <Globe size={12} /> Malicious C2 IPs
                      </div>
                      <div className="font-mono font-bold text-red-500 mt-1">
                        {selectedStory.affectedEntities.ips.join(', ')}
                      </div>
                    </div>
                  </div>
                </div>

                {/* Correlation evidence: why these alerts form one story */}
                {(selectedStory as any).correlation && (
                  <div className="space-y-2 text-xs">
                    <h4 className="text-xs font-black uppercase tracking-wider text-slate-900 dark:text-white flex items-center gap-1.5">
                      <GitCommit size={14} className="text-indigo-500" /> {t('Correlation Evidence')}
                      <span className="font-mono normal-case text-slate-400">
                        {(selectedStory as any).correlation.edgeCount} {t('links')} • {t('average link score')} {(selectedStory as any).correlation.averageLinkScore} • {(selectedStory as any).correlation.windowHours}h {t('window')}
                      </span>
                    </h4>
                    {(selectedStory as any).tacticProgression?.length > 0 && (
                      <p className="font-mono text-[11px] text-slate-500 dark:text-gray-400">
                        {t('Tactic progression')}: {(selectedStory as any).tacticProgression.join(' → ')}
                      </p>
                    )}
                    <div className="space-y-1">
                      {((selectedStory as any).correlation.edges || []).map((e: any, i: number) => (
                        <p key={i} className="font-mono text-[11px] text-slate-600 dark:text-gray-300 bg-slate-50 dark:bg-gray-950 px-3 py-2 rounded-lg border border-slate-200 dark:border-gray-800">
                          {t('Link score')} {e.score}: {(e.reasons || []).join(' • ')}
                        </p>
                      ))}
                    </div>
                    {((selectedStory as any).affectedEntities.domains?.length > 0 ||
                      (selectedStory as any).affectedEntities.hashes?.length > 0) && (
                      <p className="font-mono text-[11px] text-slate-500 dark:text-gray-400 break-all">
                        {[...((selectedStory as any).affectedEntities.domains || []),
                          ...((selectedStory as any).affectedEntities.hashes || [])].join(', ')}
                      </p>
                    )}
                  </div>
                )}

                {/* Killchain Progression Flow */}
                <div className="space-y-4">
                  <h4 className="text-xs font-black uppercase tracking-wider text-slate-900 dark:text-white flex items-center gap-1.5">
                    <Activity size={14} className="text-indigo-500" /> Killchain Stage Progression ({selectedStory.stages.length} Stages)
                  </h4>

                  <div className="relative pl-6 space-y-6 before:content-[''] before:absolute before:left-2.5 before:top-2 before:bottom-2 before:w-0.5 before:bg-indigo-500/30">
                    {selectedStory.stages.map((stage) => (
                      <div key={stage.stageNumber} className="relative space-y-1">
                        <div className="absolute -left-6 top-1 w-5 h-5 rounded-full bg-indigo-600 text-white flex items-center justify-center text-[10px] font-black shadow-sm">
                          {stage.stageNumber}
                        </div>
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-xs font-bold text-slate-900 dark:text-white">
                            {stage.tactic}
                          </span>
                          <span className="px-2 py-0.5 rounded bg-amber-50 dark:bg-amber-950/60 border border-amber-300 dark:border-amber-800 text-amber-700 dark:text-amber-300 font-mono text-[10px] font-bold">
                            {stage.technique}
                          </span>
                          <span className="text-[10px] font-mono text-slate-400">
                            {stage.timestamp} • Source: {stage.source}
                          </span>
                        </div>
                        <p className="text-xs text-slate-600 dark:text-gray-300 bg-slate-50 dark:bg-gray-950 p-3 rounded-xl border border-slate-200 dark:border-gray-800/80">
                          {stage.description}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Recommended Remediation Actions */}
                <div className="space-y-3 pt-4 border-t border-slate-100 dark:border-gray-800">
                  <h4 className="text-xs font-black uppercase tracking-wider text-slate-900 dark:text-white flex items-center gap-1.5">
                    <Shield size={14} className="text-emerald-500" /> Prescribed Containment Actions
                  </h4>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                    {selectedStory.recommendedActions.map((action, idx) => (
                      <div key={idx} className="p-3 bg-slate-50 dark:bg-gray-950 rounded-xl border border-slate-200 dark:border-gray-800 text-slate-700 dark:text-gray-300 font-medium">
                        {action}
                      </div>
                    ))}
                  </div>
                </div>
              </Card>
            </div>
          )}
        </div>
      ) : (
        /* MACHINE LEARNING ANOMALIES TAB */
        <div className="space-y-4">
          {mlAnomalies.length === 0 && (
            <Card className="!p-5 text-center text-xs text-slate-400 dark:text-gray-500 italic">No data yet — connect an agent.</Card>
          )}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            {mlAnomalies.map((anom) => (
              <Card key={anom.id} className="p-4 space-y-3 border-amber-500/20">
                <div className="flex items-center justify-between text-xs">
                  <span className="px-2 py-0.5 rounded-full bg-red-100 dark:bg-red-950 text-red-600 dark:text-red-400 font-bold text-[10px]">
                    {anom.anomalyType}
                  </span>
                  <span className="font-mono text-slate-400 text-[10px]">{anom.timestamp}</span>
                </div>

                <div>
                  <div className="text-xs font-mono font-bold text-slate-900 dark:text-white truncate">
                    {anom.entity}
                  </div>
                  <div className="text-[11px] font-bold text-amber-500 mt-1">
                    Risk Score: {anom.anomalyScore}/100 (Confidence: {anom.confidence}%)
                  </div>
                </div>

                <div className="space-y-1.5 text-[11px] bg-slate-50 dark:bg-gray-950 p-2.5 rounded-xl border border-slate-200 dark:border-gray-800">
                  <div>
                    <span className="font-bold text-slate-400 uppercase text-[9px] block">{t('Baseline Profile:')}</span>
                    <span className="text-slate-600 dark:text-gray-400">{anom.baselineDescription}</span>
                  </div>
                  <div>
                    <span className="font-bold text-slate-400 uppercase text-[9px] block">{t('Observed Anomaly:')}</span>
                    <span className="font-mono text-red-500 font-bold">{anom.observedValue}</span>
                  </div>
                </div>

                <div className="text-[11px] text-slate-500 dark:text-gray-400 font-medium">
                  <strong>{t('Why unusual:')}</strong> {anom.whyUnusual}
                </div>
              </Card>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

// Phase 56 graph database core panel: real counts/mode from
// /api/graph/status, rebuild from stored records, shortest directed
// attack-path query. Empty graph and no-path states are honest.
const GraphCorePanel: React.FC<any> = ({ status, msg, pathFrom, pathTo, setPathFrom, setPathTo, pathResult, onRebuild, onPath, onRefresh }) => (
  <div className="space-y-4">
    <Card className="p-6 space-y-3">
      <h3 className="text-sm font-black text-slate-900 dark:text-white">Cyverax Horus Shield Graph Core</h3>
      <p className="text-xs text-slate-500 dark:text-gray-400">
        Attack paths, identity, and assets as a graph, built only from stored console records
        (agents, alerts, cases, entities). Standalone on-prem, NovaCloud-provisioned, or hybrid
        sync — Horus is not hard-coupled to NovaCloud.
      </p>
      {status ? (
        <div className="text-xs font-mono text-slate-700 dark:text-gray-300 space-y-1">
          <div>Mode: {status.mode} · Endpoint: {status.endpoint || 'not configured'} · Sync: {status.syncConfigured ? 'configured' : 'not configured'}</div>
          <div>Nodes: {status.nodes} · Edges: {status.edges}</div>
          <div>By kind: {Object.entries(status.byKind || {}).map(([k, v]) => `${k}=${v}`).join(', ') || 'empty graph — rebuild after agents/alerts exist'}</div>
          <div>{status.note}</div>
          {status.lastSyncResult && <div>Last sync: {status.lastSyncResult}</div>}
        </div>
      ) : <p className="text-xs italic text-slate-400">Loading graph status…</p>}
      {msg && <p className="text-xs font-bold text-cyan-600 dark:text-cyan-400">{msg}</p>}
      <div className="flex gap-2">
        <button onClick={onRebuild} className="px-4 py-2 rounded-xl text-xs font-bold bg-indigo-600 text-white">Rebuild from stored records</button>
        <button onClick={onRefresh} className="px-4 py-2 rounded-xl text-xs font-bold bg-white dark:bg-gray-900 border border-slate-200 dark:border-gray-800 text-slate-700 dark:text-gray-300">Refresh</button>
      </div>
    </Card>
    <Card className="p-6 space-y-3">
      <h3 className="text-sm font-black text-slate-900 dark:text-white">Shortest attack path</h3>
      <p className="text-xs text-slate-500 dark:text-gray-400">Node ids are kind:key, e.g. identity:alice → asset:WS-01.</p>
      <div className="flex flex-wrap gap-2">
        <input value={pathFrom} onChange={(e) => setPathFrom(e.target.value)} placeholder="from (identity:alice)"
          className="px-3 py-2 rounded-xl text-xs border border-slate-200 dark:border-gray-800 bg-white dark:bg-gray-950 text-slate-900 dark:text-white" />
        <input value={pathTo} onChange={(e) => setPathTo(e.target.value)} placeholder="to (asset:WS-01)"
          className="px-3 py-2 rounded-xl text-xs border border-slate-200 dark:border-gray-800 bg-white dark:bg-gray-950 text-slate-900 dark:text-white" />
        <button onClick={onPath} className="px-4 py-2 rounded-xl text-xs font-bold bg-indigo-600 text-white">Find path</button>
      </div>
      {pathResult && (pathResult.found ? (
        <p className="text-xs font-mono text-emerald-600 dark:text-emerald-400">
          {(pathResult.path || []).map((n: any) => n.id).join(' → ')}
        </p>
      ) : (
        <p className="text-xs font-mono text-amber-600 dark:text-amber-400">
          No directed path in the stored graph ({pathResult.reason}). Nothing is fabricated.
        </p>
      ))}
    </Card>
  </div>
);
