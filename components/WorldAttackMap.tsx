import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { t } from '../services/i18n';
import { 
  Globe, Shield, ShieldAlert, AlertTriangle, Play, Pause, RefreshCw, 
  Volume2, VolumeX, Maximize2, Minimize2, Eye, EyeOff, Filter, Zap, Activity,
  Server, Terminal, CheckCircle, ExternalLink, Lock, Radio, Crosshair,
  ArrowUpRight, BarChart2, Layers, Sparkles, MapPin, X, ChevronDown, ChevronUp
} from 'lucide-react';
import { geoEquirectangular, geoPath, geoGraticule10 } from 'd3-geo';
import { feature } from 'topojson-client';
import worldAtlasData from 'world-atlas/countries-110m.json';
import { api } from '../services/api';

export interface AttackItem {
  id: string;
  timestamp: string;
  sourceIp: string;
  sourceCountry: string;
  sourceCountryCode: string;
  sourceCity: string;
  sourceLat: number | null;
  sourceLng: number | null;
  geoAccuracy?: string;
  geoSource?: string;
  geoNote?: string;
  plotted?: boolean;
  sourceAsn?: string;
  sourceOrg?: string;
  targetNode: string;
  targetCountry: string;
  targetCountryCode: string;
  targetCity: string;
  targetLat: number | null;
  targetLng: number | null;
  threatType: string; // exactly as asserted by the feed; '' = not provided
  malwareFamily: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  protocol: 'HTTPS' | 'TCP' | 'UDP' | 'DNS' | 'SSH' | 'RDP' | 'HTTP';
  port: number;
  mitreTactic: string;
  mitreTechnique: string;
  confidence: number | null;
  status: 'OBSERVED' | 'FEED-ONLY' | 'EXPIRED';
  payloadUrl?: string;
  reporter?: string;
  referenceUrl?: string;
  attackReportsCount?: number;
  feedSource: string;
  hits?: number;
  lastHitAt?: string | null;
  observedInTelemetry?: boolean;
  sources?: string[];
  freshness?: string;
  expired?: boolean;
  ageDays?: number;
  firstSeenAt?: string;
  lastSeenAt?: string;
  expiresAt?: string | null;
  geoAssessed?: boolean;
}

interface ActiveArc {
  id: string;
  attack: AttackItem;
  progress: number;
  speed: number;
  startX: number;
  startY: number;
  endX: number;
  endY: number;
  controlX: number;
  controlY: number;
  color: string;
  trail: Array<{ x: number; y: number; alpha: number }>;
}

interface ImpactEffect {
  id: string;
  x: number;
  y: number;
  radius: number;
  maxRadius: number;
  color: string;
  text: string;
  opacity: number;
}

interface WorldAttackMapProps {
  onClose?: () => void;
  defaultClosed?: boolean;
  // Phase 61: dashboard card form (approved mock) — same real feed
  // data and canvas, compact height, no filter/stream panels; the
  // full Threat Map window keeps every control.
  compact?: boolean;
  onViewFull?: () => void;
}

export const WorldAttackMap: React.FC<WorldAttackMapProps> = ({ onClose, defaultClosed = false, compact = false, onViewFull }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const dimensionsRef = useRef<{ width: number; height: number; dpr: number }>({ width: 900, height: 440, dpr: 1 });

  // Map visibility states with local persistence
  // Phase 64: the compact Dashboard card must never inherit the
  // full Threat Map's persisted closed/collapsed state -- it did,
  // so the canvas effects early-returned and the card rendered
  // blank even with real IOCs stored.
  const [isClosed, setIsClosed] = useState<boolean>(() => {
    if (compact) return false;
    if (defaultClosed) return true;
    if (typeof window !== 'undefined') {
      return localStorage.getItem('horus_threat_map_closed') === 'true';
    }
    return false;
  });

  const [isCollapsed, setIsCollapsed] = useState<boolean>(() => {
    if (compact) return false;
    if (typeof window !== 'undefined') {
      return localStorage.getItem('horus_threat_map_collapsed') === 'true';
    }
    return false;
  });

  const handleCloseMap = () => {
    setIsClosed(true);
    if (typeof window !== 'undefined') {
      localStorage.setItem('horus_threat_map_closed', 'true');
    }
    if (onClose) onClose();
  };

  const handleOpenMap = () => {
    setIsClosed(false);
    if (typeof window !== 'undefined') {
      localStorage.setItem('horus_threat_map_closed', 'false');
    }
  };

  const handleToggleCollapse = () => {
    setIsCollapsed(prev => {
      const next = !prev;
      if (typeof window !== 'undefined') {
        localStorage.setItem('horus_threat_map_collapsed', String(next));
      }
      return next;
    });
  };

  // 177 Genuine Country GeoJSON features
  const worldGeoFeatures = useMemo(() => {
    try {
      const atlas: any = worldAtlasData;
      const countriesGeo = feature(atlas, atlas.objects.countries) as any;
      return countriesGeo?.features || [];
    } catch (e) {
      console.error('Error loading world atlas topojson:', e);
      return [];
    }
  }, []);

  // Theme Detection State
  const [isDarkMode, setIsDarkMode] = useState<boolean>(() => {
    if (typeof document !== 'undefined') {
      return document.documentElement.classList.contains('dark');
    }
    return true;
  });

  useEffect(() => {
    const updateTheme = () => {
      setIsDarkMode(document.documentElement.classList.contains('dark'));
    };

    updateTheme();
    const observer = new MutationObserver(updateTheme);
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['class']
    });

    return () => observer.disconnect();
  }, []);

  // Data states
  const [attacks, setAttacks] = useState<AttackItem[]>([]);
  const [mapMeta, setMapMeta] = useState<any>(null);
  const [stats, setStats] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [isLiveStream, setIsLiveStream] = useState(true);
  const [audioEnabled, setAudioEnabled] = useState(false);
  const [streamSpeed, setStreamSpeed] = useState<number>(1);
  const [filterSeverity, setFilterSeverity] = useState<string>('ALL');
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [selectedAttack, setSelectedAttack] = useState<AttackItem | null>(null);
  const [blockStatus, setBlockStatus] = useState<string | null>(null);
  const [mapQuery, setMapQuery] = useState('');
  const [mapSource, setMapSource] = useState('');
  const [mapMinConfidence, setMapMinConfidence] = useState('0');
  const [mapObservedOnly, setMapObservedOnly] = useState(false);
  const [syncStatus, setSyncStatus] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [feedHealthOpen, setFeedHealthOpen] = useState(false);

  const handleBlockIp = async (ip: string) => {
    try {
      setBlockStatus('Blocking...');
      await api.addBlacklistIp(ip);
      setBlockStatus(`IP ${ip} added to the server blacklist. No firewall push happens until enforcement is connected.`);
      setTimeout(() => {
        setBlockStatus(null);
        setSelectedAttack(null);
      }, 1500);
    } catch (e) {
      setBlockStatus(`Failed to block IP ${ip}. Please try again.`);
      setTimeout(() => {
        setBlockStatus(null);
      }, 3000);
    }
  };

  // Animation references
  const activeArcsRef = useRef<ActiveArc[]>([]);
  const impactsRef = useRef<ImpactEffect[]>([]);
  const animationFrameId = useRef<number | null>(null);
  const nextSpawnTimeRef = useRef<number>(0);
  const spawnIndexRef = useRef<number>(0);
  const impactIdRef = useRef<number>(0);
  const audioCtxRef = useRef<AudioContext | null>(null);

  const playInterceptSound = useCallback((threatType: string) => {
    if (!audioEnabled) return;
    try {
      if (!audioCtxRef.current) {
        audioCtxRef.current = new (window.AudioContext || (window as any).webkitAudioContext)();
      }
      const ctx = audioCtxRef.current;
      if (ctx.state === 'suspended') ctx.resume();

      const osc = ctx.createOscillator();
      const gain = ctx.createGain();

      osc.type = threatType === 'Ransomware' || threatType === 'Botnet C2' ? 'sawtooth' : 'sine';
      osc.frequency.setValueAtTime(threatType === 'Ransomware' ? 880 : 540, ctx.currentTime);
      osc.frequency.exponentialRampToValueAtTime(220, ctx.currentTime + 0.15);

      gain.gain.setValueAtTime(0.03, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.15);

      osc.connect(gain);
      gain.connect(ctx.destination);

      osc.start();
      osc.stop(ctx.currentTime + 0.16);
    } catch (e) {
      // Audio autoplay policy fallback
    }
  }, [audioEnabled]);

  const loadRealAttackData = async (filters: Record<string, string> = {}, silent = false) => {
    try {
      if (!silent) setLoading(true);
      const [attackPage, threatStats] = await Promise.all([
        api.getRealtimeAttacks(compact ? 250 : 100, filters),
        api.getThreatStats()
      ]);
      let rows: AttackItem[] = attackPage?.attacks || [];
      // If the most-recent page happens to carry no coordinates but
      // older stored IOCs do, merge a geoOnly page so the map plots
      // real IOCs instead of looking blank. Same filters, real data
      // only, deduped by id.
      const plotted = rows.filter(a => a.sourceLat != null && a.sourceLng != null).length;
      if (plotted === 0 && (attackPage?.total ?? rows.length) > rows.length) {
        const geoPage = await api.getRealtimeAttacks(250, { ...filters, geoOnly: 'true' })
          .catch(() => null);
        const seen = new Set(rows.map(a => a.id));
        for (const a of geoPage?.attacks || []) if (!seen.has(a.id)) rows.push(a);
      }
      setAttacks(rows);
      setMapMeta(attackPage || null);
      setStats(threatStats || null);
    } catch (e: any) {
      // Honest failure state: keep last data, say it could not refresh.
      setSyncStatus(`${t('Could not load threat feed data')}: ${e?.message || e}`);
    } finally {
      if (!silent) setLoading(false);
    }
  };

  // Real sync: ask the server to re-fetch the verified feeds, then
  // reload. Per-feed failures are reported, never masked as success.
  const syncFeeds = async () => {
    try {
      setSyncing(true);
      setSyncStatus(t('Fetching verified threat feeds…'));
      const r = await api.refreshThreatFeeds();
      const feeds = r?.feeds || {};
      const ok = Object.entries(feeds).filter(([, f]: any) => f.ok).map(([n]) => n);
      const bad = Object.entries(feeds).filter(([, f]: any) => !f.ok)
        .map(([n, f]: any) => `${n}: ${f.error || 'failed'}`);
      setSyncStatus(`${t('Feeds updated')}: ${ok.join(', ') || t('none')}` +
        (bad.length ? ` · ${t('failed/not configured')}: ${bad.join('; ')}` : ''));
    } catch (e: any) {
      setSyncStatus(`${t('Feed refresh failed; showing last stored IOCs')}: ${e?.message || e}`);
    } finally {
      setSyncing(false);
      loadRealAttackData();
    }
  };

  useEffect(() => {
    loadRealAttackData();
    const interval = setInterval(() => {
      api.getThreatStats().then(setStats).catch(() => {});
    }, 15000);
    // Keep plotted IOCs current too (silent: no loading flicker).
    const dataInterval = setInterval(() => loadRealAttackData({}, true), 60000);
    return () => { clearInterval(interval); clearInterval(dataInterval); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const getThreatColor = (threat: AttackItem['threatType'], severity: string, isDark: boolean) => {
    if (severity === 'CRITICAL' || threat === 'Ransomware') return isDark ? '#f43f5e' : '#e11d48';
    if (threat === 'Botnet C2') return isDark ? '#fb923c' : '#ea580c';
    if (threat === 'InfoStealer') return isDark ? '#c084fc' : '#9333ea';
    if (threat === 'DDoS') return isDark ? '#38bdf8' : '#0284c7';
    if (threat === 'Exploit') return isDark ? '#f472b6' : '#db2777';
    return isDark ? '#fbbf24' : '#d97706';
  };

  const spawnAttackArc = useCallback((attack: AttackItem) => {
    const { width, height } = dimensionsRef.current;
    if (width === 0 || height === 0) return;

    // Use logical width & height with fitted extent
    const projection = geoEquirectangular()
      .fitExtent([[15, 15], [width - 15, height - 15]], { type: 'Sphere' } as any);

    // Feed IOCs have no known target: pulse at the source instead of
    // drawing an arc to an invented destination. No geo, no marker.
    if (attack.sourceLat == null || attack.sourceLng == null) return;
    const start = projection([attack.sourceLng, attack.sourceLat]);
    if (!start) return;
    const end = (attack.targetLat != null && attack.targetLng != null)
      ? (projection([attack.targetLng, attack.targetLat]) || start)
      : start;

    // Pulse at the IOC source only. Feed IOCs have no known target, so
    // no arc/trajectory is drawn -- that would invent an attack path.
    const controlX = start[0];
    const controlY = start[1];

    const color = getThreatColor(attack.threatType, attack.severity, isDarkMode);

    const newArc: ActiveArc = {
      id: `${attack.id}-${Date.now()}`,
      attack,
      progress: 0,
      speed: 0.0075 * streamSpeed,
      startX: start[0],
      startY: start[1],
      endX: end[0],
      endY: end[1],
      controlX,
      controlY,
      color,
      trail: []
    };

    activeArcsRef.current.push(newArc);
  }, [streamSpeed, isDarkMode]);

  // Main Canvas 60FPS Crisp Rendering Loop
  useEffect(() => {
    if (!compact && (isClosed || isCollapsed)) return;

    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let isRunning = true;

    const render = (time: number) => {
      if (!isRunning) return;

      const { width, height, dpr } = dimensionsRef.current;
      if (width === 0 || height === 0) {
        animationFrameId.current = requestAnimationFrame(render);
        return;
      }

      ctx.save();
      // Scale context to devicePixelRatio for retina crispness
      ctx.scale(dpr, dpr);

      // 1. Clean Canvas Background with subtle radial vignette
      ctx.clearRect(0, 0, width, height);

      if (isDarkMode) {
        const bgGradient = ctx.createRadialGradient(width / 2, height / 2, 40, width / 2, height / 2, width * 0.7);
        bgGradient.addColorStop(0, '#090d16');
        bgGradient.addColorStop(1, '#030712');
        ctx.fillStyle = bgGradient;
      } else {
        const bgGradient = ctx.createRadialGradient(width / 2, height / 2, 40, width / 2, height / 2, width * 0.7);
        bgGradient.addColorStop(0, '#f8fafc');
        bgGradient.addColorStop(1, '#edf2f7');
        ctx.fillStyle = bgGradient;
      }
      ctx.fillRect(0, 0, width, height);

      // Create Equirectangular Map Projection fitted precisely to logical dimensions
      const projection = geoEquirectangular()
        .fitExtent([[15, 15], [width - 15, height - 15]], { type: 'Sphere' } as any);
      const pathGenerator = geoPath().projection(projection).context(ctx);

      // 2. Render Precise Graticule
      ctx.beginPath();
      ctx.strokeStyle = isDarkMode ? '#2b447088' : '#9db8d488';
      ctx.lineWidth = 0.5;
      ctx.setLineDash([2, 4]);
      pathGenerator(geoGraticule10());
      ctx.stroke();
      ctx.setLineDash([]);

      // 3. Render 177 Real Country Geographic Landmasses
      if (worldGeoFeatures.length > 0) {
        worldGeoFeatures.forEach((featureItem: any) => {
          ctx.beginPath();
          pathGenerator(featureItem);
          
          // Country Fill
          ctx.fillStyle = isDarkMode ? '#1c2c47' : '#d7e5f4';
          ctx.fill();

          // Country Coastline & Border Strokes
          ctx.strokeStyle = isDarkMode ? '#3d5a86' : '#93b4d8';
          ctx.lineWidth = isDarkMode ? 0.75 : 0.85;
          ctx.stroke();
        });
      }

      // 3b. Static markers for every plotted IOC (real coordinates only)
      for (const a of attacks) {
        if (a.sourceLat == null || a.sourceLng == null) continue;
        if (filterSeverity !== 'ALL' && a.severity !== filterSeverity) continue;
        const pt = projection([a.sourceLng, a.sourceLat]);
        if (!pt) continue;
        const r = compact ? 3.2 : 2.6;
        ctx.beginPath();
        ctx.arc(pt[0], pt[1], r + 1.6, 0, Math.PI * 2);
        ctx.fillStyle = isDarkMode ? 'rgba(255,255,255,0.85)' : 'rgba(255,255,255,0.95)';
        ctx.fill();
        ctx.beginPath();
        ctx.arc(pt[0], pt[1], r, 0, Math.PI * 2);
        ctx.fillStyle = getThreatColor(a.threatType, a.severity, isDarkMode);
        ctx.fill();
      }

      // 4. Cycle stored IOC pulses (highlight rotation, not live attacks)
      if (isLiveStream && attacks.length > 0 && time > nextSpawnTimeRef.current) {
        const eligibleAttacks = attacks.filter(a =>
          (filterSeverity === 'ALL' || a.severity === filterSeverity) &&
          a.sourceLat != null && a.sourceLng != null);

        if (eligibleAttacks.length > 0) {
          spawnAttackArc(eligibleAttacks[spawnIndexRef.current % eligibleAttacks.length]);
          spawnIndexRef.current += 1;
        }

        const delay = 700 / streamSpeed;
        nextSpawnTimeRef.current = time + delay;
      }

      // 5. Draw Active Attack Arcs
      const currentArcs = activeArcsRef.current;
      for (let i = currentArcs.length - 1; i >= 0; i--) {
        const arc = currentArcs[i];
        arc.progress += arc.speed;

        const t = Math.min(1, arc.progress);
        const invT = 1 - t;

        const currentX = invT * invT * arc.startX + 2 * invT * t * arc.controlX + t * t * arc.endX;
        const currentY = invT * invT * arc.startY + 2 * invT * t * arc.controlY + t * t * arc.endY;

        arc.trail.push({ x: currentX, y: currentY, alpha: 1.0 });
        if (arc.trail.length > 18) arc.trail.shift();

        // Attacker Origin Pulsing Beacon
        ctx.beginPath();
        ctx.arc(arc.startX, arc.startY, 3.5, 0, Math.PI * 2);
        ctx.fillStyle = arc.color;
        ctx.shadowColor = arc.color;
        ctx.shadowBlur = isDarkMode ? 8 : 3;
        ctx.fill();
        ctx.shadowBlur = 0;

        // Expanding pulse ring at the source marker (stored IOC being
        // highlighted in rotation -- not a live attack in flight).
        ctx.beginPath();
        ctx.arc(arc.startX, arc.startY, 4 + t * 16, 0, Math.PI * 2);
        ctx.strokeStyle = `${arc.color}${Math.floor((1 - t) * 200).toString(16).padStart(2, '0')}`;
        ctx.lineWidth = 1.6;
        ctx.stroke();

        // Impact Event
        if (arc.progress >= 1) {
          impactsRef.current.push({
            id: `imp-${Date.now()}-${impactIdRef.current++}`,
            x: arc.startX,
            y: arc.startY,
            radius: 3,
            maxRadius: 26,
            color: arc.color,
            text: '',
            opacity: 1
          });

          playInterceptSound(arc.attack.threatType);
          currentArcs.splice(i, 1);
        }
      }

      // 6. Render Impact Shockwaves
      const impacts = impactsRef.current;
      for (let i = impacts.length - 1; i >= 0; i--) {
        const imp = impacts[i];
        imp.radius += 1.2;
        imp.opacity -= 0.038;

        ctx.beginPath();
        ctx.arc(imp.x, imp.y, imp.radius, 0, Math.PI * 2);
        ctx.strokeStyle = `${imp.color}${Math.floor(Math.max(0, imp.opacity) * 255).toString(16).padStart(2, '0')}`;
        ctx.lineWidth = 1.8;
        ctx.stroke();

        // No "intercepted/blocked" label: a feed listing is not an
        // enforcement action by this console.

        if (imp.opacity <= 0 || imp.radius >= imp.maxRadius) {
          impacts.splice(i, 1);
        }
      }

      ctx.restore();
      animationFrameId.current = requestAnimationFrame(render);
    };

    animationFrameId.current = requestAnimationFrame(render);

    return () => {
      isRunning = false;
      if (animationFrameId.current) {
        cancelAnimationFrame(animationFrameId.current);
      }
    };
  }, [worldGeoFeatures, isDarkMode, isLiveStream, isClosed, isCollapsed, compact, attacks, filterSeverity, streamSpeed, spawnAttackArc, playInterceptSound]);

  // Handle high-DPI responsive canvas resizing via ResizeObserver
  useEffect(() => {
    if (!compact && (isClosed || isCollapsed)) return;

    const container = containerRef.current;
    const canvas = canvasRef.current;
    if (!container || !canvas) return;

    const handleResize = () => {
      const { clientWidth, clientHeight } = container;
      if (clientWidth && clientHeight) {
        const dpr = window.devicePixelRatio || 1;
        dimensionsRef.current = { width: clientWidth, height: clientHeight, dpr };
        canvas.width = Math.floor(clientWidth * dpr);
        canvas.height = Math.floor(clientHeight * dpr);
      }
    };

    const ro = new ResizeObserver(handleResize);
    ro.observe(container);
    handleResize();

    return () => ro.disconnect();
  }, [isClosed, isCollapsed, compact]);

  const recentAttacks = attacks.slice(0, 10);
  const plottedCount = attacks.filter(a => a.sourceLat != null && a.sourceLng != null).length;
  const prov = mapMeta?.dataProvenance || null;
  const health = stats?.feedHealth || prov?.feedHealth || null;
  const sourcesPresent: string[] = stats?.sourcesPresent || prov?.sourcesPresent || [];
  const lastOkAt: string | null = health?.lastOkAt || stats?.lastFetchedAt || null;
  const staleFeeds: string[] = health?.staleFeeds || stats?.staleFeeds || [];
  const downFeeds: string[] = health?.downFeeds || stats?.downFeeds || [];
  const feedState = attacks.length === 0 ? 'empty'
    : (staleFeeds.length || downFeeds.length) ? 'stale' : 'live';
  const fmtTs = (v?: string | null) => v && !isNaN(Date.parse(v))
    ? new Date(v).toLocaleString([], { hour12: false }) : t('never');

  // Closed State Slim Bar
  if (isClosed && !compact) {
    return (
      <div className="eoh-glass-soft flex items-center justify-between rounded-[20px] p-4 transition-all animate-fadeIn">
        <div className="flex items-center space-x-3">
          <div className="flex h-8 w-8 items-center justify-center rounded-[10px] bg-[#007aff]/10 text-[#007aff] dark:text-sky-300">
            <Globe size={16} />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-[15px] font-bold text-slate-900 dark:text-white">
                {t('Global Threat Map')}
              </span>
              <span className="inline-flex items-center px-1.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-50 dark:bg-emerald-950 text-emerald-600 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-800">
                {attacks.length} FEED IOCS
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {t('Real feed IOCs only — observed indicators, not attacks on your network')}
              {lastOkAt ? ` · ${t('last feed update')} ${fmtTs(lastOkAt)}` : ` · ${t('feeds not fetched yet')}`}
            </p>
          </div>
        </div>

        <button
          onClick={handleOpenMap}
          className="flex items-center gap-1.5 rounded-full bg-gradient-to-r from-[#007aff] to-[#00a6ff] px-4 py-2 text-xs font-bold text-white shadow-[0_6px_20px_rgba(0,122,255,.35)] transition-transform hover:scale-[1.02]"
        >
          <Eye size={13} />
          <span>{t('Show Threat Map')}</span>
        </button>
      </div>
    );
  }

  return (
    <div className={compact
      ? 'eoh-glass-soft h-full rounded-[20px] p-5 text-slate-900 dark:text-gray-100'
      : `space-y-4 transition-all duration-300 ${isFullscreen ? 'fixed inset-0 z-50 bg-slate-950 p-6 overflow-y-auto' : ''}`}>
      {compact && (
        <div className="mb-3 flex items-start justify-between gap-2">
          <div>
            <h2 className="text-[15px] font-bold text-slate-900 dark:text-white">{t('Global Threat Map')}</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {t('Verified feed IOCs only')} · {attacks.length} {t('IOCs')}
              {lastOkAt ? ` · ${t('updated')} ${fmtTs(lastOkAt)}` : ` · ${t('feeds not fetched yet')}`}
            </p>
          </div>
          {onViewFull && (
            <button type="button" onClick={onViewFull}
              className="flex shrink-0 items-center gap-1 text-xs font-bold text-[#007aff] hover:underline">
              {t('View Map')} <ArrowUpRight size={13} />
            </button>
          )}
        </div>
      )}
      {/* Top Header & Tactical Controls */}
      {!compact && (
      <div className="eoh-glass-soft flex flex-wrap items-center justify-between gap-4 rounded-[20px] p-5">
        <div className="flex items-center space-x-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-[12px] bg-[#007aff]/10 text-[#007aff] dark:text-sky-300">
            <Globe size={20} className="animate-pulse" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-[17px] font-extrabold tracking-[-0.014em] text-slate-900 dark:text-white">
                {t('Global Threat Map')}
              </h2>
              <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold border ${feedState === 'live'
                ? 'bg-emerald-50 dark:bg-emerald-950/80 text-emerald-600 dark:text-emerald-400 border-emerald-200 dark:border-emerald-800/80'
                : feedState === 'stale'
                ? 'bg-amber-50 dark:bg-amber-950/80 text-amber-700 dark:text-amber-400 border-amber-200 dark:border-amber-800/80'
                : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400 border-slate-200 dark:border-slate-700'}`}>
                <span className={`w-1.5 h-1.5 rounded-full mr-1 ${feedState === 'live' ? 'bg-emerald-500 animate-ping' : feedState === 'stale' ? 'bg-amber-500' : 'bg-slate-400'}`} />
                {feedState === 'live' ? t('REAL FEED DATA') : feedState === 'stale' ? t('STALE FEED DATA') : t('NO FEED DATA YET')}
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {t('Real IOCs only, from verified feeds')}: {sourcesPresent.length ? sourcesPresent.join(' · ') : t('none fetched yet')}
              {' · '}{t('last successful feed update')}: {fmtTs(lastOkAt)}
              {mapMeta?.generatedAt ? ` · ${t('map generated')} ${fmtTs(mapMeta.generatedAt)}` : ''}
            </p>
          </div>
        </div>

        {/* Tactical Control HUD */}
        <div className="flex items-center space-x-2">
          {/* Severity Filter */}
          <div className="eoh-segmented flex items-center gap-1 text-xs" role="group" aria-label={t('Severity filter')}>
            {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'].map((filter) => (
              <button
                key={filter}
                type="button"
                aria-pressed={filterSeverity === filter}
                onClick={() => setFilterSeverity(filter)}
                className={`px-3 py-1.5 text-[11px] font-bold transition-all ${
                  filterSeverity === filter
                    ? 'text-slate-900 dark:text-white'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {filter}
              </button>
            ))}
          </div>

          {/* Stream Play/Pause */}
          <button
            onClick={() => setIsLiveStream(!isLiveStream)}
            className={`rounded-full border p-2 transition-all ${
              isLiveStream
                ? 'bg-[#007aff]/10 text-[#007aff] dark:text-sky-300 border-[var(--eoh-hairline)]'
                : 'bg-slate-100 dark:bg-slate-800 text-slate-400 border-slate-200 dark:border-slate-700'
            }`}
            title={isLiveStream ? "Pause pulse rotation" : "Resume pulse rotation"}
          >
            {isLiveStream ? <Pause size={16} /> : <Play size={16} />}
          </button>

          {/* Audio Intercept FX Toggle */}
          <button
            onClick={() => setAudioEnabled(!audioEnabled)}
            className={`rounded-full border p-2 transition-all ${
              audioEnabled
                ? 'bg-[#007aff]/10 text-[#007aff] dark:text-sky-300 border-[var(--eoh-hairline)]'
                : 'bg-slate-100 dark:bg-slate-800 text-slate-400 border-slate-200 dark:border-slate-700'
            }`}
            title={audioEnabled ? "Mute pulse sound" : "Enable pulse sound"}
          >
            {audioEnabled ? <Volume2 size={16} /> : <VolumeX size={16} />}
          </button>

          {/* Stream Speed Selector */}
          <button
            onClick={() => setStreamSpeed(s => (s === 1 ? 2 : s === 2 ? 0.5 : 1))}
            className="rounded-full border border-[var(--eoh-hairline)] bg-white/60 px-3 py-1.5 text-xs font-bold text-slate-700 transition-all hover:text-[#007aff] dark:bg-white/10 dark:text-slate-300"
            title="Adjust pulse rotation speed"
          >
            {streamSpeed}x
          </button>

          {/* Fullscreen Toggle */}
          <button
            onClick={() => setIsFullscreen(!isFullscreen)}
            className="rounded-full border border-[var(--eoh-hairline)] bg-white/60 p-2 text-slate-700 transition-all hover:text-[#007aff] dark:bg-white/10 dark:text-slate-300"
            title={isFullscreen ? 'Exit Fullscreen' : 'Fullscreen Tactical Mode'}
          >
            {isFullscreen ? <Minimize2 size={16} /> : <Maximize2 size={16} />}
          </button>

          {/* Collapse / Expand Toggle */}
          <button
            onClick={handleToggleCollapse}
            className="rounded-full border border-[var(--eoh-hairline)] bg-white/60 p-2 text-slate-700 transition-all hover:text-[#007aff] dark:bg-white/10 dark:text-slate-300"
            title={isCollapsed ? 'Expand Map Canvas' : 'Collapse Map Canvas'}
          >
            {isCollapsed ? <ChevronDown size={16} /> : <ChevronUp size={16} />}
          </button>

          {/* Close Map Button */}
          <button
            onClick={handleCloseMap}
            className="rounded-full border border-[var(--eoh-hairline)] bg-white/60 p-2 text-rose-600 transition-all hover:bg-rose-500/10 dark:bg-white/10 dark:text-rose-400"
            title="Close Threat Map"
          >
            <X size={16} />
          </button>
        </div>
      </div>
      )}

      {/* Server-side IOC filters */}
      {!compact && (
      <div className="eoh-glass-soft flex flex-wrap items-center gap-2 rounded-[20px] p-4 text-xs">
        <input className="rounded-xl border border-[var(--eoh-hairline)] bg-white/70 px-3 py-2 text-slate-900 dark:bg-white/[0.07] dark:text-white min-w-[180px]"
          placeholder={t('Search IP, malware, country, org…')} value={mapQuery}
          onChange={(e) => setMapQuery(e.target.value)} />
        <input className="rounded-xl border border-[var(--eoh-hairline)] bg-white/70 px-3 py-2 text-slate-900 dark:bg-white/[0.07] dark:text-white min-w-[140px]"
          placeholder={t('Feed source contains…')} value={mapSource}
          onChange={(e) => setMapSource(e.target.value)} />
        <label className="flex items-center gap-1 font-semibold text-slate-600 dark:text-slate-300">
          {t('Min confidence')}
          <select className="rounded-xl border border-[var(--eoh-hairline)] bg-white/70 px-2 py-2 text-slate-900 dark:bg-white/[0.07] dark:text-white"
            value={mapMinConfidence} onChange={(e) => setMapMinConfidence(e.target.value)}>
            {['0', '50', '70', '85'].map((v) => <option key={v} value={v}>{v}%</option>)}
          </select>
        </label>
        <label className="flex items-center gap-1 font-semibold text-slate-600 dark:text-slate-300">
          <input type="checkbox" checked={mapObservedOnly}
            onChange={(e) => setMapObservedOnly(e.target.checked)} />
          {t('Observed in our telemetry only')}
        </label>
        <button className="rounded-full bg-gradient-to-r from-[#007aff] to-[#00a6ff] px-4 py-2 font-bold text-white shadow-[0_6px_20px_rgba(0,122,255,.35)]"
          onClick={() => loadRealAttackData({
            ...(mapQuery.trim() ? { q: mapQuery.trim() } : {}),
            ...(mapSource.trim() ? { source: mapSource.trim() } : {}),
            ...(mapMinConfidence !== '0' ? { minConfidence: mapMinConfidence } : {}),
            ...(mapObservedOnly ? { observedOnly: 'true' } : {}),
          })}>{t('Apply filters')}</button>
        <span className="text-slate-500 dark:text-slate-400">
          {attacks.length}{mapMeta?.total != null ? ` / ${mapMeta.total}` : ''} {t('IOCs shown')}
          {mapMeta?.truncated ? ` · ${t('truncated at limit')} ${mapMeta.limit}` : ''}
          {mapMeta?.excludedExpired ? ` · ${mapMeta.excludedExpired} ${t('expired excluded')}` : ''}
          {stats?.geoCoverage != null ? ` · ${t('geo coverage')} ${stats.geoCoverage}%` : ''}
          {stats?.observedIocs != null ? ` · ${stats.observedIocs} ${t('observed in telemetry')}` : ''}
          {stats?.iocMatches24h != null ? ` · ${stats.iocMatches24h} ${t('IOC matches (24h)')}` : ''}
        </span>
      </div>

      )}
      {/* Per-feed health: collapsible, collapsed by default */}
      {!compact && (
      <div className="eoh-glass-soft rounded-[20px] p-4 text-[11px]">
        <button type="button" aria-expanded={feedHealthOpen} onClick={() => setFeedHealthOpen(!feedHealthOpen)}
          className="flex items-center gap-1.5 font-bold text-slate-700 dark:text-slate-300 cursor-pointer">
          {feedHealthOpen ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
          {t('Feed health')}
          <span className="font-normal text-slate-500">
            {health?.feeds ? `(${Object.keys(health.feeds).length})` : ''}
            {staleFeeds.length || downFeeds.length ? ` · ${t('STALE')}: ${[...staleFeeds, ...downFeeds].join(', ')}` : ''}
          </span>
        </button>
        {feedHealthOpen && (
        <div className="flex flex-wrap items-center gap-1.5 mt-2">
        {health?.feeds && Object.keys(health.feeds).length > 0
          ? Object.entries(health.feeds).map(([name, f]: any) => (
            <span key={name} title={f.lastError || ''}
              className={`px-2 py-0.5 rounded-md border ${f.notConfigured
                ? 'bg-slate-100 dark:bg-slate-800 text-slate-500 border-slate-200 dark:border-slate-700'
                : f.down || f.stale
                ? 'bg-amber-50 dark:bg-amber-950/80 text-amber-700 dark:text-amber-400 border-amber-200 dark:border-amber-800'
                : 'bg-emerald-50 dark:bg-emerald-950/80 text-emerald-700 dark:text-emerald-400 border-emerald-200 dark:border-emerald-800'}`}>
              {name}: {f.notConfigured ? t('not configured')
                : f.down ? `${t('down')} (${f.lastError})`
                : `${f.count} · ${t('updated')} ${fmtTs(f.lastOkAt)}${f.stale ? ` · ${t('STALE')}` : ''}`}
            </span>))
          : <span className="text-slate-500">{t('No feed fetch has run yet — sync to load real IOCs. Nothing is simulated.')}</span>}
        {health?.autoRefresh && (
          <span className="text-slate-500">
            · {health.autoRefresh.enabled
              ? `${t('auto-refresh every')} ${health.autoRefresh.intervalHours}h`
              : t('auto-refresh disabled by operator')}
          </span>)}
        {stats?.kev && (
          <span className="text-slate-600 dark:text-slate-400">
            · CISA KEV: {stats.kev.catalogEntries} {t('known-exploited CVEs')}
            {stats.kev.latestDateAdded ? ` (${t('latest added')} ${stats.kev.latestDateAdded})` : ''}
            {stats.epss?.highest ? ` · FIRST EPSS ${t('highest in sample')}: ${stats.epss.highest.cve} ${(stats.epss.highest.score * 100).toFixed(1)}% (${stats.epss.highest.date || ''}${stats.epss.highest.stale ? `, ${t('stale')}` : ''})` : ''}
            {' · '}{t('CVEs have no geography and are not plotted')}
          </span>)}
        {syncStatus && <span className="w-full text-slate-600 dark:text-slate-300">{syncStatus}</span>}
        </div>)}
      </div>

      )}
      {/* Main Interactive Map Stage (Collapsible) */}
      {(compact || !isCollapsed) && (
        <div 
          ref={containerRef}
          className={`relative w-full ${compact ? 'h-[196px]' : 'h-[440px]'} bg-slate-50/60 dark:bg-slate-950/60 border border-[var(--eoh-hairline)] rounded-[16px] overflow-hidden transition-all`}
        >
          <canvas 
            ref={canvasRef} 
            className="w-full h-full block cursor-crosshair"
          />

          {/* Map Legend Overlay */}
          {!compact && (<div className="eoh-glass absolute bottom-3 left-3 flex flex-wrap items-center gap-3 rounded-[16px] p-2.5 text-xs">
            <div className="flex items-center space-x-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-rose-500 shadow-xs" />
              <span className="text-slate-700 dark:text-slate-300 font-semibold">{t('Critical severity IOC')}</span>
            </div>
            <div className="flex items-center space-x-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-amber-500 shadow-xs" />
              <span className="text-slate-700 dark:text-slate-300 font-semibold">{t('High severity IOC')}</span>
            </div>
            <div className="flex items-center space-x-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-sky-500 shadow-xs" />
              <span className="text-slate-700 dark:text-slate-300 font-semibold">{t('Medium severity IOC')}</span>
            </div>
            <span className="text-slate-500 dark:text-slate-400">
              {plottedCount} {t('plotted')} · {attacks.length - plottedCount} {t('listed without coordinates (not plotted)')}
            </span>
          </div>)}

          {/* Honest empty state: compact keeps the landmass visible
              with a small bottom banner (a centered panel made the
              Dashboard card look blank); full map keeps the panel. */}
          {!loading && plottedCount === 0 && (compact ? (
            <div className="absolute inset-x-3 bottom-3 flex items-center justify-between gap-2 rounded-[14px] border border-[var(--eoh-hairline)] bg-white/90 px-3 py-2 shadow-md backdrop-blur-md dark:bg-slate-900/90">
              <p className="text-[11px] font-semibold text-slate-600 dark:text-slate-300">
                {attacks.length === 0
                  ? t('No threat feed data yet — sync the verified feeds. Nothing is simulated.')
                  : t('Stored IOCs have no GeoIP coordinates, so none are plotted rather than inventing locations.')}
              </p>
              <button type="button" onClick={syncFeeds} disabled={syncing}
                className="shrink-0 rounded-full bg-gradient-to-r from-[#007aff] to-[#00a6ff] px-3 py-1.5 text-[11px] font-bold text-white shadow-[0_6px_20px_rgba(0,122,255,.35)] disabled:opacity-50">
                {syncing ? t('Syncing…') : t('Sync verified feeds')}
              </button>
            </div>
          ) : (
            <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
              <div className="eoh-glass pointer-events-auto max-w-md space-y-3 rounded-[20px] p-5 text-center">
                <p className="text-sm font-bold text-slate-800 dark:text-slate-100">
                  {attacks.length === 0 ? t('No threat feed data yet') : t('No IOC coordinates to plot')}
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {attacks.length === 0
                    ? t('No IOCs are stored. Sync the verified feeds to load real data — this map never simulates attacks.')
                    : t('Stored IOCs have no GeoIP coordinates, so nothing is plotted rather than inventing locations. They are listed below.')}
                </p>
                <button type="button" onClick={syncFeeds} disabled={syncing}
                  className="rounded-full bg-gradient-to-r from-[#007aff] to-[#00a6ff] px-4 py-2 text-xs font-bold text-white shadow-[0_6px_20px_rgba(0,122,255,.35)] disabled:opacity-50">
                  {syncing ? t('Syncing…') : t('Sync verified feeds')}
                </button>
              </div>
            </div>
          ))}

          {/* Indexed IOC counter badge */}
          {!compact && (<div className="eoh-glass absolute top-3 right-3 flex items-center space-x-2 rounded-full px-3 py-1.5 text-xs">
            <Crosshair size={14} className="text-rose-500 animate-spin" />
            <span className="text-slate-500 dark:text-slate-400">{t('Indexed Threat IOCs:')}</span>
            <span className="font-bold text-slate-900 dark:text-white">
              {stats?.totalRealThreatsIndexed ?? attacks.length}
            </span>
          </div>)}
        </div>
      )}
      {compact && (
        <p className="mt-3 text-[11px] text-slate-500 dark:text-slate-400">
          {plottedCount} {t('plotted')} · {attacks.length - plottedCount} {t('without coordinates (not plotted)')}
          {sourcesPresent.length ? ` · ${sourcesPresent.join(' · ')}` : ''}
        </p>
      )}

      {/* Real Stream & Origin Geo Intelligence Split */}
      {!compact && (<div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Live Attack Intercept Stream */}
        <div className="eoh-glass-soft space-y-3 rounded-[20px] p-5 lg:col-span-2">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <Activity size={14} className="text-[#007aff]" />
              <span className="text-[15px] font-bold text-slate-900 dark:text-white">
                {t('Feed IOC Stream (most recently seen first)')}
              </span>
            </div>
            <button
              onClick={syncFeeds}
              disabled={syncing}
              className="flex items-center gap-1 text-xs font-bold text-[#007aff] hover:underline disabled:opacity-50"
            >
              <RefreshCw size={11} className={syncing || loading ? 'animate-spin' : ''} />
              {syncing ? t('Syncing verified feeds…') : t('Sync verified feeds')}
            </button>
          </div>

          <div className="space-y-1.5 max-h-[180px] overflow-y-auto custom-scrollbar pr-1">
            {recentAttacks.length === 0 && (
              <p className="text-xs text-slate-400 dark:text-slate-500 italic py-6 text-center">{t('No IOCs stored yet. Sync the verified feeds — nothing here is simulated.')}</p>
            )}
            {recentAttacks.map((atk, idx) => (
              <div 
                key={atk.id || idx}
                onClick={() => setSelectedAttack(atk)}
                className="group flex cursor-pointer items-center justify-between rounded-[14px] border border-[var(--eoh-hairline)] bg-white/55 p-2 text-xs transition-all hover:bg-[#007aff]/[0.06] dark:bg-white/[0.05] dark:hover:bg-white/10"
              >
                <div className="flex items-center space-x-2.5 min-w-0">
                  <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${atk.severity === 'CRITICAL' ? 'bg-rose-500 shadow-xs shadow-rose-500' : 'bg-amber-500'}`} />
                  <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400 shrink-0">
                    {isNaN(new Date(atk.timestamp).getTime()) ? atk.timestamp : new Date(atk.timestamp).toLocaleTimeString([], { hour12: false })}
                  </span>
                  <span className="font-mono font-bold text-slate-800 dark:text-slate-200 shrink-0" title={atk.geoNote || ''}>
                    {atk.sourceCountryCode || '??'}
                  </span>
                  <span className="font-mono text-cyan-600 dark:text-cyan-400 font-semibold shrink-0">
                    {atk.sourceIp}
                  </span>
                  <span className="text-slate-500 dark:text-slate-400 truncate max-w-[150px]">
                    {atk.sourceCity ? `${atk.sourceCity}, ` : ''}{atk.sourceCountry || t('country unknown')}
                    {atk.sourceLat == null ? ` · ${t('not plotted')}` : ''}
                  </span>
                  <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 truncate max-w-[180px]">
                    {atk.malwareFamily}
                  </span>
                  <span className="text-[9px] font-mono px-1 py-0.2 rounded bg-indigo-50 dark:bg-indigo-950/80 text-indigo-600 dark:text-indigo-400 border border-indigo-200 dark:border-indigo-800/60 shrink-0 hidden md:inline">
                    {atk.feedSource}
                  </span>
                </div>

                <div className="flex items-center space-x-2 shrink-0">
                  <span className="text-[9px] font-bold px-2 py-0.5 rounded-md font-mono bg-cyan-100 dark:bg-cyan-950 text-cyan-700 dark:text-cyan-400 border border-cyan-300 dark:border-cyan-800/60">
                    {atk.status}{atk.freshness ? ` · ${atk.freshness}` : ''}
                  </span>
                  <ArrowUpRight size={12} className="text-slate-400 dark:text-slate-500 group-hover:text-indigo-600 dark:group-hover:text-indigo-400 transition-colors" />
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Top Attacking Nations & Threat Profile */}
        <div className="eoh-glass-soft space-y-3 rounded-[20px] p-5">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-[15px] font-bold text-slate-900 dark:text-white">
              <Globe size={14} className="text-[#007aff]" />
              {t('Top IOC Origin Countries')}
            </span>
            <span className="text-[10px] text-slate-500 dark:text-slate-400">{t('live IOC store, ip-api.com country')}</span>
          </div>

          <div className="space-y-2">
            {(stats?.topOriginCountries || []).length === 0 ? (
              <p className="text-xs text-slate-400 dark:text-slate-500 italic py-4 text-center">{t('No data yet')}</p>
            ) : (stats.topOriginCountries).map((country: any) => {
              const max = Math.max(...stats.topOriginCountries.map((c: any) => c.count), 1);
              const pct = Math.min(100, Math.round((country.count / max) * 100));
              return (
                <div key={country.code} className="space-y-1">
                  <div className="flex justify-between text-xs">
                    <span className="text-slate-700 dark:text-slate-300 font-semibold">{country.name} ({country.code})</span>
                    <span className="text-slate-500 dark:text-slate-400 text-[11px]">{country.count} IOCs</span>
                  </div>
                  <div className="w-full h-1.5 bg-slate-200 dark:bg-slate-800 rounded-full overflow-hidden">
                    <div 
                      className="h-full bg-gradient-to-r from-[#007aff] to-[#00c7be] rounded-full transition-all duration-500" 
                      style={{ width: `${pct}%` }} 
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>)}

      {/* IOC Inspector Modal */}
      {selectedAttack && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 dark:bg-black/70 backdrop-blur-xs animate-fadeIn">
          <div className="eoh-glass w-full max-w-xl space-y-5 rounded-[24px] p-6 text-slate-900 dark:text-slate-100">
            <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-4">
              <div className="flex items-center space-x-3">
                <div className="w-10 h-10 rounded-2xl bg-rose-100 dark:bg-rose-950/80 border border-rose-300 dark:border-rose-500 text-rose-600 dark:text-rose-400 flex items-center justify-center shadow-sm">
                  <ShieldAlert size={20} />
                </div>
                <div>
                  <h3 className="text-[17px] font-extrabold tracking-[-0.014em] text-slate-900 dark:text-white">
                    {t('Threat IOC details')}
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                    ID: {selectedAttack.id} • Feed: {selectedAttack.feedSource}
                  </p>
                </div>
              </div>
              <button 
                onClick={() => setSelectedAttack(null)}
                className="text-slate-400 hover:text-slate-700 dark:text-slate-400 dark:hover:text-white p-1.5 rounded-xl hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
              >
                ✕
              </button>
            </div>

            <div className="grid grid-cols-2 gap-4 text-xs">
              <div className="p-3 rounded-[16px] border border-[var(--eoh-hairline)] bg-white/55 dark:bg-white/[0.05] space-y-1">
                <span className="text-[10px] uppercase text-slate-500 dark:text-slate-400 font-mono font-bold">{t('Source Adversary IP')}</span>
                <p className="font-mono font-bold text-cyan-600 dark:text-cyan-400 text-sm">{selectedAttack.sourceIp}</p>
                <p className="text-slate-600 dark:text-slate-400">
                  {selectedAttack.sourceCountry
                    ? `${selectedAttack.sourceCity ? selectedAttack.sourceCity + ', ' : ''}${selectedAttack.sourceCountry} (${selectedAttack.sourceCountryCode})`
                    : t('Country unknown — GeoIP returned none')}
                </p>
                <p className="text-[11px] text-slate-500 dark:text-slate-500 font-mono">
                  {selectedAttack.sourceLat != null && selectedAttack.sourceLng != null
                    ? `${selectedAttack.sourceLat}, ${selectedAttack.sourceLng} · ${selectedAttack.geoSource || 'ip-api.com'} (${selectedAttack.geoAccuracy || 'city'})`
                    : (selectedAttack.geoNote || t('Not plotted: no coordinates published for this IP.'))}
                </p>
                <p className="text-[11px] text-slate-500 dark:text-slate-500 font-mono truncate">{selectedAttack.sourceAsn || t('ASN not provided')}</p>
              </div>

              <div className="p-3 rounded-[16px] border border-[var(--eoh-hairline)] bg-white/55 dark:bg-white/[0.05] space-y-1">
                <span className="text-[10px] uppercase text-slate-500 dark:text-slate-400 font-mono font-bold">{t('Target Node')}</span>
                <p className="font-mono font-bold text-emerald-600 dark:text-emerald-400 text-sm">{t('Not provided by feed')}</p>
                <p className="text-slate-600 dark:text-slate-400">{t('No target is known for feed IOCs; none is invented.')}</p>
                <p className="text-[11px] text-emerald-600 dark:text-emerald-400 font-mono font-bold">{t('As reported by the threat feed')}</p>
              </div>

              <div className="p-3 rounded-[16px] border border-[var(--eoh-hairline)] bg-white/55 dark:bg-white/[0.05] space-y-1">
                <span className="text-[10px] uppercase text-slate-500 dark:text-slate-400 font-mono font-bold">{t('Malware Signature / Vector')}</span>
                <p className="font-mono font-bold text-rose-600 dark:text-rose-400 truncate">{selectedAttack.malwareFamily}</p>
                <p className="text-slate-600 dark:text-slate-400">{selectedAttack.threatType || t('Threat type not provided by feed')}{selectedAttack.protocol ? ` (${selectedAttack.protocol} Port ${selectedAttack.port})` : ''}</p>
                {selectedAttack.payloadUrl && (
                  <p className="text-[10px] text-slate-500 dark:text-slate-400 font-mono truncate">
                    Payload: {selectedAttack.payloadUrl}
                  </p>
                )}
              </div>

              <div className="p-3 rounded-[16px] border border-[var(--eoh-hairline)] bg-white/55 dark:bg-white/[0.05] space-y-1">
                <span className="text-[10px] uppercase text-slate-500 dark:text-slate-400 font-mono font-bold">{t('Intelligence Feed')}</span>
                <p className="font-mono font-bold text-indigo-600 dark:text-indigo-400 truncate">{selectedAttack.feedSource}</p>
                <p className="text-slate-600 dark:text-slate-400 font-mono text-[11px]">
                  {t('Last seen in feed')}: {selectedAttack.lastSeenAt || selectedAttack.timestamp}
                </p>
                <p className="text-slate-600 dark:text-slate-400 font-mono text-[11px]">
                  {t('Freshness')}: {selectedAttack.freshness || t('not assessed')}
                  {selectedAttack.ageDays != null ? ` · ${selectedAttack.ageDays}d` : ''}
                  {selectedAttack.expiresAt ? ` · ${t('expires')} ${selectedAttack.expiresAt}` : ''}
                </p>
                <p className="text-slate-600 dark:text-slate-400 font-mono text-[11px]">
                  {t('Sources')}: {(selectedAttack.sources || [selectedAttack.feedSource]).join(', ')}
                  {' · '}{t('hits in our telemetry')}: {selectedAttack.hits ?? 0}
                </p>
                {selectedAttack.referenceUrl && (
                  <a 
                    href={selectedAttack.referenceUrl} 
                    target="_blank" 
                    rel="noreferrer noopener"
                    className="inline-flex items-center gap-1 text-[11px] text-cyan-600 dark:text-cyan-400 hover:underline font-mono font-semibold"
                  >
                    View Official Threat Report <ArrowUpRight size={11} />
                  </a>
                )}
              </div>
            </div>

            <div className="p-3.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-2xl flex items-center justify-between text-xs">
              <div>
                <span className="text-[10px] text-slate-500 dark:text-slate-400 font-mono uppercase font-bold block">{t('Mitigation Status')}</span>
                <span className="font-mono font-bold text-amber-600 dark:text-amber-400 flex items-center gap-1.5">
                  <CheckCircle size={14} className="text-amber-600 dark:text-amber-400" />
                  {selectedAttack.status} in feed — no perimeter rule applied by this console
                </span>
              </div>
              <span className="text-[11px] font-mono px-2.5 py-1 rounded-xl bg-indigo-50 dark:bg-indigo-950 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800 font-bold">
                {selectedAttack.confidence != null ? `Confidence: ${selectedAttack.confidence}%` : 'Confidence: not provided by feed'}
              </span>
            </div>

            {blockStatus && (
              <div className="p-3 bg-emerald-50 dark:bg-emerald-950/80 border border-emerald-300 dark:border-emerald-700 text-emerald-700 dark:text-emerald-300 rounded-xl text-xs font-mono font-bold flex items-center gap-2">
                <CheckCircle size={15} />
                <span>{blockStatus}</span>
              </div>
            )}

            <div className="flex justify-end space-x-2 pt-2">
              <button
                onClick={() => handleBlockIp(selectedAttack.sourceIp)}
                disabled={Boolean(blockStatus)}
                className="px-4 py-2 bg-rose-600 hover:bg-rose-700 disabled:opacity-50 text-white rounded-xl font-bold text-xs flex items-center gap-1.5 transition-all shadow-sm cursor-pointer"
              >
                <Lock size={14} /> Add to IP Blacklist (record only)
              </button>
              <button
                onClick={() => setSelectedAttack(null)}
                className="px-4 py-2 bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 rounded-xl font-bold text-xs transition-all cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
