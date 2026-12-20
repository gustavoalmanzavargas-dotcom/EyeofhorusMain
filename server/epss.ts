// FIRST EPSS (Exploit Prediction Scoring System) enrichment (Phase 12).
//
// Keyless public API: GET https://api.first.org/data/v1/epss?cve=A,B
// returns { data: [{ cve, epss: "0.123", percentile: "0.99", date }] }.
// CVEs FIRST has no score for are simply omitted from `data`.
//
// Honesty rules (same as the rest of the exposure queue):
//   * A score is only ever a value FIRST actually returned (or a cached
//     copy of one, labelled with its fetch date and stale flag). Nothing
//     is estimated, defaulted, or invented.
//   * No score published -> status "not-available" (known lookup, no row).
//   * Lookup failed / offline and no cache -> "fetch-failed"; the queue
//     factor is unknown and scores 0, it is NOT treated as zero risk.
//   * Lookup failed but a cached score exists -> the cached score is
//     used with status "available-stale" so staleness is visible.
//   * EPSS disabled by operator (EPSS_DISABLED=true) -> "disabled".
//
// Scores cache in the DB (KvStore 'epss_v1') so restarts and offline
// periods keep the last real values. EPSS republishes daily; the cache
// TTL defaults to 24h (EPSS_TTL_HOURS). Negative results (no score
// published) re-check sooner (EPSS_NEGATIVE_TTL_HOURS, default 6h) so a
// newly-scored CVE appears without waiting a full day.
//
// EPSS_API_BASE_URL overrides the endpoint (operator env only, never
// request input) for mirrors / tests; outbound fetches still go through
// the SSRF-safe safeFetch guard.
import { KvStore, nowIso } from './suitesStore';
import { safeFetch, readBodyCapped } from './security';

export const EPSS_SOURCE = 'FIRST EPSS (api.first.org)';
const DEFAULT_BASE = 'https://api.first.org/data/v1/epss';
const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
const BATCH = 50; // CVEs per request; FIRST accepts comma-separated lists

export type EpssStatus =
  | 'available' | 'available-stale' | 'not-available'
  | 'fetch-failed' | 'disabled' | 'no-cve';

export interface EpssInfo {
  status: EpssStatus;
  /** Exploit probability 0..1 exactly as FIRST published it, or null. */
  score: number | null;
  /** Percentile 0..1 exactly as FIRST published it, or null. */
  percentile: number | null;
  /** EPSS model date the score belongs to (YYYY-MM-DD), or null. */
  date: string | null;
  /** When this console fetched (or last confirmed) the value, or null. */
  fetchedAt: string | null;
  source: string;
  /** True when the value is past its TTL / a refresh failed. */
  stale: boolean;
  /** Why no score is shown, when status is not available*. */
  detail: string;
}

interface CachedEpss {
  cve: string;
  score: number | null; // null = FIRST published no score at fetchedAt
  percentile: number | null;
  date: string | null;
  fetchedAt: string;
}
interface EpssState {
  entries: Record<string, CachedEpss>;
  lastFetchAt: string | null;
  lastOkAt: string | null;
  lastError: string | null;
  fetchCount: number;
}
const store = new KvStore<EpssState>('epss_v1', () => ({
  entries: {}, lastFetchAt: null, lastOkAt: null, lastError: null, fetchCount: 0,
}));

export function normalizeCve(raw: unknown): string | null {
  return typeof raw === 'string' && CVE_RE.test(raw.trim())
    ? raw.trim().toUpperCase() : null;
}
export function epssDisabled(): boolean {
  return /^(1|true|yes)$/i.test(process.env.EPSS_DISABLED || '');
}
function ttlMs(): number {
  const h = Number(process.env.EPSS_TTL_HOURS || 24);
  return (Number.isFinite(h) && h > 0 ? Math.min(h, 24 * 30) : 24) * 3600e3;
}
function negativeTtlMs(): number {
  const h = Number(process.env.EPSS_NEGATIVE_TTL_HOURS || 6);
  return (Number.isFinite(h) && h > 0 ? Math.min(h, 24 * 7) : 6) * 3600e3;
}
function failureBackoffMs(): number {
  const m = Number(process.env.EPSS_FAILURE_BACKOFF_MINUTES ?? 5);
  return (Number.isFinite(m) && m >= 0 ? Math.min(m, 24 * 60) : 5) * 60e3;
}
function timeoutMs(): number {
  const ms = Number(process.env.EPSS_TIMEOUT_MS || 8000);
  return Number.isFinite(ms) ? Math.min(Math.max(ms, 500), 60000) : 8000;
}
export function epssApiBase(): string {
  const raw = (process.env.EPSS_API_BASE_URL || '').trim();
  return raw || DEFAULT_BASE;
}

function infoFromCache(entry: CachedEpss, stale: boolean, detail = ''): EpssInfo {
  if (entry.score === null) {
    return { status: 'not-available', score: null, percentile: null,
      date: null, fetchedAt: entry.fetchedAt, source: EPSS_SOURCE, stale,
      detail: detail || 'FIRST EPSS publishes no score for this CVE (checked ' +
        `${entry.fetchedAt.slice(0, 10)}); absence is not zero risk` };
  }
  return { status: stale ? 'available-stale' : 'available',
    score: entry.score, percentile: entry.percentile, date: entry.date,
    fetchedAt: entry.fetchedAt, source: EPSS_SOURCE, stale,
    detail: detail || (stale
      ? `Cached FIRST EPSS score from ${entry.fetchedAt.slice(0, 10)}; refresh pending or failed`
      : `FIRST EPSS score dated ${entry.date || 'unknown date'}, fetched ${entry.fetchedAt.slice(0, 10)}`) };
}
export function epssNoCve(): EpssInfo {
  return { status: 'no-cve', score: null, percentile: null, date: null,
    fetchedAt: null, source: EPSS_SOURCE, stale: false,
    detail: 'Finding has no CVE id to look up in FIRST EPSS' };
}

/** Parse one FIRST response body. Strict: out-of-range / malformed rows
 *  are dropped (treated as no score), never clamped into existence. */
export function parseEpssResponse(data: any, wanted: Set<string>):
  Map<string, { score: number; percentile: number | null; date: string | null }> {
  const out = new Map<string, { score: number; percentile: number | null; date: string | null }>();
  const rows = Array.isArray(data?.data) ? data.data : [];
  for (const row of rows) {
    const cve = normalizeCve(row?.cve);
    if (!cve || !wanted.has(cve) || out.has(cve)) continue;
    const score = Number(row?.epss);
    if (!Number.isFinite(score) || score < 0 || score > 1) continue;
    const pct = Number(row?.percentile);
    const date = typeof row?.date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(row.date)
      ? row.date : null;
    out.set(cve, { score,
      percentile: Number.isFinite(pct) && pct >= 0 && pct <= 1 ? pct : null,
      date });
  }
  return out;
}

export interface EpssLookup {
  byCve: Map<string, EpssInfo>;
  meta: {
    source: string; apiBase: string; disabled: boolean;
    requested: number; available: number; notAvailable: number;
    fetchFailed: number; stale: number; fromCache: number; fetched: number;
    lastFetchAt: string | null; lastOkAt: string | null;
    lastError: string | null; ttlHours: number;
    note: string;
  };
}

// Serialize refreshes so concurrent queue reads share one outbound fetch.
let inflight: Promise<void> | null = null;

async function fetchBatch(cves: string[]): Promise<
  Map<string, { score: number; percentile: number | null; date: string | null }>> {
  const base = epssApiBase();
  const sep = base.includes('?') ? '&' : '?';
  const url = `${base}${sep}cve=${cves.map(encodeURIComponent).join(',')}`;
  const res = await safeFetch(url, {
    headers: { 'User-Agent': 'Eyeofhorus-EPSS', Accept: 'application/json' },
    signal: AbortSignal.timeout(timeoutMs()),
  }, 2_000_000);
  if (!res.ok) throw new Error(`HTTP ${res.status} from FIRST EPSS API`);
  const text = await readBodyCapped(res, 2_000_000);
  let data: any;
  try { data = JSON.parse(text); } catch {
    throw new Error('FIRST EPSS API returned non-JSON response');
  }
  return parseEpssResponse(data, new Set(cves));
}

/**
 * Resolve EPSS for a set of CVEs: fresh cache first, one batched fetch
 * for the rest, stale cache as honest fallback when the fetch fails.
 * Never throws -- failure is reported per-CVE and in meta.
 * `force` bypasses TTL (operator refresh).
 */
export async function getEpssScores(rawCves: unknown[], opts: { force?: boolean } = {}):
  Promise<EpssLookup> {
  const cves = [...new Set(rawCves.map(normalizeCve).filter(Boolean) as string[])];
  const state = await store.load();
  state.entries ||= {};
  const now = Date.now();
  const isFresh = (e: CachedEpss | undefined) => !!e &&
    now - Date.parse(e.fetchedAt) < (e.score === null ? negativeTtlMs() : ttlMs());

  const disabled = epssDisabled();
  let fetched = 0;
  let fetchError: string | null = null;

  // Failure backoff: a down API must not add a fetch timeout to every
  // queue read. Within the backoff window (force refresh excepted) the
  // last error is reported and cached/stale values are used as-is.
  const inBackoff = !opts.force && !!state.lastError && !!state.lastFetchAt &&
    now - Date.parse(state.lastFetchAt) < failureBackoffMs() &&
    (!state.lastOkAt || Date.parse(state.lastFetchAt) >= Date.parse(state.lastOkAt));
  if (inBackoff) fetchError = state.lastError;
  const need = disabled || inBackoff ? [] : cves.filter((c) =>
    opts.force || !isFresh(state.entries[c]));
  if (need.length) {
    const run = async () => {
      // Re-check inside the lock: a concurrent refresh may have filled us.
      const s = await store.load();
      const still = need.filter((c) => opts.force || !isFresh(s.entries[c]));
      if (!still.length) return;
      const fetchedAt = nowIso();
      let okAny = false;
      const errors: string[] = [];
      for (let i = 0; i < still.length; i += BATCH) {
        const batch = still.slice(i, i + BATCH);
        try {
          const rows = await fetchBatch(batch);
          await store.mutate((st) => {
            st.entries ||= {};
            for (const cve of batch) {
              const row = rows.get(cve);
              st.entries[cve] = row
                ? { cve, score: row.score, percentile: row.percentile,
                    date: row.date, fetchedAt }
                : { cve, score: null, percentile: null, date: null, fetchedAt };
            }
            // Bound the cache; oldest confirmations drop first.
            const keys = Object.keys(st.entries);
            if (keys.length > 20000) {
              keys.sort((a, b) =>
                st.entries[a].fetchedAt.localeCompare(st.entries[b].fetchedAt));
              for (const k of keys.slice(0, keys.length - 20000)) delete st.entries[k];
            }
            st.lastFetchAt = fetchedAt; st.lastOkAt = fetchedAt;
            st.lastError = null; st.fetchCount = (st.fetchCount || 0) + 1;
          });
          fetched += batch.length; okAny = true;
        } catch (e: any) {
          errors.push(String(e?.message || e).slice(0, 300));
          // API unreachable: remaining batches would each burn a timeout
          // on the queue read. Stop; uncached CVEs report fetch-failed
          // and the next read (after backoff) retries.
          break;
        }
      }
      if (errors.length) {
        fetchError = errors[0];
        await store.mutate((st) => {
          st.lastFetchAt = fetchedAt;
          st.lastError = errors[0];
          if (!okAny) st.fetchCount = (st.fetchCount || 0) + 1;
        }).catch(() => undefined);
      }
    };
    if (inflight) { await inflight.catch(() => undefined); }
    inflight = run().finally(() => { inflight = null; });
    await inflight.catch((e) => { fetchError = String(e?.message || e).slice(0, 300); });
  }

  const fresh = await store.load();
  const byCve = new Map<string, EpssInfo>();
  let fromCache = 0;
  for (const cve of cves) {
    const entry = fresh.entries?.[cve];
    if (disabled) {
      byCve.set(cve, entry && entry.score !== null
        ? infoFromCache(entry, true,
            'EPSS refresh disabled by operator (EPSS_DISABLED); showing last cached FIRST score')
        : { status: 'disabled', score: null, percentile: null, date: null,
            fetchedAt: entry?.fetchedAt || null, source: EPSS_SOURCE, stale: false,
            detail: 'FIRST EPSS lookup disabled by operator (EPSS_DISABLED); no score shown, none invented' });
      continue;
    }
    if (!entry) {
      byCve.set(cve, { status: 'fetch-failed', score: null, percentile: null,
        date: null, fetchedAt: null, source: EPSS_SOURCE, stale: false,
        detail: `FIRST EPSS lookup failed${fetchError ? ` (${fetchError})` : ''} and no cached score exists; EPSS is not available, not zero` });
      continue;
    }
    const stale = !isFresh(entry);
    if (!stale) fromCache++;
    if (stale && entry.score === null && fetchError) {
      byCve.set(cve, { status: 'fetch-failed', score: null, percentile: null,
        date: null, fetchedAt: entry.fetchedAt, source: EPSS_SOURCE, stale: true,
        detail: `FIRST EPSS lookup failed (${fetchError}); last check ${entry.fetchedAt.slice(0, 10)} found no published score` });
      continue;
    }
    byCve.set(cve, infoFromCache(entry, stale,
      stale && fetchError && entry.score !== null
        ? `Cached FIRST EPSS score from ${entry.fetchedAt.slice(0, 10)}; refresh failed (${fetchError})`
        : ''));
  }
  const infos = [...byCve.values()];
  const count = (fn: (i: EpssInfo) => boolean) => infos.filter(fn).length;
  return {
    byCve,
    meta: {
      source: EPSS_SOURCE, apiBase: epssApiBase(), disabled,
      requested: cves.length,
      available: count((i) => i.score !== null),
      notAvailable: count((i) => i.status === 'not-available'),
      fetchFailed: count((i) => i.status === 'fetch-failed'),
      stale: count((i) => i.stale && i.score !== null),
      fromCache, fetched,
      lastFetchAt: fresh.lastFetchAt || null,
      lastOkAt: fresh.lastOkAt || null,
      lastError: fetchError || fresh.lastError || null,
      ttlHours: ttlMs() / 3600e3,
      note: disabled
        ? 'FIRST EPSS lookup is disabled by operator configuration (EPSS_DISABLED).'
        : 'EPSS is the FIRST exploit-probability score (0-1, next 30 days), fetched keyless from api.first.org and cached; ' +
          'a missing score means not available, never zero risk.',
    },
  };
}
