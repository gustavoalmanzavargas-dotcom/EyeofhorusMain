// Nova engine core (phase 26): the shared runtime layer that makes
// every Horus pipeline smoother, faster and bounded under load.
//
//   - BoundedQueue: job/event pipeline with concurrency, a bounded
//     waiting room, queue timeout and two priority lanes. Overflow is
//     an honest rejection (backpressure), never unbounded memory.
//     Used for ingest admission and neural triage batches.
//   - TtlCache: LRU cache with per-entry TTL and tag invalidation.
//     Used for compiled HQL plans and learned white-noise profiles.
//     Every hit/miss/eviction/expiry is counted; nothing is cached
//     without a stated TTL or an explicit invalidation path.
//   - NovaScheduler: one timer for many periodic jobs (min-heap of
//     next-due times), no overlapping runs of the same job, per-job
//     run/skip/error/duration metrics. Replaces scattered setInterval
//     timers on the paths migrated to it.
//   - Cooperative chunking: long synchronous loops yield to the event
//     loop every N items so ingest/health stay responsive during a
//     big batch instead of stalling behind it.
//   - Learned white-noise policy: disposition profiles learned ONLY
//     from real analyst dispositions (see whiteNoise* below).
//
// No fake metrics: every counter here is measured in-process and
// exposed through /api/metrics (nova section).

// --- Bounded job/event queue with backpressure ------------------------------

export class NovaQueueFullError extends Error {
  code = 'NOVA_QUEUE_FULL';
  constructor(queue: string) { super(`Nova queue "${queue}" is full; retry with backoff`); }
}
export class NovaQueueTimeoutError extends Error {
  code = 'NOVA_QUEUE_TIMEOUT';
  constructor(queue: string) { super(`Nova queue "${queue}" wait timed out; retry with backoff`); }
}

export interface BoundedQueueOptions {
  name: string;
  concurrency: number;
  maxQueue: number;
  queueTimeoutMs: number;
}

interface QueuedJob {
  run: () => void;
  enqueuedAt: number;
  timer: any;
  rejectWait: (e: Error) => void;
}

export class BoundedQueue {
  readonly name: string;
  private concurrency: number;
  private maxQueue: number;
  private queueTimeoutMs: number;
  private inFlight = 0;
  private high: QueuedJob[] = [];
  private normal: QueuedJob[] = [];
  private m = {
    submitted: 0, admitted: 0, queued: 0, completed: 0, failed: 0,
    rejectedFull: 0, rejectedTimeout: 0, maxInFlight: 0, maxQueueDepth: 0,
    totalQueueWaitMs: 0, queueWaits: 0, totalRunMs: 0, maxRunMs: 0,
  };

  constructor(opts: BoundedQueueOptions) {
    this.name = opts.name;
    this.concurrency = Math.max(1, Math.floor(opts.concurrency) || 1);
    this.maxQueue = Math.max(0, Math.floor(opts.maxQueue) || 0);
    this.queueTimeoutMs = Math.max(50, Math.floor(opts.queueTimeoutMs) || 10000);
  }

  private depth() { return this.high.length + this.normal.length; }

  /** Run fn under the bound. Rejects NovaQueueFullError when the
   *  waiting room is full, NovaQueueTimeoutError when the wait
   *  exceeds queueTimeoutMs. High-priority jobs jump the normal lane
   *  (FIFO within each lane); running jobs are never preempted. */
  submit<T>(fn: () => Promise<T> | T, opts: { priority?: 'high' | 'normal' } = {}): Promise<T> {
    this.m.submitted++;
    return new Promise<T>((resolve, reject) => {
      const start = () => {
        this.inFlight++;
        this.m.admitted++;
        this.m.maxInFlight = Math.max(this.m.maxInFlight, this.inFlight);
        const t0 = performance.now();
        Promise.resolve()
          .then(fn)
          .then((v) => { this.m.completed++; resolve(v); },
                (e) => { this.m.failed++; reject(e); })
          .finally(() => {
            const runMs = performance.now() - t0;
            this.m.totalRunMs += runMs;
            this.m.maxRunMs = Math.max(this.m.maxRunMs, runMs);
            this.inFlight--;
            this.pump();
          });
      };
      if (this.inFlight < this.concurrency && this.depth() === 0) { start(); return; }
      if (this.depth() >= this.maxQueue) {
        this.m.rejectedFull++;
        reject(new NovaQueueFullError(this.name));
        return;
      }
      this.m.queued++;
      this.m.maxQueueDepth = Math.max(this.m.maxQueueDepth, this.depth() + 1);
      const job: QueuedJob = {
        enqueuedAt: Date.now(),
        rejectWait: reject,
        run: start,
        timer: setTimeout(() => {
          const lane = this.high.includes(job) ? this.high : this.normal;
          const i = lane.indexOf(job);
          if (i >= 0) lane.splice(i, 1);
          this.m.rejectedTimeout++;
          reject(new NovaQueueTimeoutError(this.name));
        }, this.queueTimeoutMs),
      };
      (opts.priority === 'high' ? this.high : this.normal).push(job);
      this.pump();
    });
  }

  private pump() {
    while (this.inFlight < this.concurrency && this.depth() > 0) {
      const job = this.high.shift() || this.normal.shift()!;
      clearTimeout(job.timer);
      this.m.queueWaits++;
      this.m.totalQueueWaitMs += Date.now() - job.enqueuedAt;
      job.run();
    }
  }

  metrics() {
    return {
      name: this.name,
      limits: { concurrency: this.concurrency, maxQueue: this.maxQueue, queueTimeoutMs: this.queueTimeoutMs },
      inFlight: this.inFlight,
      queueDepth: this.depth(),
      submitted: this.m.submitted, admitted: this.m.admitted,
      queuedTotal: this.m.queued, completed: this.m.completed, failed: this.m.failed,
      rejectedQueueFull: this.m.rejectedFull, rejectedQueueTimeout: this.m.rejectedTimeout,
      maxInFlight: this.m.maxInFlight, maxQueueDepth: this.m.maxQueueDepth,
      avgQueueWaitMs: this.m.queueWaits ? Math.round(this.m.totalQueueWaitMs / this.m.queueWaits * 10) / 10 : 0,
      avgRunMs: this.m.completed + this.m.failed
        ? Math.round(this.m.totalRunMs / (this.m.completed + this.m.failed) * 10) / 10 : 0,
      maxRunMs: Math.round(this.m.maxRunMs * 10) / 10,
    };
  }
}

/** Direct slot admission on a BoundedQueue without the submit()
 *  wrapper: resolves true when a slot is held (caller MUST call
 *  releaseSlot), false on full/timeout. This is the ingest path. */
const slotState = new WeakMap<BoundedQueue, {
  held: number;
  waiters: Array<{ resolve: (ok: boolean) => void; timer: any; enqueuedAt: number; high: boolean }>;
}>();
export function acquireSlot(q: BoundedQueue, opts: { priority?: 'high' | 'normal' } = {}): Promise<boolean> {
  const st = slotState.get(q) || { held: 0, waiters: [] };
  slotState.set(q, st);
  const limits = q.metrics().limits;
  if (st.held < limits.concurrency && st.waiters.length === 0) {
    st.held++;
    (q as any).m.admitted++;
    (q as any).m.maxInFlight = Math.max((q as any).m.maxInFlight, st.held);
    return Promise.resolve(true);
  }
  if (st.waiters.length >= limits.maxQueue) {
    (q as any).m.rejectedFull++;
    return Promise.resolve(false);
  }
  (q as any).m.queued++;
  (q as any).m.maxQueueDepth = Math.max((q as any).m.maxQueueDepth, st.waiters.length + 1);
  return new Promise<boolean>((resolve) => {
    const waiter = {
      enqueuedAt: Date.now(), resolve, high: opts.priority === 'high',
      timer: setTimeout(() => {
        const i = st.waiters.indexOf(waiter);
        if (i >= 0) st.waiters.splice(i, 1);
        (q as any).m.rejectedTimeout++;
        resolve(false);
      }, limits.queueTimeoutMs),
    };
    if (waiter.high) {
      const at = st.waiters.findIndex((w) => !w.high);
      if (at < 0) st.waiters.push(waiter); else st.waiters.splice(at, 0, waiter);
    } else st.waiters.push(waiter);
  });
}
export function releaseSlot(q: BoundedQueue): void {
  const st = slotState.get(q);
  if (!st) return;
  const next = st.waiters.shift();
  if (next) {
    clearTimeout(next.timer);
    (q as any).m.admitted++;
    (q as any).m.queueWaits++;
    (q as any).m.totalQueueWaitMs += Date.now() - next.enqueuedAt;
    next.resolve(true); // slot transfers; held count unchanged
    return;
  }
  st.held = Math.max(0, st.held - 1);
}
export function slotMetrics(q: BoundedQueue) {
  const st = slotState.get(q);
  return { held: st?.held || 0, waiting: st?.waiters.length || 0 };
}

// --- TTL + LRU cache with tag invalidation ----------------------------------

interface CacheEntry<V> { value: V; expiresAt: number; tags: string[] }

export class TtlCache<V> {
  readonly name: string;
  private maxEntries: number;
  private defaultTtlMs: number;
  private map = new Map<string, CacheEntry<V>>();
  private m = { hits: 0, misses: 0, sets: 0, evictions: 0, expirations: 0, invalidations: 0 };

  constructor(opts: { name: string; maxEntries: number; defaultTtlMs: number }) {
    this.name = opts.name;
    this.maxEntries = Math.max(1, Math.floor(opts.maxEntries) || 128);
    this.defaultTtlMs = Math.max(1, Math.floor(opts.defaultTtlMs) || 60000);
  }

  get(key: string): V | undefined {
    const e = this.map.get(key);
    if (!e) { this.m.misses++; return undefined; }
    if (Date.now() >= e.expiresAt) {
      this.map.delete(key); this.m.expirations++; this.m.misses++;
      return undefined;
    }
    // LRU refresh.
    this.map.delete(key); this.map.set(key, e);
    this.m.hits++;
    return e.value;
  }

  set(key: string, value: V, opts: { ttlMs?: number; tags?: string[] } = {}): V {
    this.m.sets++;
    if (this.map.has(key)) this.map.delete(key);
    this.map.set(key, {
      value,
      expiresAt: Date.now() + Math.max(1, opts.ttlMs ?? this.defaultTtlMs),
      tags: opts.tags || [],
    });
    while (this.map.size > this.maxEntries) {
      const oldest = this.map.keys().next().value as string;
      this.map.delete(oldest); this.m.evictions++;
    }
    return value;
  }

  /** get-or-compute; compute runs at most once per miss. */
  getOrCompute(key: string, compute: () => V,
               opts: { ttlMs?: number; tags?: string[] } = {}): V {
    const hit = this.get(key);
    if (hit !== undefined) return hit;
    return this.set(key, compute(), opts);
  }

  invalidateTag(tag: string): number {
    let n = 0;
    for (const [k, e] of this.map) if (e.tags.includes(tag)) { this.map.delete(k); n++; }
    this.m.invalidations += n;
    return n;
  }
  invalidate(key: string): boolean {
    const had = this.map.delete(key);
    if (had) this.m.invalidations++;
    return had;
  }
  clear(): void { this.m.invalidations += this.map.size; this.map.clear(); }

  metrics() {
    const lookups = this.m.hits + this.m.misses;
    return {
      name: this.name, size: this.map.size, maxEntries: this.maxEntries,
      defaultTtlMs: this.defaultTtlMs,
      hits: this.m.hits, misses: this.m.misses,
      hitRate: lookups ? Math.round(this.m.hits / lookups * 1000) / 1000 : null,
      sets: this.m.sets, evictions: this.m.evictions,
      expirations: this.m.expirations, invalidations: this.m.invalidations,
    };
  }
}

// --- Coalescing scheduler ----------------------------------------------------
// One timer, a min-heap by next-due time, no overlapping run of the
// same job (a tick that finds the job still running is skipped and
// counted, never stacked). Jobs that throw are counted and rescheduled;
// one bad job never kills the scheduler.

interface SchedJob {
  name: string; intervalMs: number; fn: () => Promise<void> | void;
  nextDue: number; running: boolean;
  runs: number; skipsOverlap: number; errors: number;
  lastRunAt: string | null; lastDurationMs: number; maxDurationMs: number;
  lastError: string | null;
}

export class NovaScheduler {
  readonly name: string;
  private jobs = new Map<string, SchedJob>();
  private timer: any = null;
  constructor(name = 'nova-scheduler') { this.name = name; }

  register(name: string, intervalMs: number, fn: () => Promise<void> | void,
           opts: { initialDelayMs?: number } = {}): void {
    const job: SchedJob = {
      name, intervalMs: Math.max(50, Math.floor(intervalMs) || 60000), fn,
      nextDue: Date.now() + Math.max(0, opts.initialDelayMs ?? intervalMs),
      running: false, runs: 0, skipsOverlap: 0, errors: 0,
      lastRunAt: null, lastDurationMs: 0, maxDurationMs: 0, lastError: null,
    };
    this.jobs.set(name, job);
    this.arm();
  }

  unregister(name: string): boolean {
    const had = this.jobs.delete(name);
    this.arm();
    return had;
  }

  private arm() {
    if (this.timer) { clearTimeout(this.timer); this.timer = null; }
    if (!this.jobs.size) return;
    const next = Math.min(...[...this.jobs.values()].map((j) => j.nextDue));
    const delay = Math.max(0, Math.min(next - Date.now(), 2 ** 31 - 1));
    this.timer = setTimeout(() => { this.timer = null; void this.tick(); }, delay);
    this.timer.unref?.();
  }

  private async tick() {
    const now = Date.now();
    const due = [...this.jobs.values()].filter((j) => j.nextDue <= now);
    const running: Array<Promise<void>> = [];
    for (const job of due) {
      // Reschedule from now (not from the missed slot): a long stall
      // produces one catch-up run, never a burst of backlogged runs.
      job.nextDue = now + job.intervalMs;
      if (job.running) { job.skipsOverlap++; continue; }
      job.running = true;
      running.push((async () => {
        const t0 = performance.now();
        try {
          await job.fn();
          job.runs++;
          job.lastError = null;
        } catch (e: any) {
          job.errors++;
          job.lastError = String(e?.message || e).slice(0, 300);
        } finally {
          job.running = false;
          job.lastRunAt = new Date().toISOString();
          job.lastDurationMs = Math.round((performance.now() - t0) * 10) / 10;
          job.maxDurationMs = Math.max(job.maxDurationMs, job.lastDurationMs);
        }
      })());
    }
    // Arm the next tick BEFORE awaiting jobs: a job longer than its
    // interval must produce counted overlap skips, not silently
    // stretch every period by its own duration.
    this.arm();
    await Promise.all(running);
  }

  /** Run a registered job now (manual trigger / tests). */
  async runNow(name: string): Promise<boolean> {
    const job = this.jobs.get(name);
    if (!job || job.running) return false;
    job.nextDue = Date.now();
    await this.tick();
    return true;
  }

  stop(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  metrics() {
    return {
      name: this.name,
      jobs: [...this.jobs.values()].map((j) => ({
        name: j.name, intervalMs: j.intervalMs, running: j.running,
        nextDueInMs: Math.max(0, j.nextDue - Date.now()),
        runs: j.runs, skipsOverlap: j.skipsOverlap, errors: j.errors,
        lastRunAt: j.lastRunAt, lastDurationMs: j.lastDurationMs,
        maxDurationMs: j.maxDurationMs, lastError: j.lastError,
      })),
    };
  }
}

// --- Cooperative chunking -----------------------------------------------------
/** Await this inside a long loop: yields to the event loop every
 *  `every` items so other requests are not stalled behind the loop.
 *  Returns the next counter value. */
export async function yieldEvery(counter: number, every = 64): Promise<number> {
  const next = counter + 1;
  if (next % Math.max(1, every) === 0)
    await new Promise<void>((r) => setImmediate(r));
  return next;
}

// --- Learned white-noise suppression policy -----------------------------------
// Profiles are learned ONLY from real analyst dispositions on stored
// alerts (neuralFeedback.disposition / disposition, parsed by the
// strict label parser the caller supplies). Synthetic seed data never
// feeds this. A profile may suppress only when ALL hold:
//   - at least `minCount` real dispositions (default 8),
//   - false-positive rate >= `minFpRate` (default 0.9),
//   - Wilson lower bound (95%) of the FP rate >= `minWilson`
//     (default 0.6) -- small samples cannot look certain,
//   - ZERO true positives in the profile (a confirmed-positive
//     profile is never suppressed, however many FPs surround it),
//   - the alert's neural severity is 1-6 (7+ always escalates to
//     Gustavo; the policy can only downgrade auto-handle -> suppress,
//     never touch an escalation).
// Suppression is auditable: the caller records the profile stats on
// the alert and in the neural action log. The alert itself is kept.

export interface WhiteNoiseProfile {
  key: string;
  scope: 'rule+host' | 'rule';
  instanceId: string;
  ruleId: string;
  rule: string;
  host: string;
  falsePositives: number;
  truePositives: number;
  total: number;
  fpRate: number;
  wilsonLower: number;
  eligible: boolean;
  blockedReason: string | null;
}

export interface WhiteNoiseThresholds {
  minCount: number; minFpRate: number; minWilson: number;
}
export const whiteNoiseThresholds = (): WhiteNoiseThresholds => ({
  minCount: Math.max(2, Number(process.env.NOVA_WHITENOISE_MIN_COUNT) || 8),
  minFpRate: Math.min(1, Math.max(0.5, Number(process.env.NOVA_WHITENOISE_MIN_FP_RATE) || 0.9)),
  minWilson: Math.min(1, Math.max(0, Number(process.env.NOVA_WHITENOISE_MIN_WILSON) || 0.6)),
});
export const whiteNoiseEnabled = () =>
  !/^(0|false|no)$/i.test(process.env.NOVA_WHITENOISE_ENABLED || 'true');

/** Wilson score lower bound for a binomial proportion (z=1.96). */
export function wilsonLowerBound(successes: number, total: number, z = 1.96): number {
  if (!total) return 0;
  const p = successes / total;
  const denom = 1 + (z * z) / total;
  const centre = p + (z * z) / (2 * total);
  const margin = z * Math.sqrt((p * (1 - p) + (z * z) / (4 * total)) / total);
  return Math.max(0, (centre - margin) / denom);
}

const wnKey = (instanceId: string, ruleId: string, rule: string, host: string) =>
  `${instanceId}|${ruleId || rule}|${host}`;

export function buildWhiteNoiseProfiles(
  alerts: any[],
  parseLabel: (input: unknown) => 0 | 1 | null,
  thresholds: WhiteNoiseThresholds = whiteNoiseThresholds(),
): WhiteNoiseProfile[] {
  const byKey = new Map<string, WhiteNoiseProfile>();
  const add = (scope: 'rule+host' | 'rule', a: any, label: 0 | 1) => {
    const instanceId = a.instanceId || 'default';
    const ruleId = String(a.ruleId || '');
    const rule = String(a.rule || '');
    const host = scope === 'rule+host' ? String(a.agentName || a.agent || a.host?.name || '') : '';
    if (!ruleId && !rule) return;
    if (scope === 'rule+host' && !host) return;
    const key = wnKey(instanceId, ruleId, rule, host);
    let p = byKey.get(key);
    if (!p) {
      p = { key, scope, instanceId, ruleId, rule, host,
        falsePositives: 0, truePositives: 0, total: 0,
        fpRate: 0, wilsonLower: 0, eligible: false, blockedReason: null };
      byKey.set(key, p);
    }
    if (label === 0) p.falsePositives++; else p.truePositives++;
  };
  for (const a of alerts || []) {
    if (!a || typeof a !== 'object') continue;
    // AI-suppressed alerts carry no analyst disposition and must never
    // teach the policy to suppress more (feedback-loop guard): only a
    // human disposition field counts, and AI actors are excluded.
    const by = String(a.neuralFeedback?.by || '');
    if (/neural|ai-|system/i.test(by)) continue;
    const label = parseLabel(a.neuralFeedback?.disposition ?? a.disposition);
    if (label === null) continue;
    add('rule+host', a, label);
    add('rule', a, label);
  }
  for (const p of byKey.values()) {
    p.total = p.falsePositives + p.truePositives;
    p.fpRate = p.total ? Math.round(p.falsePositives / p.total * 1000) / 1000 : 0;
    p.wilsonLower = Math.round(wilsonLowerBound(p.falsePositives, p.total) * 1000) / 1000;
    p.blockedReason =
      p.truePositives > 0 ? `${p.truePositives} true positive(s) on record: confirmed-positive profiles are never suppressed`
      : p.total < thresholds.minCount ? `only ${p.total} analyst disposition(s); need ${thresholds.minCount}`
      : p.fpRate < thresholds.minFpRate ? `false-positive rate ${p.fpRate} below ${thresholds.minFpRate}`
      : p.wilsonLower < thresholds.minWilson ? `Wilson lower bound ${p.wilsonLower} below ${thresholds.minWilson} (sample too small to be confident)`
      : null;
    p.eligible = p.blockedReason === null;
  }
  return [...byKey.values()].sort((a, b) => b.total - a.total);
}

/** Decide for one alert. Prefers the narrower rule+host profile; a
 *  rule-wide profile applies only when no host profile exists. A
 *  host profile that is blocked by true positives does NOT fall
 *  through to the rule profile (the host evidence wins). */
export function whiteNoiseDecision(
  alert: any, profiles: WhiteNoiseProfile[], neuralSeverity: number,
): { suppress: boolean; profile: WhiteNoiseProfile | null; reason: string } {
  if (!whiteNoiseEnabled())
    return { suppress: false, profile: null, reason: 'white-noise policy disabled (NOVA_WHITENOISE_ENABLED=false)' };
  if (neuralSeverity >= 7)
    return { suppress: false, profile: null, reason: `severity ${neuralSeverity} >= 7: escalates to Gustavo, never suppressed` };
  const instanceId = alert.instanceId || 'default';
  const ruleId = String(alert.ruleId || '');
  const rule = String(alert.rule || '');
  const host = String(alert.agentName || alert.agent || alert.host?.name || '');
  const hostProfile = host
    ? profiles.find((p) => p.key === wnKey(instanceId, ruleId, rule, host)) : undefined;
  const profile = hostProfile
    || profiles.find((p) => p.key === wnKey(instanceId, ruleId, rule, ''));
  if (!profile)
    return { suppress: false, profile: null, reason: 'no analyst-disposition profile for this rule/host yet' };
  if (!profile.eligible)
    return { suppress: false, profile, reason: profile.blockedReason || 'profile not eligible' };
  return {
    suppress: true, profile,
    reason: `learned white noise: ${profile.falsePositives}/${profile.total} analyst dispositions false-positive ` +
      `(${profile.scope} profile, Wilson lower bound ${profile.wilsonLower}), zero true positives`,
  };
}


// --- Resilience: circuit breaker + retry ------------------------------------
// A failing downstream (webhook, integration, feed) must not pile up
// work or stall the pipeline: after N consecutive failures the
// breaker opens for a cooldown, calls fail fast with an honest
// error, then a single half-open probe decides whether to close.
export class NovaCircuitOpenError extends Error {
  code = 'NOVA_CIRCUIT_OPEN';
  constructor(name: string, retryInMs: number) {
    super(`Nova circuit "${name}" is open after repeated failures; retry in ${Math.ceil(retryInMs / 1000)}s`);
  }
}
export class CircuitBreaker {
  readonly name: string;
  private failureThreshold: number;
  private cooldownMs: number;
  private state: 'closed' | 'open' | 'half-open' = 'closed';
  private consecutiveFailures = 0;
  private openedAt = 0;
  private probeInFlight = false;
  private m = { calls: 0, successes: 0, failures: 0, rejectedOpen: 0, opens: 0 };
  constructor(opts: { name: string; failureThreshold?: number; cooldownMs?: number }) {
    this.name = opts.name;
    this.failureThreshold = Math.max(1, opts.failureThreshold ?? 10);
    this.cooldownMs = Math.max(100, opts.cooldownMs ?? 30000);
  }
  async run<T>(fn: () => Promise<T>, isFailure: (v: T) => boolean = () => false): Promise<T> {
    this.m.calls++;
    if (this.state === 'open') {
      const retryIn = this.cooldownMs - (Date.now() - this.openedAt);
      if (retryIn > 0) { this.m.rejectedOpen++; throw new NovaCircuitOpenError(this.name, retryIn); }
      this.state = 'half-open';
    }
    if (this.state === 'half-open') {
      if (this.probeInFlight) {
        this.m.rejectedOpen++;
        throw new NovaCircuitOpenError(this.name, 1000);
      }
      this.probeInFlight = true;
    }
    try {
      const v = await fn();
      if (isFailure(v)) throw Object.assign(new Error('downstream failure'), { novaValue: v });
      this.onSuccess();
      return v;
    } catch (e: any) {
      this.onFailure();
      if (e && e.novaValue !== undefined) return e.novaValue;
      throw e;
    } finally {
      this.probeInFlight = false;
    }
  }
  private onSuccess() {
    this.m.successes++;
    this.consecutiveFailures = 0;
    this.state = 'closed';
  }
  private onFailure() {
    this.m.failures++;
    this.consecutiveFailures++;
    if (this.state === 'half-open' || this.consecutiveFailures >= this.failureThreshold) {
      this.state = 'open';
      this.openedAt = Date.now();
      this.m.opens++;
    }
  }
  metrics() {
    return { name: this.name, state: this.state,
      consecutiveFailures: this.consecutiveFailures,
      failureThreshold: this.failureThreshold, cooldownMs: this.cooldownMs,
      ...this.m };
  }
}
const breakers = new Map<string, CircuitBreaker>();
export function novaBreaker(name: string,
  opts: { failureThreshold?: number; cooldownMs?: number } = {}): CircuitBreaker {
  let b = breakers.get(name);
  if (!b) { b = new CircuitBreaker({ name, ...opts }); breakers.set(name, b); }
  return b;
}

/** Retry with exponential backoff + full jitter. Only for idempotent
 *  work or work carrying an idempotency key -- callers own that call. */
export async function retryWithBackoff<T>(fn: (attempt: number) => Promise<T>,
  opts: { attempts?: number; baseMs?: number; maxMs?: number;
          shouldRetry?: (e: any, attempt: number) => boolean } = {}): Promise<T> {
  const attempts = Math.max(1, Math.min(10, opts.attempts ?? 3));
  const baseMs = Math.max(1, opts.baseMs ?? 250);
  const maxMs = Math.max(baseMs, opts.maxMs ?? 30000);
  let lastErr: any;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try { return await fn(attempt); } catch (e: any) {
      lastErr = e;
      if (attempt === attempts || (opts.shouldRetry && !opts.shouldRetry(e, attempt))) throw e;
      const cap = Math.min(maxMs, baseMs * 2 ** (attempt - 1));
      await new Promise((r) => setTimeout(r, Math.round(Math.random() * cap)));
    }
  }
  throw lastErr;
}

// --- Observability: health registry ------------------------------------------
// Apps register named checks; novaMetrics reports them measured, so
// /api/metrics (and any future shared dashboard) shows real health
// instead of a hardcoded "ok".
export interface HealthCheckResult { ok: boolean; detail: string }
const healthChecks = new Map<string, () => HealthCheckResult>();
export function registerHealthCheck(name: string, fn: () => HealthCheckResult): void {
  healthChecks.set(name, fn);
}
export function novaHealth() {
  const checks: Record<string, HealthCheckResult> = {};
  let ok = true;
  for (const [name, fn] of healthChecks) {
    try { checks[name] = fn(); } catch (e: any) {
      checks[name] = { ok: false, detail: String(e?.message || e).slice(0, 200) };
    }
    if (!checks[name].ok) ok = false;
  }
  return { ok, checks };
}

// --- Shared Nova instances + metrics registry ---------------------------------
const queues = new Map<string, BoundedQueue>();
const caches = new Map<string, TtlCache<any>>();
let scheduler: NovaScheduler | null = null;

export function novaQueue(opts: BoundedQueueOptions): BoundedQueue {
  let q = queues.get(opts.name);
  if (!q) { q = new BoundedQueue(opts); queues.set(opts.name, q); }
  return q;
}
export function novaCache<V>(opts: { name: string; maxEntries: number; defaultTtlMs: number }): TtlCache<V> {
  let c = caches.get(opts.name);
  if (!c) { c = new TtlCache(opts); caches.set(opts.name, c); }
  return c as TtlCache<V>;
}
export function novaScheduler(): NovaScheduler {
  if (!scheduler) scheduler = new NovaScheduler('nova-scheduler');
  return scheduler;
}

export function novaMetrics() {
  return {
    engine: 'Nova core (bounded queues + TTL/LRU caches + coalescing scheduler + learned white-noise policy)',
    queues: [...queues.values()].map((q) => ({ ...q.metrics(), slots: slotMetrics(q) })),
    caches: [...caches.values()].map((c) => c.metrics()),
    scheduler: scheduler ? scheduler.metrics() : { name: 'nova-scheduler', jobs: [] },
    circuitBreakers: [...breakers.values()].map((b) => b.metrics()),
    health: novaHealth(),
    whiteNoise: {
      enabled: whiteNoiseEnabled(),
      thresholds: whiteNoiseThresholds(),
      policy: 'suppress only severity 1-6 with >=minCount real analyst dispositions, FP rate and Wilson bound above threshold, and zero true positives; 7+ always escalates',
    },
  };
}
