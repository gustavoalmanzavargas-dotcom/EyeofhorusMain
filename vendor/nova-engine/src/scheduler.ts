// Scheduler: interval + 5-field cron, no-overlap, jitter, per-task stats.
// Host apps replace scattered setInterval/cron code with one registry whose
// state is inspectable (list()) instead of invisible timers.
import { noopMetrics, type MetricsSink } from "./metrics.js";

export interface ScheduledTask {
  name: string; schedule: string; runs: number; failures: number;
  lastRunAt: number | null; lastDurationMs: number | null; lastError: string | null;
  nextRunAt: number | null; running: boolean;
}
interface Internal extends ScheduledTask {
  fn: () => Promise<void> | void; timer: ReturnType<typeof setTimeout> | null;
  intervalMs: number | null; cron: CronExpr | null; jitterMs: number; noOverlap: boolean;
}

// --- minimal 5-field cron: minute hour day-of-month month day-of-week (0=Sun) ---
export interface CronExpr { minute: Set<number>; hour: Set<number>; dom: Set<number>; month: Set<number>; dow: Set<number>; }
function parseField(field: string, min: number, max: number): Set<number> {
  const out = new Set<number>();
  for (const part of field.split(",")) {
    const [range, stepStr] = part.split("/");
    const step = stepStr ? parseInt(stepStr, 10) : 1;
    if (!Number.isInteger(step) || step < 1) throw new Error(`bad cron step: ${field}`);
    let lo = min, hi = max;
    if (range !== "*") {
      const [a, b] = range.split("-");
      lo = parseInt(a, 10); hi = b !== undefined ? parseInt(b, 10) : lo;
    }
    if (!Number.isInteger(lo) || !Number.isInteger(hi) || lo < min || hi > max || lo > hi) throw new Error(`bad cron field: ${field}`);
    for (let v = lo; v <= hi; v += step) out.add(v);
  }
  return out;
}
export function parseCron(expr: string): CronExpr {
  const f = expr.trim().split(/\s+/);
  if (f.length !== 5) throw new Error(`cron needs 5 fields: ${expr}`);
  return { minute: parseField(f[0], 0, 59), hour: parseField(f[1], 0, 23), dom: parseField(f[2], 1, 31), month: parseField(f[3], 1, 12), dow: parseField(f[4], 0, 6) };
}
export function nextCronRun(cron: CronExpr, from = new Date()): Date {
  const d = new Date(from); d.setSeconds(0, 0); d.setMinutes(d.getMinutes() + 1);
  for (let i = 0; i < 366 * 24 * 60; i++) {
    if (cron.minute.has(d.getMinutes()) && cron.hour.has(d.getHours()) && cron.dom.has(d.getDate()) && cron.month.has(d.getMonth() + 1) && cron.dow.has(d.getDay())) return d;
    d.setMinutes(d.getMinutes() + 1);
  }
  throw new Error("no cron run within a year");
}

export interface ScheduleOptions { jitterMs?: number; noOverlap?: boolean; runImmediately?: boolean; }
export class NovaScheduler {
  private tasks = new Map<string, Internal>();
  private metrics: MetricsSink;
  constructor(opts: { metrics?: MetricsSink } = {}) { this.metrics = opts.metrics ?? noopMetrics; }

  every(name: string, intervalMs: number, fn: () => Promise<void> | void, opts: ScheduleOptions = {}): void {
    this.add(name, `every ${intervalMs}ms`, fn, intervalMs, null, opts);
  }
  cron(name: string, expr: string, fn: () => Promise<void> | void, opts: ScheduleOptions = {}): void {
    this.add(name, expr, fn, null, parseCron(expr), opts);
  }
  private add(name: string, schedule: string, fn: Internal["fn"], intervalMs: number | null, cron: CronExpr | null, opts: ScheduleOptions): void {
    if (this.tasks.has(name)) throw new Error(`scheduler task already exists: ${name}`);
    const t: Internal = {
      name, schedule, fn, intervalMs, cron, timer: null,
      jitterMs: opts.jitterMs ?? 0, noOverlap: opts.noOverlap ?? true,
      runs: 0, failures: 0, lastRunAt: null, lastDurationMs: null, lastError: null, nextRunAt: null, running: false,
    };
    this.tasks.set(name, t);
    if (opts.runImmediately) void this.execute(t).then(() => this.arm(t)); else this.arm(t);
  }
  private arm(t: Internal): void {
    const now = Date.now();
    const base = t.intervalMs !== null ? now + t.intervalMs : nextCronRun(t.cron!, new Date(now)).getTime();
    const jitter = t.jitterMs ? Math.floor(Math.random() * t.jitterMs) : 0;
    t.nextRunAt = base + jitter;
    t.timer = setTimeout(() => { void this.execute(t).then(() => { if (this.tasks.has(t.name)) this.arm(t); }); }, Math.max(0, t.nextRunAt - now));
    if (typeof t.timer === "object" && "unref" in t.timer) (t.timer as { unref(): void }).unref();
  }
  private async execute(t: Internal): Promise<void> {
    if (t.running && t.noOverlap) { this.metrics.counter("nova_scheduler_skipped_overlap_total", 1, { task: t.name }); return; }
    t.running = true; t.lastRunAt = Date.now(); const started = Date.now();
    try { await t.fn(); t.runs++; t.lastError = null; this.metrics.counter("nova_scheduler_runs_total", 1, { task: t.name }); }
    catch (err) { t.failures++; t.lastError = err instanceof Error ? err.message : String(err); this.metrics.counter("nova_scheduler_failures_total", 1, { task: t.name }); }
    finally { t.lastDurationMs = Date.now() - started; t.running = false; this.metrics.observe("nova_scheduler_task_ms", t.lastDurationMs, { task: t.name }); }
  }
  async runNow(name: string): Promise<void> {
    const t = this.tasks.get(name); if (!t) throw new Error(`unknown scheduler task: ${name}`);
    await this.execute(t);
  }
  remove(name: string): boolean {
    const t = this.tasks.get(name); if (!t) return false;
    if (t.timer) clearTimeout(t.timer);
    return this.tasks.delete(name);
  }
  stopAll(): void { for (const name of [...this.tasks.keys()]) this.remove(name); }
  list(): ScheduledTask[] {
    return [...this.tasks.values()].map(({ fn: _f, timer: _t, intervalMs: _i, cron: _c, jitterMs: _j, noOverlap: _n, ...rest }) => ({ ...rest }));
  }
}
