// Observability: structured logging (with secret redaction), tracing hooks,
// and an honest health registry. Health reports what checks actually returned —
// a failing dependency reports degraded/down, never a fake "ok".
import { redactSecrets } from "./security.js";

export type LogLevel = "debug" | "info" | "warn" | "error";
export interface Logger { log(level: LogLevel, msg: string, fields?: Record<string, unknown>): void; }
export function jsonLogger(opts: { app: string; minLevel?: LogLevel; sink?: (line: string) => void } = { app: "nova" }): Logger {
  const order: LogLevel[] = ["debug", "info", "warn", "error"];
  const min = order.indexOf(opts.minLevel ?? "info");
  const sink = opts.sink ?? ((line: string) => process.stdout.write(line + "\n"));
  return {
    log(level, msg, fields) {
      if (order.indexOf(level) < min) return;
      sink(JSON.stringify({ ts: new Date().toISOString(), level, app: opts.app, msg: redactSecrets(msg), ...(fields ?? {}) }));
    },
  };
}

export interface Span { end(fields?: Record<string, unknown>): void; }
export interface Tracer { startSpan(name: string, fields?: Record<string, unknown>): Span; }
/** Default tracer: measures duration, emits through the logger. Hosts can plug
 *  OpenTelemetry by implementing the same two-method interface. */
export function loggerTracer(logger: Logger): Tracer {
  return {
    startSpan(name, fields) {
      const started = Date.now();
      return { end(endFields) { logger.log("debug", `span ${name}`, { ...fields, ...endFields, durationMs: Date.now() - started }); } };
    },
  };
}
export const noopTracer: Tracer = { startSpan: () => ({ end() {} }) };

export type HealthStatus = "ok" | "degraded" | "down";
export interface HealthCheckResult { name: string; status: HealthStatus; detail?: string; durationMs: number; critical: boolean; }
export interface HealthReport { status: HealthStatus; checks: HealthCheckResult[]; checkedAt: string; }
export class HealthRegistry {
  private checks = new Map<string, { fn: () => Promise<string | void> | string | void; critical: boolean; timeoutMs: number }>();
  register(name: string, fn: () => Promise<string | void> | string | void, opts: { critical?: boolean; timeoutMs?: number } = {}): void {
    this.checks.set(name, { fn, critical: opts.critical ?? true, timeoutMs: opts.timeoutMs ?? 5_000 });
  }
  async report(): Promise<HealthReport> {
    const results: HealthCheckResult[] = [];
    for (const [name, c] of this.checks) {
      const started = Date.now();
      try {
        const detail = await Promise.race([
          Promise.resolve().then(c.fn),
          new Promise<never>((_, rej) => setTimeout(() => rej(new Error(`timeout after ${c.timeoutMs}ms`)), c.timeoutMs)),
        ]);
        results.push({ name, status: "ok", detail: detail || undefined, durationMs: Date.now() - started, critical: c.critical });
      } catch (err) {
        results.push({ name, status: c.critical ? "down" : "degraded", detail: redactSecrets(err instanceof Error ? err.message : String(err)), durationMs: Date.now() - started, critical: c.critical });
      }
    }
    const status: HealthStatus = results.some(r => r.status === "down") ? "down" : results.some(r => r.status === "degraded") ? "degraded" : "ok";
    return { status, checks: results, checkedAt: new Date().toISOString() };
  }
}

/** Graceful degradation: run primary, on failure return fallback and report it. */
export async function withFallback<T>(primary: () => Promise<T>, fallback: T | (() => T), onDegrade?: (err: unknown) => void): Promise<{ value: T; degraded: boolean }> {
  try { return { value: await primary(), degraded: false }; }
  catch (err) { onDegrade?.(err); return { value: typeof fallback === "function" ? (fallback as () => T)() : fallback, degraded: true }; }
}
