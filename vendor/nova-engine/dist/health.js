// Observability: structured logging (with secret redaction), tracing hooks,
// and an honest health registry. Health reports what checks actually returned —
// a failing dependency reports degraded/down, never a fake "ok".
import { redactSecrets } from "./security.js";
export function jsonLogger(opts = { app: "nova" }) {
    const order = ["debug", "info", "warn", "error"];
    const min = order.indexOf(opts.minLevel ?? "info");
    const sink = opts.sink ?? ((line) => process.stdout.write(line + "\n"));
    return {
        log(level, msg, fields) {
            if (order.indexOf(level) < min)
                return;
            sink(JSON.stringify({ ts: new Date().toISOString(), level, app: opts.app, msg: redactSecrets(msg), ...(fields ?? {}) }));
        },
    };
}
/** Default tracer: measures duration, emits through the logger. Hosts can plug
 *  OpenTelemetry by implementing the same two-method interface. */
export function loggerTracer(logger) {
    return {
        startSpan(name, fields) {
            const started = Date.now();
            return { end(endFields) { logger.log("debug", `span ${name}`, { ...fields, ...endFields, durationMs: Date.now() - started }); } };
        },
    };
}
export const noopTracer = { startSpan: () => ({ end() { } }) };
export class HealthRegistry {
    checks = new Map();
    register(name, fn, opts = {}) {
        this.checks.set(name, { fn, critical: opts.critical ?? true, timeoutMs: opts.timeoutMs ?? 5_000 });
    }
    async report() {
        const results = [];
        for (const [name, c] of this.checks) {
            const started = Date.now();
            try {
                const detail = await Promise.race([
                    Promise.resolve().then(c.fn),
                    new Promise((_, rej) => setTimeout(() => rej(new Error(`timeout after ${c.timeoutMs}ms`)), c.timeoutMs)),
                ]);
                results.push({ name, status: "ok", detail: detail || undefined, durationMs: Date.now() - started, critical: c.critical });
            }
            catch (err) {
                results.push({ name, status: c.critical ? "down" : "degraded", detail: redactSecrets(err instanceof Error ? err.message : String(err)), durationMs: Date.now() - started, critical: c.critical });
            }
        }
        const status = results.some(r => r.status === "down") ? "down" : results.some(r => r.status === "degraded") ? "degraded" : "ok";
        return { status, checks: results, checkedAt: new Date().toISOString() };
    }
}
/** Graceful degradation: run primary, on failure return fallback and report it. */
export async function withFallback(primary, fallback, onDegrade) {
    try {
        return { value: await primary(), degraded: false };
    }
    catch (err) {
        onDegrade?.(err);
        return { value: typeof fallback === "function" ? fallback() : fallback, degraded: true };
    }
}
