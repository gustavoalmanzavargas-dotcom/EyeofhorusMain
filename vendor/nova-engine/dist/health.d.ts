export type LogLevel = "debug" | "info" | "warn" | "error";
export interface Logger {
    log(level: LogLevel, msg: string, fields?: Record<string, unknown>): void;
}
export declare function jsonLogger(opts?: {
    app: string;
    minLevel?: LogLevel;
    sink?: (line: string) => void;
}): Logger;
export interface Span {
    end(fields?: Record<string, unknown>): void;
}
export interface Tracer {
    startSpan(name: string, fields?: Record<string, unknown>): Span;
}
/** Default tracer: measures duration, emits through the logger. Hosts can plug
 *  OpenTelemetry by implementing the same two-method interface. */
export declare function loggerTracer(logger: Logger): Tracer;
export declare const noopTracer: Tracer;
export type HealthStatus = "ok" | "degraded" | "down";
export interface HealthCheckResult {
    name: string;
    status: HealthStatus;
    detail?: string;
    durationMs: number;
    critical: boolean;
}
export interface HealthReport {
    status: HealthStatus;
    checks: HealthCheckResult[];
    checkedAt: string;
}
export declare class HealthRegistry {
    private checks;
    register(name: string, fn: () => Promise<string | void> | string | void, opts?: {
        critical?: boolean;
        timeoutMs?: number;
    }): void;
    report(): Promise<HealthReport>;
}
/** Graceful degradation: run primary, on failure return fallback and report it. */
export declare function withFallback<T>(primary: () => Promise<T>, fallback: T | (() => T), onDegrade?: (err: unknown) => void): Promise<{
    value: T;
    degraded: boolean;
}>;
