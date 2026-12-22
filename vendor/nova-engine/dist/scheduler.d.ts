import { type MetricsSink } from "./metrics.js";
export interface ScheduledTask {
    name: string;
    schedule: string;
    runs: number;
    failures: number;
    lastRunAt: number | null;
    lastDurationMs: number | null;
    lastError: string | null;
    nextRunAt: number | null;
    running: boolean;
}
export interface CronExpr {
    minute: Set<number>;
    hour: Set<number>;
    dom: Set<number>;
    month: Set<number>;
    dow: Set<number>;
}
export declare function parseCron(expr: string): CronExpr;
export declare function nextCronRun(cron: CronExpr, from?: Date): Date;
export interface ScheduleOptions {
    jitterMs?: number;
    noOverlap?: boolean;
    runImmediately?: boolean;
}
export declare class NovaScheduler {
    private tasks;
    private metrics;
    constructor(opts?: {
        metrics?: MetricsSink;
    });
    every(name: string, intervalMs: number, fn: () => Promise<void> | void, opts?: ScheduleOptions): void;
    cron(name: string, expr: string, fn: () => Promise<void> | void, opts?: ScheduleOptions): void;
    private add;
    private arm;
    private execute;
    runNow(name: string): Promise<void>;
    remove(name: string): boolean;
    stopAll(): void;
    list(): ScheduledTask[];
}
