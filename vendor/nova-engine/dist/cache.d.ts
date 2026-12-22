import { type MetricsSink } from "./metrics.js";
export interface CacheOptions {
    name?: string;
    maxEntries?: number;
    defaultTtlMs?: number;
    metrics?: MetricsSink;
}
export declare class NovaCache<V> {
    private map;
    private inflight;
    private readonly maxEntries;
    private readonly defaultTtlMs;
    private readonly metrics;
    private readonly name;
    hits: number;
    misses: number;
    evictions: number;
    expirations: number;
    constructor(opts?: CacheOptions);
    get(key: string): V | undefined;
    set(key: string, value: V, ttlMs?: number, tags?: string[]): void;
    /** Single-flight: concurrent misses for one key run the loader once. */
    getOrLoad(key: string, loader: () => Promise<V>, ttlMs?: number, tags?: string[]): Promise<V>;
    invalidate(key: string): boolean;
    invalidatePrefix(prefix: string): number;
    invalidateTag(tag: string): number;
    clear(): void;
    get size(): number;
    stats(): {
        size: number;
        hits: number;
        misses: number;
        hitRate: number;
        evictions: number;
        expirations: number;
    };
}
