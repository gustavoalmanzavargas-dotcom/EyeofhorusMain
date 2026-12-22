// TTL + LRU cache with single-flight loading and tag/prefix invalidation.
import { noopMetrics } from "./metrics.js";
export class NovaCache {
    map = new Map(); // insertion order = LRU order
    inflight = new Map();
    maxEntries;
    defaultTtlMs;
    metrics;
    name;
    hits = 0;
    misses = 0;
    evictions = 0;
    expirations = 0;
    constructor(opts = {}) {
        this.maxEntries = Math.max(1, opts.maxEntries ?? 10_000);
        this.defaultTtlMs = opts.defaultTtlMs ?? 60_000;
        this.metrics = opts.metrics ?? noopMetrics;
        this.name = opts.name ?? "default";
    }
    get(key) {
        const e = this.map.get(key);
        if (!e) {
            this.misses++;
            this.metrics.counter("nova_cache_miss_total", 1, { cache: this.name });
            return undefined;
        }
        if (Date.now() >= e.expiresAt) {
            this.map.delete(key);
            this.expirations++;
            this.misses++;
            return undefined;
        }
        this.map.delete(key);
        this.map.set(key, e); // refresh LRU position
        this.hits++;
        this.metrics.counter("nova_cache_hit_total", 1, { cache: this.name });
        return e.value;
    }
    set(key, value, ttlMs, tags) {
        if (this.map.has(key))
            this.map.delete(key);
        this.map.set(key, { value, expiresAt: Date.now() + (ttlMs ?? this.defaultTtlMs), tags: new Set(tags ?? []) });
        while (this.map.size > this.maxEntries) {
            const oldest = this.map.keys().next().value;
            this.map.delete(oldest);
            this.evictions++;
        }
    }
    /** Single-flight: concurrent misses for one key run the loader once. */
    async getOrLoad(key, loader, ttlMs, tags) {
        const hit = this.get(key);
        if (hit !== undefined)
            return hit;
        const pending = this.inflight.get(key);
        if (pending)
            return pending;
        const p = (async () => { const v = await loader(); this.set(key, v, ttlMs, tags); return v; })();
        this.inflight.set(key, p);
        try {
            return await p;
        }
        finally {
            this.inflight.delete(key);
        }
    }
    invalidate(key) { return this.map.delete(key); }
    invalidatePrefix(prefix) {
        let n = 0;
        for (const k of [...this.map.keys()])
            if (k.startsWith(prefix)) {
                this.map.delete(k);
                n++;
            }
        return n;
    }
    invalidateTag(tag) {
        let n = 0;
        for (const [k, e] of [...this.map])
            if (e.tags.has(tag)) {
                this.map.delete(k);
                n++;
            }
        return n;
    }
    clear() { this.map.clear(); }
    get size() { return this.map.size; }
    stats() {
        const total = this.hits + this.misses;
        return { size: this.map.size, hits: this.hits, misses: this.misses, hitRate: total ? this.hits / total : 0, evictions: this.evictions, expirations: this.expirations };
    }
}
