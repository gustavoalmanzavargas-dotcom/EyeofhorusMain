// TTL + LRU cache with single-flight loading and tag/prefix invalidation.
import { noopMetrics, type MetricsSink } from "./metrics.js";

export interface CacheOptions { name?: string; maxEntries?: number; defaultTtlMs?: number; metrics?: MetricsSink; }
interface Entry<V> { value: V; expiresAt: number; tags: Set<string>; }

export class NovaCache<V> {
  private map = new Map<string, Entry<V>>(); // insertion order = LRU order
  private inflight = new Map<string, Promise<V>>();
  private readonly maxEntries: number; private readonly defaultTtlMs: number;
  private readonly metrics: MetricsSink; private readonly name: string;
  hits = 0; misses = 0; evictions = 0; expirations = 0;
  constructor(opts: CacheOptions = {}) {
    this.maxEntries = Math.max(1, opts.maxEntries ?? 10_000);
    this.defaultTtlMs = opts.defaultTtlMs ?? 60_000;
    this.metrics = opts.metrics ?? noopMetrics;
    this.name = opts.name ?? "default";
  }
  get(key: string): V | undefined {
    const e = this.map.get(key);
    if (!e) { this.misses++; this.metrics.counter("nova_cache_miss_total", 1, { cache: this.name }); return undefined; }
    if (Date.now() >= e.expiresAt) { this.map.delete(key); this.expirations++; this.misses++; return undefined; }
    this.map.delete(key); this.map.set(key, e); // refresh LRU position
    this.hits++; this.metrics.counter("nova_cache_hit_total", 1, { cache: this.name });
    return e.value;
  }
  set(key: string, value: V, ttlMs?: number, tags?: string[]): void {
    if (this.map.has(key)) this.map.delete(key);
    this.map.set(key, { value, expiresAt: Date.now() + (ttlMs ?? this.defaultTtlMs), tags: new Set(tags ?? []) });
    while (this.map.size > this.maxEntries) {
      const oldest = this.map.keys().next().value as string;
      this.map.delete(oldest); this.evictions++;
    }
  }
  /** Single-flight: concurrent misses for one key run the loader once. */
  async getOrLoad(key: string, loader: () => Promise<V>, ttlMs?: number, tags?: string[]): Promise<V> {
    const hit = this.get(key); if (hit !== undefined) return hit;
    const pending = this.inflight.get(key); if (pending) return pending;
    const p = (async () => { const v = await loader(); this.set(key, v, ttlMs, tags); return v; })();
    this.inflight.set(key, p);
    try { return await p; } finally { this.inflight.delete(key); }
  }
  invalidate(key: string): boolean { return this.map.delete(key); }
  invalidatePrefix(prefix: string): number {
    let n = 0; for (const k of [...this.map.keys()]) if (k.startsWith(prefix)) { this.map.delete(k); n++; } return n;
  }
  invalidateTag(tag: string): number {
    let n = 0; for (const [k, e] of [...this.map]) if (e.tags.has(tag)) { this.map.delete(k); n++; } return n;
  }
  clear(): void { this.map.clear(); }
  get size(): number { return this.map.size; }
  stats(): { size: number; hits: number; misses: number; hitRate: number; evictions: number; expirations: number } {
    const total = this.hits + this.misses;
    return { size: this.map.size, hits: this.hits, misses: this.misses, hitRate: total ? this.hits / total : 0, evictions: this.evictions, expirations: this.expirations };
  }
}
