// Phase 31: strictly bounded in-process bucket/cache maps.
//
// The shared Nova Engine RateLimiter (vendored v0.2.2) is fail-closed
// bounded, but the host's own fixed-window buckets were plain Maps:
// the per-credential API bucket is keyed by a fingerprint of the
// presented token, so rotating random tokens (or IPs, emails, feed
// keys) minted a new entry per request and grew memory until the
// window sweep -- a fresh-key flood was a memory DoS against the
// console. The alert dedupe index was never swept at all.
//
// Semantics mirror the shared engine: a map NEVER exceeds maxKeys.
// When full, only EXPIRED buckets may be evicted (recreating one
// yields the same fresh window, so nobody gains quota). If no bucket
// is expired, a NEW key is denied (fail-closed) instead of evicting
// a live bucket -- evicting a live bucket would reset that client's
// rate-limit quota or brute-force lockout, which is exactly what a
// flood would be trying to achieve. Existing keys are never denied
// by the bound. Trade-off, same as the shared engine: under a
// sustained fresh-key flood, legitimate new keys are denied until
// some bucket expires; size maxKeys for the real key population
// (RATE_LIMIT_MAX_KEYS, default 100000 like the shared limiter).
//
// BoundedCacheMap is for pure caches (dedupe index, render cache)
// where eviction loses nothing but a recompute/fallback scan, so it
// evicts oldest-first instead of denying.

export interface Bucket { count: number; resetAt: number }

export function maxKeysFromEnv(name: string, fallback: number): number {
  const n = parseInt(process.env[name] || '', 10);
  return Number.isFinite(n) && n >= 1 ? n : fallback;
}

export class BoundedBucketMap {
  private map = new Map<string, Bucket>();
  readonly maxKeys: number;
  private deniedNewKeys = 0;
  private evictedExpired = 0;

  constructor(maxKeys: number) {
    this.maxKeys = Math.max(1, Math.floor(maxKeys) || 1);
  }

  get size(): number { return this.map.size; }
  get(key: string): Bucket | undefined { return this.map.get(key); }
  delete(key: string): boolean { return this.map.delete(key); }

  /** Set a bucket. Returns false (fail-closed) when the map is full
   *  of unexpired buckets and this is a new key: the caller must
   *  deny the request rather than reset anyone's quota/lockout.
   *  Updating an existing key always succeeds. */
  trySet(key: string, bucket: Bucket, now = Date.now()): boolean {
    if (this.map.has(key) || this.map.size < this.maxKeys) {
      this.map.set(key, bucket);
      return true;
    }
    // Full: evict expired buckets only (oldest first; Map order).
    for (const [k, v] of this.map) {
      if (this.map.size < this.maxKeys) break;
      if (v.resetAt <= now) { this.map.delete(k); this.evictedExpired += 1; }
    }
    if (this.map.size < this.maxKeys) {
      this.map.set(key, bucket);
      return true;
    }
    this.deniedNewKeys += 1;
    return false;
  }

  /** Drop every expired bucket; returns how many were removed. */
  sweepExpired(now = Date.now()): number {
    let removed = 0;
    for (const [k, v] of this.map)
      if (v.resetAt <= now) { this.map.delete(k); removed += 1; }
    this.evictedExpired += removed;
    return removed;
  }

  metrics(): { size: number; maxKeys: number; deniedNewKeys: number; evictedExpired: number } {
    return { size: this.map.size, maxKeys: this.maxKeys,
      deniedNewKeys: this.deniedNewKeys, evictedExpired: this.evictedExpired };
  }
}

export class BoundedCacheMap<V> {
  private map = new Map<string, V>();
  readonly maxKeys: number;
  private evictions = 0;

  constructor(maxKeys: number) {
    this.maxKeys = Math.max(1, Math.floor(maxKeys) || 1);
  }

  get size(): number { return this.map.size; }
  get(key: string): V | undefined { return this.map.get(key); }
  delete(key: string): boolean { return this.map.delete(key); }
  clear(): void { this.map.clear(); }

  /** Insert/refresh; evicts oldest entries past the bound. Safe for
   *  caches whose miss path recomputes or falls back to a scan. */
  set(key: string, value: V): V {
    this.map.delete(key); // refresh insertion order (LRU-ish)
    this.map.set(key, value);
    while (this.map.size > this.maxKeys) {
      const oldest = this.map.keys().next().value as string;
      this.map.delete(oldest);
      this.evictions += 1;
    }
    return value;
  }

  metrics(): { size: number; maxKeys: number; evictions: number } {
    return { size: this.map.size, maxKeys: this.maxKeys, evictions: this.evictions };
  }
}
