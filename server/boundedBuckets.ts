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
//
// Phase 44: finding an expired bucket to evict used to scan the
// whole map on every new key while full -- with the default
// 100,000-key bound, a fresh-key flood turned each denied request
// into an O(maxKeys) scan (CPU DoS on top of the memory bound).
// Now: an earliest-resetAt lower bound denies in O(1) while nothing
// can be expired yet, and when expiry is possible the eviction scan
// examines at most BUCKET_SCAN_BUDGET entries per trySet, resuming
// where the last scan stopped (rotating cursor), so per-request
// work is constant. A new key may be denied while expired buckets
// sit beyond this request's scan budget; the cursor advances on
// every attempt and the periodic sweepExpired() still reclaims
// everything, so the denial is transient and fail-closed -- a live
// bucket is still never evicted.

export interface Bucket { count: number; resetAt: number }

export function maxKeysFromEnv(name: string, fallback: number): number {
  const n = parseInt(process.env[name] || '', 10);
  return Number.isFinite(n) && n >= 1 ? n : fallback;
}

export const BUCKET_SCAN_BUDGET = 2048;

export class BoundedBucketMap {
  private map = new Map<string, Bucket>();
  readonly maxKeys: number;
  private deniedNewKeys = 0;
  private evictedExpired = 0;
  private scannedEntries = 0;
  // Lower bound on every bucket's resetAt (may be stale-low after a
  // delete/renewal, never knowingly stale-high for buckets set
  // through trySet; in-place resetAt mutation by a caller can make
  // it stale-high, which only delays eviction until the sweep --
  // fail-closed, never a live eviction).
  private earliestResetAt = Infinity;
  private scanCursor: Iterator<[string, Bucket]> | null = null;
  private scanMinSeen = Infinity;

  constructor(maxKeys: number) {
    this.maxKeys = Math.max(1, Math.floor(maxKeys) || 1);
  }

  get size(): number { return this.map.size; }
  get(key: string): Bucket | undefined { return this.map.get(key); }
  delete(key: string): boolean { return this.map.delete(key); }

  private insert(key: string, bucket: Bucket): true {
    this.map.set(key, bucket);
    if (bucket.resetAt < this.earliestResetAt)
      this.earliestResetAt = bucket.resetAt;
    return true;
  }

  /** Set a bucket. Returns false (fail-closed) when the map is full
   *  of unexpired buckets and this is a new key: the caller must
   *  deny the request rather than reset anyone's quota/lockout.
   *  Updating an existing key always succeeds. */
  trySet(key: string, bucket: Bucket, now = Date.now()): boolean {
    if (this.map.has(key) || this.map.size < this.maxKeys)
      return this.insert(key, bucket);
    // Full. Nothing can be expired before the earliest resetAt:
    // deny in O(1) instead of scanning the whole map per request.
    if (now < this.earliestResetAt) {
      this.deniedNewKeys += 1;
      return false;
    }
    // Expiry is possible: evict expired buckets only, examining at
    // most BUCKET_SCAN_BUDGET entries and resuming where the last
    // scan stopped so repeated attempts walk the whole map.
    if (!this.scanCursor) {
      this.scanCursor = this.map.entries();
      this.scanMinSeen = Infinity;
    }
    let budget = BUCKET_SCAN_BUDGET;
    while (budget-- > 0 && this.map.size >= this.maxKeys) {
      const next = this.scanCursor.next();
      if (next.done) {
        // Full cycle complete: earliestResetAt is exact again.
        this.scanCursor = null;
        this.earliestResetAt = this.scanMinSeen;
        break;
      }
      this.scannedEntries += 1;
      const [k, v] = next.value;
      if (v.resetAt <= now) {
        this.map.delete(k);
        this.evictedExpired += 1;
      } else if (v.resetAt < this.scanMinSeen) {
        this.scanMinSeen = v.resetAt;
      }
    }
    if (this.map.size < this.maxKeys) return this.insert(key, bucket);
    this.deniedNewKeys += 1;
    return false;
  }

  /** Drop every expired bucket; returns how many were removed. */
  sweepExpired(now = Date.now()): number {
    let removed = 0;
    let minSeen = Infinity;
    for (const [k, v] of this.map) {
      if (v.resetAt <= now) { this.map.delete(k); removed += 1; }
      else if (v.resetAt < minSeen) minSeen = v.resetAt;
    }
    this.evictedExpired += removed;
    this.earliestResetAt = minSeen;
    this.scanCursor = null;
    this.scanMinSeen = Infinity;
    return removed;
  }

  metrics(): {
    size: number; maxKeys: number; deniedNewKeys: number;
    evictedExpired: number; scannedEntries: number;
  } {
    return { size: this.map.size, maxKeys: this.maxKeys,
      deniedNewKeys: this.deniedNewKeys,
      evictedExpired: this.evictedExpired,
      scannedEntries: this.scannedEntries };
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
