/** Token-bucket rate limiter per key (IP, tenant, API key, enrollment token…).
 *  Strictly bounded: the bucket map NEVER exceeds maxKeys (default 100k).
 *  Eviction can never reset a client's quota: when the map is full, only a
 *  bucket that has fully refilled by now may be evicted (recreating it later
 *  yields the same full bucket, so nothing is gained by evicting it). If no
 *  bucket is fully refilled, a NEW key is denied (fail-closed) instead of
 *  evicting a depleted bucket — a fresh-key flood therefore cannot flush a
 *  victim's spent quota back to full. Existing keys are never denied by the
 *  bound. Trade-off: under a sustained fresh-key flood, legitimate new keys
 *  are denied until some bucket fully refills; size maxKeys for the real
 *  key population. Same semantics in the native Rust/Go limiters. */
export declare class RateLimiter {
    private opts;
    private buckets;
    private readonly maxKeys;
    private blockedUntilMs;
    constructor(opts: {
        capacity: number;
        refillPerSecond: number;
        maxKeys?: number;
    });
    /** Returns true if allowed (consumes `cost` tokens). Invalid cost/config denies. */
    allow(key: string, cost?: number): boolean;
    /** Evict one fully-refilled bucket (least-recently-used first; Map order).
     *  Returns false when none is evictable — the caller then denies the new
     *  key rather than resetting anyone's quota. */
    private evictFullyRefilled;
    retryAfterMs(key: string, cost?: number): number;
    get size(): number;
}
export declare class ValidationError extends Error {
    field: string;
    constructor(field: string, message: string);
}
export declare const validate: {
    string(field: string, value: unknown, opts?: {
        min?: number;
        max?: number;
        pattern?: RegExp;
    }): string;
    int(field: string, value: unknown, opts?: {
        min?: number;
        max?: number;
    }): number;
    enum<T extends string>(field: string, value: unknown, allowed: readonly T[]): T;
    boolean(field: string, value: unknown): boolean;
};
/** Constant-time string comparison (tokens, signatures). Length mismatch = false. */
export declare function timingSafeEqual(a: string, b: string): boolean;
/** Redact obvious secrets from log lines / error messages before they leave the process. */
export declare function redactSecrets(text: string): string;
/** Wrapper so secrets don't leak via JSON.stringify / template strings / logs.
 *  Guidance: load from env or vault at runtime, never commit, never log reveal(). */
export declare class SecretValue {
    private value;
    constructor(value: string);
    reveal(): string;
    toString(): string;
    toJSON(): string;
    get isEmpty(): boolean;
}
