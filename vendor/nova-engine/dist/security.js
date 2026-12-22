// Security primitives: per-key rate limiting, input validation, secret handling.
// Host apps keep their own auth/RBAC; the engine provides the reusable guards.
import { timingSafeEqual as cryptoTimingSafeEqual } from "node:crypto";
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
export class RateLimiter {
    opts;
    buckets = new Map();
    maxKeys;
    // Earliest time any bucket could become fully refilled, cached after a
    // full-map scan found none evictable, so a fresh-key flood is denied in
    // O(1) instead of rescanning the whole map per key. Existing-key spends
    // only push real refill times later, so this stays a safe lower bound.
    blockedUntilMs = 0;
    constructor(opts) {
        this.opts = opts;
        // Non-finite maxKeys must not unbound the map (size >= NaN is false).
        this.maxKeys = Number.isFinite(opts.maxKeys) ? Math.max(1, Math.floor(opts.maxKeys)) : 100_000;
    }
    /** Returns true if allowed (consumes `cost` tokens). Invalid cost/config denies. */
    allow(key, cost = 1) {
        if (!Number.isFinite(cost) || cost <= 0 || !Number.isFinite(this.opts.capacity) || this.opts.capacity <= 0
            || !Number.isFinite(this.opts.refillPerSecond) || this.opts.refillPerSecond < 0)
            return false;
        const now = Date.now();
        let b = this.buckets.get(key);
        if (b) {
            this.buckets.delete(key);
            this.buckets.set(key, b);
        } // refresh LRU position
        else {
            if (this.buckets.size >= this.maxKeys && !this.evictFullyRefilled(now))
                return false; // fail-closed
            b = { tokens: this.opts.capacity, updatedAt: now };
            this.buckets.set(key, b);
        }
        const elapsed = Math.max(0, (now - b.updatedAt) / 1000);
        b.tokens = Math.min(this.opts.capacity, b.tokens + elapsed * this.opts.refillPerSecond);
        b.updatedAt = now;
        if (b.tokens >= cost) {
            b.tokens -= cost;
            return true;
        }
        return false;
    }
    /** Evict one fully-refilled bucket (least-recently-used first; Map order).
     *  Returns false when none is evictable — the caller then denies the new
     *  key rather than resetting anyone's quota. */
    evictFullyRefilled(now) {
        if (now < this.blockedUntilMs)
            return false;
        const { capacity, refillPerSecond } = this.opts;
        let earliest = Infinity;
        for (const [k, b] of this.buckets) {
            const refilled = b.tokens + Math.max(0, (now - b.updatedAt) / 1000) * refillPerSecond;
            if (refilled >= capacity - 1e-9) {
                this.buckets.delete(k);
                this.blockedUntilMs = 0;
                return true;
            }
            if (refillPerSecond > 0)
                earliest = Math.min(earliest, b.updatedAt + ((capacity - b.tokens) / refillPerSecond) * 1000);
        }
        this.blockedUntilMs = earliest; // Infinity when refill is 0: nothing ever refills
        return false;
    }
    retryAfterMs(key, cost = 1) {
        const b = this.buckets.get(key);
        if (!b)
            return 0;
        const deficit = cost - b.tokens;
        return deficit <= 0 ? 0 : Math.ceil((deficit / this.opts.refillPerSecond) * 1000);
    }
    get size() { return this.buckets.size; }
}
export class ValidationError extends Error {
    field;
    constructor(field, message) {
        super(`${field}: ${message}`);
        this.field = field;
        this.name = "ValidationError";
    }
}
export const validate = {
    string(field, value, opts = {}) {
        if (typeof value !== "string")
            throw new ValidationError(field, "must be a string");
        if (opts.min !== undefined && value.length < opts.min)
            throw new ValidationError(field, `min length ${opts.min}`);
        if (opts.max !== undefined && value.length > (opts.max ?? 10_000))
            throw new ValidationError(field, `max length ${opts.max}`);
        if (value.length > (opts.max ?? 10_000))
            throw new ValidationError(field, `max length ${opts.max ?? 10_000}`);
        if (opts.pattern && !opts.pattern.test(value))
            throw new ValidationError(field, "format invalid");
        return value;
    },
    int(field, value, opts = {}) {
        const n = typeof value === "number" ? value : Number(value);
        if (!Number.isInteger(n))
            throw new ValidationError(field, "must be an integer");
        if (opts.min !== undefined && n < opts.min)
            throw new ValidationError(field, `min ${opts.min}`);
        if (opts.max !== undefined && n > opts.max)
            throw new ValidationError(field, `max ${opts.max}`);
        return n;
    },
    enum(field, value, allowed) {
        if (typeof value !== "string" || !allowed.includes(value))
            throw new ValidationError(field, `must be one of ${allowed.join(", ")}`);
        return value;
    },
    boolean(field, value) {
        if (typeof value !== "boolean")
            throw new ValidationError(field, "must be a boolean");
        return value;
    },
};
/** Constant-time string comparison (tokens, signatures). Length mismatch = false. */
export function timingSafeEqual(a, b) {
    const ba = Buffer.from(a), bb = Buffer.from(b);
    if (ba.length !== bb.length)
        return false;
    return cryptoTimingSafeEqual(ba, bb);
}
const SECRET_PATTERNS = [
    /\bBearer\s+[A-Za-z0-9._~+/=-]+/g,
    /\b(password|passwd|secret|token|api[_-]?key|authorization|cookie)\b\s*[:=]\s*\S+/gi,
    /\b(sk|pk|ghp|github_pat|xox[baprs])[-_][A-Za-z0-9_-]{8,}\b/g,
];
/** Redact obvious secrets from log lines / error messages before they leave the process. */
export function redactSecrets(text) {
    let out = text;
    for (const re of SECRET_PATTERNS)
        out = out.replace(re, m => /[:=]/.test(m) ? m.split(/[:=]/)[0] + "=[REDACTED]" : "[REDACTED]");
    return out;
}
/** Wrapper so secrets don't leak via JSON.stringify / template strings / logs.
 *  Guidance: load from env or vault at runtime, never commit, never log reveal(). */
export class SecretValue {
    value;
    constructor(value) {
        this.value = value;
    }
    reveal() { return this.value; }
    toString() { return "[REDACTED]"; }
    toJSON() { return "[REDACTED]"; }
    get isEmpty() { return this.value.length === 0; }
}
