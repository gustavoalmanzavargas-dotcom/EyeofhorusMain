// Security primitives: per-key rate limiting, input validation, secret handling.
// Host apps keep their own auth/RBAC; the engine provides the reusable guards.
import { timingSafeEqual as cryptoTimingSafeEqual } from "node:crypto";

/** Token-bucket rate limiter per key (IP, tenant, API key, enrollment token…). */
export class RateLimiter {
  private buckets = new Map<string, { tokens: number; updatedAt: number }>();
  constructor(private opts: { capacity: number; refillPerSecond: number; maxKeys?: number }) {}
  /** Returns true if allowed (consumes one token). */
  allow(key: string, cost = 1): boolean {
    const now = Date.now();
    let b = this.buckets.get(key);
    if (!b) {
      if (this.buckets.size >= (this.opts.maxKeys ?? 100_000)) this.prune(now);
      b = { tokens: this.opts.capacity, updatedAt: now };
      this.buckets.set(key, b);
    }
    const elapsed = (now - b.updatedAt) / 1000;
    b.tokens = Math.min(this.opts.capacity, b.tokens + elapsed * this.opts.refillPerSecond);
    b.updatedAt = now;
    if (b.tokens >= cost) { b.tokens -= cost; return true; }
    return false;
  }
  retryAfterMs(key: string, cost = 1): number {
    const b = this.buckets.get(key); if (!b) return 0;
    const deficit = cost - b.tokens;
    return deficit <= 0 ? 0 : Math.ceil((deficit / this.opts.refillPerSecond) * 1000);
  }
  private prune(now: number): void {
    for (const [k, b] of this.buckets) if (now - b.updatedAt > 3_600_000) this.buckets.delete(k);
  }
  get size(): number { return this.buckets.size; }
}

export class ValidationError extends Error { constructor(public field: string, message: string) { super(`${field}: ${message}`); this.name = "ValidationError"; } }
export const validate = {
  string(field: string, value: unknown, opts: { min?: number; max?: number; pattern?: RegExp } = {}): string {
    if (typeof value !== "string") throw new ValidationError(field, "must be a string");
    if (opts.min !== undefined && value.length < opts.min) throw new ValidationError(field, `min length ${opts.min}`);
    if (opts.max !== undefined && value.length > (opts.max ?? 10_000)) throw new ValidationError(field, `max length ${opts.max}`);
    if (value.length > (opts.max ?? 10_000)) throw new ValidationError(field, `max length ${opts.max ?? 10_000}`);
    if (opts.pattern && !opts.pattern.test(value)) throw new ValidationError(field, "format invalid");
    return value;
  },
  int(field: string, value: unknown, opts: { min?: number; max?: number } = {}): number {
    const n = typeof value === "number" ? value : Number(value);
    if (!Number.isInteger(n)) throw new ValidationError(field, "must be an integer");
    if (opts.min !== undefined && n < opts.min) throw new ValidationError(field, `min ${opts.min}`);
    if (opts.max !== undefined && n > opts.max) throw new ValidationError(field, `max ${opts.max}`);
    return n;
  },
  enum<T extends string>(field: string, value: unknown, allowed: readonly T[]): T {
    if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) throw new ValidationError(field, `must be one of ${allowed.join(", ")}`);
    return value as T;
  },
  boolean(field: string, value: unknown): boolean {
    if (typeof value !== "boolean") throw new ValidationError(field, "must be a boolean");
    return value;
  },
};

/** Constant-time string comparison (tokens, signatures). Length mismatch = false. */
export function timingSafeEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a), bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return cryptoTimingSafeEqual(ba, bb);
}

const SECRET_PATTERNS: RegExp[] = [
  /\bBearer\s+[A-Za-z0-9._~+/=-]+/g,
  /\b(password|passwd|secret|token|api[_-]?key|authorization|cookie)\b\s*[:=]\s*\S+/gi,
  /\b(sk|pk|ghp|github_pat|xox[baprs])[-_][A-Za-z0-9_-]{8,}\b/g,
];
/** Redact obvious secrets from log lines / error messages before they leave the process. */
export function redactSecrets(text: string): string {
  let out = text;
  for (const re of SECRET_PATTERNS) out = out.replace(re, m => /[:=]/.test(m) ? m.split(/[:=]/)[0] + "=[REDACTED]" : "[REDACTED]");
  return out;
}

/** Wrapper so secrets don't leak via JSON.stringify / template strings / logs.
 *  Guidance: load from env or vault at runtime, never commit, never log reveal(). */
export class SecretValue {
  constructor(private value: string) {}
  reveal(): string { return this.value; }
  toString(): string { return "[REDACTED]"; }
  toJSON(): string { return "[REDACTED]"; }
  get isEmpty(): boolean { return this.value.length === 0; }
}
