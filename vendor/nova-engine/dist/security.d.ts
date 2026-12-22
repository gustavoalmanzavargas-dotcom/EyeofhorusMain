/** Token-bucket rate limiter per key (IP, tenant, API key, enrollment token…). */
export declare class RateLimiter {
    private opts;
    private buckets;
    constructor(opts: {
        capacity: number;
        refillPerSecond: number;
        maxKeys?: number;
    });
    /** Returns true if allowed (consumes one token). */
    allow(key: string, cost?: number): boolean;
    retryAfterMs(key: string, cost?: number): number;
    private prune;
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
