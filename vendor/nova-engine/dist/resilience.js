// Retry with exponential backoff + jitter, and a circuit breaker.
import { noopMetrics } from "./metrics.js";
const defaultSleep = (ms) => new Promise(r => setTimeout(r, ms));
export async function withRetry(fn, opts = {}) {
    const attempts = Math.max(1, opts.attempts ?? 3);
    const base = opts.baseDelayMs ?? 200, max = opts.maxDelayMs ?? 10_000;
    const sleep = opts.sleep ?? defaultSleep;
    let lastErr;
    for (let attempt = 1; attempt <= attempts; attempt++) {
        try {
            return await fn(attempt);
        }
        catch (err) {
            lastErr = err;
            if (attempt === attempts || (opts.shouldRetry && !opts.shouldRetry(err, attempt)))
                throw err;
            let delay = Math.min(max, base * 2 ** (attempt - 1));
            if (opts.jitter ?? true)
                delay = Math.floor(delay * (0.5 + Math.random() * 0.5));
            opts.onRetry?.(err, attempt, delay);
            await sleep(delay);
        }
    }
    throw lastErr;
}
export class CircuitOpenError extends Error {
    breaker;
    constructor(breaker) {
        super(`circuit open: ${breaker}`);
        this.breaker = breaker;
        this.name = "CircuitOpenError";
    }
}
export class CircuitBreaker {
    opts;
    state = "closed";
    consecutiveFailures = 0;
    openedAt = 0;
    halfOpenInFlight = false;
    threshold;
    resetMs;
    metrics;
    constructor(opts) {
        this.opts = opts;
        this.threshold = opts.failureThreshold ?? 5;
        this.resetMs = opts.resetTimeoutMs ?? 30_000;
        this.metrics = opts.metrics ?? noopMetrics;
    }
    async execute(fn) {
        if (this.state === "open") {
            if (Date.now() - this.openedAt >= this.resetMs) {
                this.state = "half-open";
                this.halfOpenInFlight = false;
            }
            else {
                this.metrics.counter("nova_breaker_rejected_total", 1, { breaker: this.opts.name });
                throw new CircuitOpenError(this.opts.name);
            }
        }
        if (this.state === "half-open") {
            if (this.halfOpenInFlight)
                throw new CircuitOpenError(this.opts.name);
            this.halfOpenInFlight = true;
        }
        try {
            const result = await fn();
            this.consecutiveFailures = 0;
            this.state = "closed";
            this.halfOpenInFlight = false;
            return result;
        }
        catch (err) {
            this.consecutiveFailures++;
            this.halfOpenInFlight = false;
            if (this.state === "half-open" || this.consecutiveFailures >= this.threshold) {
                this.state = "open";
                this.openedAt = Date.now();
                this.metrics.counter("nova_breaker_opened_total", 1, { breaker: this.opts.name });
            }
            throw err;
        }
    }
    snapshot() {
        return { name: this.opts.name, state: this.state, consecutiveFailures: this.consecutiveFailures };
    }
}
