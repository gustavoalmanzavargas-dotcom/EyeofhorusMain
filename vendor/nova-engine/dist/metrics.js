export class MetricsRegistry {
    counters = new Map();
    gauges = new Map();
    histograms = new Map();
    static key(name, labels) {
        if (!labels || !Object.keys(labels).length)
            return name;
        return name + "{" + Object.keys(labels).sort().map(k => `${k}=${labels[k]}`).join(",") + "}";
    }
    counter(name, delta = 1, labels) {
        const k = MetricsRegistry.key(name, labels);
        this.counters.set(k, (this.counters.get(k) ?? 0) + delta);
    }
    gauge(name, value, labels) {
        this.gauges.set(MetricsRegistry.key(name, labels), value);
    }
    observe(name, value, labels) {
        const k = MetricsRegistry.key(name, labels);
        let a = this.histograms.get(k);
        if (!a) {
            a = [];
            this.histograms.set(k, a);
        }
        a.push(value);
        if (a.length > 4096)
            a.splice(0, a.length - 4096); // bounded memory
    }
    snapshot() {
        const histograms = {};
        for (const [k, v] of this.histograms) {
            const s = [...v].sort((a, b) => a - b);
            const pct = (p) => s[Math.min(s.length - 1, Math.floor(p * s.length))] ?? 0;
            const sum = s.reduce((a, b) => a + b, 0);
            histograms[k] = { count: s.length, sum, min: s[0] ?? 0, max: s[s.length - 1] ?? 0, mean: s.length ? sum / s.length : 0, p50: pct(0.5), p95: pct(0.95), p99: pct(0.99) };
        }
        return { counters: Object.fromEntries(this.counters), gauges: Object.fromEntries(this.gauges), histograms };
    }
    reset() { this.counters.clear(); this.gauges.clear(); this.histograms.clear(); }
}
export const noopMetrics = { counter() { }, gauge() { }, observe() { } };
