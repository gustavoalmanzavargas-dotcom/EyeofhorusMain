// Nova Engine — metrics / telemetry hooks. Zero dependencies.
export interface MetricsSink {
  counter(name: string, delta?: number, labels?: Record<string, string>): void;
  gauge(name: string, value: number, labels?: Record<string, string>): void;
  observe(name: string, value: number, labels?: Record<string, string>): void;
}
export interface HistogramSnapshot { count: number; sum: number; min: number; max: number; mean: number; p50: number; p95: number; p99: number; }
export class MetricsRegistry implements MetricsSink {
  private counters = new Map<string, number>();
  private gauges = new Map<string, number>();
  private histograms = new Map<string, number[]>();
  private static key(name: string, labels?: Record<string, string>): string {
    if (!labels || !Object.keys(labels).length) return name;
    return name + "{" + Object.keys(labels).sort().map(k => `${k}=${labels[k]}`).join(",") + "}";
  }
  counter(name: string, delta = 1, labels?: Record<string, string>): void {
    const k = MetricsRegistry.key(name, labels);
    this.counters.set(k, (this.counters.get(k) ?? 0) + delta);
  }
  gauge(name: string, value: number, labels?: Record<string, string>): void {
    this.gauges.set(MetricsRegistry.key(name, labels), value);
  }
  observe(name: string, value: number, labels?: Record<string, string>): void {
    const k = MetricsRegistry.key(name, labels);
    let a = this.histograms.get(k); if (!a) { a = []; this.histograms.set(k, a); }
    a.push(value); if (a.length > 4096) a.splice(0, a.length - 4096); // bounded memory
  }
  snapshot(): { counters: Record<string, number>; gauges: Record<string, number>; histograms: Record<string, HistogramSnapshot> } {
    const histograms: Record<string, HistogramSnapshot> = {};
    for (const [k, v] of this.histograms) {
      const s = [...v].sort((a, b) => a - b);
      const pct = (p: number) => s[Math.min(s.length - 1, Math.floor(p * s.length))] ?? 0;
      const sum = s.reduce((a, b) => a + b, 0);
      histograms[k] = { count: s.length, sum, min: s[0] ?? 0, max: s[s.length - 1] ?? 0, mean: s.length ? sum / s.length : 0, p50: pct(0.5), p95: pct(0.95), p99: pct(0.99) };
    }
    return { counters: Object.fromEntries(this.counters), gauges: Object.fromEntries(this.gauges), histograms };
  }
  reset(): void { this.counters.clear(); this.gauges.clear(); this.histograms.clear(); }
}
export const noopMetrics: MetricsSink = { counter() {}, gauge() {}, observe() {} };
