export interface MetricsSink {
    counter(name: string, delta?: number, labels?: Record<string, string>): void;
    gauge(name: string, value: number, labels?: Record<string, string>): void;
    observe(name: string, value: number, labels?: Record<string, string>): void;
}
export interface HistogramSnapshot {
    count: number;
    sum: number;
    min: number;
    max: number;
    mean: number;
    p50: number;
    p95: number;
    p99: number;
}
export declare class MetricsRegistry implements MetricsSink {
    private counters;
    private gauges;
    private histograms;
    private static key;
    counter(name: string, delta?: number, labels?: Record<string, string>): void;
    gauge(name: string, value: number, labels?: Record<string, string>): void;
    observe(name: string, value: number, labels?: Record<string, string>): void;
    snapshot(): {
        counters: Record<string, number>;
        gauges: Record<string, number>;
        histograms: Record<string, HistogramSnapshot>;
    };
    reset(): void;
}
export declare const noopMetrics: MetricsSink;
