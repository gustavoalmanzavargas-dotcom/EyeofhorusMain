// @cyverax/nova-engine — shared core for Cyverax Nova apps.
// EXCLUDED by Gustavo's direction: Nexus Workspace / NovaNexus has its own
// engine and must not integrate this package.
export const NOVA_ENGINE_VERSION = "0.2.2";
export { BoundedPipeline, QueueFullError, PipelineClosedError, type PipelineOptions, type PipelineStats, type BackpressurePolicy } from "./pipeline.js";
export { NovaCache, type CacheOptions } from "./cache.js";
export { NovaScheduler, parseCron, nextCronRun, type ScheduledTask, type ScheduleOptions, type CronExpr } from "./scheduler.js";
export { withRetry, CircuitBreaker, CircuitOpenError, type RetryOptions, type BreakerOptions, type BreakerState } from "./resilience.js";
export { MetricsRegistry, noopMetrics, type MetricsSink, type HistogramSnapshot } from "./metrics.js";
export { BaselineAnomaly, DispositionLearner, SeverityRouter, type SeverityDecision } from "./smart.js";
export { RateLimiter, validate, ValidationError, timingSafeEqual, redactSecrets, SecretValue } from "./security.js";
export { jsonLogger, loggerTracer, noopTracer, HealthRegistry, withFallback, type Logger, type LogLevel, type Tracer, type Span, type HealthStatus, type HealthReport, type HealthCheckResult } from "./health.js";
export { verifyManifestSignature, canonicalManifestBytes, sha256Hex, verifyArtifactHash, compareVersions, inRollout, decideUpdate, type UpdateManifest, type UpdateDecision } from "./updates.js";
export { DeviceCapGuard, verifyIntegrity, type LicenseState, type LicenseProvider, type IntegrityManifest } from "./licensing.js";
export { resolvePublicOrigin, clientIp, sessionCookieOptions, serializeCookie, safeRedirectPath, absoluteUrl, websocketUrl, isAllowedOrigin, type ProxyConfig, type RequestLike, type PublicOrigin, type CookieOptions } from "./network.js";
