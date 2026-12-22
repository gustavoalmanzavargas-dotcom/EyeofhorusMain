// @cyverax/nova-engine — shared core for Cyverax Nova apps.
// EXCLUDED by Gustavo's direction: Nexus Workspace / NovaNexus has its own
// engine and must not integrate this package.
export const NOVA_ENGINE_VERSION = "0.1.0";
export { BoundedPipeline, QueueFullError, PipelineClosedError } from "./pipeline.js";
export { NovaCache } from "./cache.js";
export { NovaScheduler, parseCron, nextCronRun } from "./scheduler.js";
export { withRetry, CircuitBreaker, CircuitOpenError } from "./resilience.js";
export { MetricsRegistry, noopMetrics } from "./metrics.js";
export { BaselineAnomaly, DispositionLearner, SeverityRouter } from "./smart.js";
export { RateLimiter, validate, ValidationError, timingSafeEqual, redactSecrets, SecretValue } from "./security.js";
export { jsonLogger, loggerTracer, noopTracer, HealthRegistry, withFallback } from "./health.js";
export { verifyManifestSignature, canonicalManifestBytes, sha256Hex, verifyArtifactHash, compareVersions, inRollout, decideUpdate } from "./updates.js";
export { DeviceCapGuard, verifyIntegrity } from "./licensing.js";
export { resolvePublicOrigin, clientIp, sessionCookieOptions, serializeCookie, safeRedirectPath, absoluteUrl, websocketUrl, isAllowedOrigin } from "./network.js";
