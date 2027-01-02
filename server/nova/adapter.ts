// Nova Engine adapter contract (phase 26).
//
// Gustavo direction 2026-12-21: ONE unified "Nova Engine" for all his
// apps and future apps -- except Nexus Workspace/NovaNexus, which
// keeps its own engine and is not touched. The shared engine lives in
// its own repo/package, versioned; Cyverax Horus Shield and NexusRMM integrate
// first (with benchmarks), then LightNas, ReForge, NovaCloud, CRM,
// MDM, Horus Support, etc.
//
// Phase 27 vendor-pins the shared package (see below); Horus still carries
// part of the core in
// server/nova/engine.ts behind THIS adapter surface. The surface is
// deliberately the exact extractable contract: when the shared
// package lands, Horus swaps the implementation behind these types
// (pinned by exact version, see NOVA_ENGINE_PIN) with no call-site
// changes and no divergent duplicate core long-term.
//
// Version pinning plan:
//   - Shared package publishes semver releases (nova-engine@x.y.z)
//     with a changelog; breaking changes bump major.
//   - Each app pins an EXACT version (no ^/~ ranges) in its lockfile
//     and records it in NOVA_ENGINE_PIN below / its own equivalent,
//     so a benchmarked build is reproducible byte-for-byte.
//   - Upgrades are deliberate: bump pin -> run the app's Nova bench
//     (scripts/nova-bench.mjs here) before/after on the same host ->
//     ship only with the numbers in the release notes.
//   - The adapter interface version (NOVA_ADAPTER_VERSION) bumps only
//     when this contract changes; apps may lag engine patch releases
//     but must not fork the core.

export const NOVA_ADAPTER_VERSION = 1;
/** Exact shared-engine version this build targets. 'in-tree' until
 *  the shared package publishes its first release; then an exact
 *  semver pin (e.g. '1.0.0'), never a range. */
export const NOVA_ENGINE_PIN = '0.2.2';
/** Exact NovaEngine commit vendored under vendor/nova-engine/ (no
 *  tag/release exists upstream; vendor-pin, see vendor/nova-engine/PIN.json). */
export const NOVA_ENGINE_COMMIT = '7744e91769f89e737a8f464dd4a1e41ad4711fa9';
export const NOVA_ENGINE_SOURCE = 'vendor-pin @cyverax/nova-engine@0.2.2 (Ceyeberkepp/NovaEngine@7744e91)';

// Shared-engine primitives (phase 27): the vendored Nova Engine is the
// source for these; host hot paths keep the in-tree core where its
// semantics (coalescing, queue timeouts) go beyond the shared v0.2.2
// surface. New engine work lands in NovaEngine first, then re-pins here.
export {
  NOVA_ENGINE_VERSION as SHARED_NOVA_ENGINE_VERSION,
  SeverityRouter,
  BoundedPipeline as SharedBoundedPipeline,
  QueueFullError as SharedQueueFullError,
  RateLimiter as SharedRateLimiter,
  NovaCache as SharedNovaCache,
  HealthRegistry as SharedHealthRegistry,
  MetricsRegistry as SharedMetricsRegistry,
  type SeverityDecision,
} from '../../vendor/nova-engine/dist/index.js';
// Phase 30: neural batch paths run on the shared BoundedPipeline
// through this host wrapper (result/timeout/cancel semantics).
export { sharedPipeline, sharedPipelineMetrics, SharedPipeline,
  SharedPipelineFullError, SharedPipelineTimeoutError } from './sharedPipeline';
import { SeverityRouter as SharedSeverityRouter } from '../../vendor/nova-engine/dist/index.js';
/** Gustavo severity rule via the shared engine: AI 1-6, human 7+. */
export const sharedSeverityRouter = new SharedSeverityRouter({ aiMaxSeverity: 6, minConfidence: 0.6 });

export interface NovaQueueLike {
  submit<T>(fn: () => Promise<T> | T, opts?: { priority?: 'high' | 'normal' }): Promise<T>;
  metrics(): any;
}
export interface NovaCacheLike<V> {
  get(key: string): V | undefined;
  set(key: string, value: V, opts?: { ttlMs?: number; tags?: string[] }): V;
  getOrCompute(key: string, compute: () => V, opts?: { ttlMs?: number; tags?: string[] }): V;
  invalidateTag(tag: string): number;
  metrics(): any;
}
export interface NovaSchedulerLike {
  register(name: string, intervalMs: number, fn: () => Promise<void> | void,
           opts?: { initialDelayMs?: number }): void;
  metrics(): any;
}
export interface NovaEngineLike {
  queue(opts: { name: string; concurrency: number; maxQueue: number; queueTimeoutMs: number }): NovaQueueLike;
  cache<V>(opts: { name: string; maxEntries: number; defaultTtlMs: number }): NovaCacheLike<V>;
  scheduler(): NovaSchedulerLike;
  metrics(): any;
}

// --- Host-owned hooks (expanded scope 2026-12-21) ---------------------------
// The unified engine is faster/smoother/better/SECURE + resilient,
// observable, updatable, with licensing/protection hooks. Enforcement
// stays with the host app (it owns its license, update channel, auth
// and data); the engine defines the hook shapes so every app wires
// them the same way and the shared package can later provide the
// common machinery (signed-license verification, update check with
// signature verification, rate-limit/lockout primitives) behind them.
export interface NovaLicensingHooks {
  /** Current entitlement, host-enforced (signed-license limit; Horus has no unlicensed cap). */
  entitlement(): { licensed: boolean; deviceCap: number | null; detail: string };
  /** Called when a cap refusal happens, for audit/observability. */
  onCapRefusal?(detail: string): void;
}
export interface NovaUpdateHooks {
  currentVersion(): string;
  /** Latest available version or null; must verify signatures host-side. */
  checkForUpdate(): Promise<{ version: string; notesUrl?: string } | null>;
}
export interface NovaSecurityHooks {
  /** Rate-limit / brute-force lockout decision for a surface+key. */
  allow(surface: string, key: string): { allowed: boolean; retryAfterMs?: number };
  /** Audit sink for engine security events (breaker opens, refusals). */
  audit?(event: string, detail: string): void;
}
export interface NovaResilienceLike {
  breaker(name: string, opts?: { failureThreshold?: number; cooldownMs?: number }): {
    run<T>(fn: () => Promise<T>, isFailure?: (v: T) => boolean): Promise<T>;
    metrics(): any;
  };
  retry<T>(fn: (attempt: number) => Promise<T>,
           opts?: { attempts?: number; baseMs?: number; maxMs?: number }): Promise<T>;
  registerHealthCheck(name: string, fn: () => { ok: boolean; detail: string }): void;
}
