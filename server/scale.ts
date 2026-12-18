// Proven-scale plumbing (phase 4D): ingest backpressure, queue/latency
// metrics, and the event retention/archival job's file writer.
//
// Backpressure: SIEM ingest is the one path a fleet can flood. Requests
// beyond INGEST_MAX_CONCURRENT wait in a bounded queue
// (INGEST_MAX_QUEUE, INGEST_QUEUE_TIMEOUT_MS); beyond that they get an
// honest 429 + Retry-After instead of unbounded memory/latency growth.
// Counters are real, measured in-process; /api/metrics exposes them.
//
// Retention archival: events pruned by the retention job are first
// appended to a dated NDJSON file (one JSON event per line) with a
// SHA-256 manifest line, so pruning never silently destroys evidence.
// If the archive write fails, the caller must not prune.
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

// --- Ingest backpressure ----------------------------------------------------

const intEnv = (name: string, dflt: number) => {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : dflt;
};

export const ingestLimits = {
  maxConcurrent: Math.max(1, intEnv('INGEST_MAX_CONCURRENT', 32)),
  maxQueue: intEnv('INGEST_MAX_QUEUE', 256),
  queueTimeoutMs: Math.max(100, intEnv('INGEST_QUEUE_TIMEOUT_MS', 10000)),
};

interface Waiter { resolve: (ok: boolean) => void; timer: any; enqueuedAt: number }
let inFlight = 0;
const waiters: Waiter[] = [];
const bp = {
  admitted: 0, queued: 0, rejectedFull: 0, rejectedTimeout: 0,
  maxInFlight: 0, maxQueueDepth: 0, totalQueueWaitMs: 0, queueWaits: 0,
};

/** Acquire an ingest slot. Resolves false when the queue is full/timed out. */
export function acquireIngestSlot(): Promise<boolean> {
  if (inFlight < ingestLimits.maxConcurrent) {
    inFlight++;
    bp.admitted++;
    bp.maxInFlight = Math.max(bp.maxInFlight, inFlight);
    return Promise.resolve(true);
  }
  if (waiters.length >= ingestLimits.maxQueue) {
    bp.rejectedFull++;
    return Promise.resolve(false);
  }
  bp.queued++;
  bp.maxQueueDepth = Math.max(bp.maxQueueDepth, waiters.length + 1);
  return new Promise<boolean>((resolve) => {
    const waiter: Waiter = {
      enqueuedAt: Date.now(),
      resolve,
      timer: setTimeout(() => {
        const i = waiters.indexOf(waiter);
        if (i >= 0) waiters.splice(i, 1);
        bp.rejectedTimeout++;
        resolve(false);
      }, ingestLimits.queueTimeoutMs),
    };
    // No unref: a queued waiter must be rejected on timeout even if
    // nothing else keeps the event loop alive.
    waiters.push(waiter);
  });
}

export function releaseIngestSlot(): void {
  const next = waiters.shift();
  if (next) {
    clearTimeout(next.timer);
    bp.admitted++;
    bp.queueWaits++;
    bp.totalQueueWaitMs += Date.now() - next.enqueuedAt;
    // Slot transfers directly; inFlight stays constant.
    next.resolve(true);
    return;
  }
  inFlight = Math.max(0, inFlight - 1);
}

export function ingestQueueMetrics() {
  return {
    limits: { ...ingestLimits },
    inFlight,
    queueDepth: waiters.length,
    admitted: bp.admitted,
    queuedTotal: bp.queued,
    rejectedQueueFull: bp.rejectedFull,
    rejectedQueueTimeout: bp.rejectedTimeout,
    maxInFlight: bp.maxInFlight,
    maxQueueDepth: bp.maxQueueDepth,
    avgQueueWaitMs: bp.queueWaits ? Math.round((bp.totalQueueWaitMs / bp.queueWaits) * 10) / 10 : 0,
  };
}

// --- Pipeline latency histogram ---------------------------------------------
// Buckets in ms; counts are per ingested event (batch events counted
// individually with the batch's per-event share recorded once per event
// by the caller measuring the whole pipeline call).
const BUCKETS = [1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000];
const latency = { count: 0, totalMs: 0, maxMs: 0, buckets: new Array(BUCKETS.length + 1).fill(0) };

export function recordIngestLatency(ms: number): void {
  latency.count++;
  latency.totalMs += ms;
  latency.maxMs = Math.max(latency.maxMs, ms);
  let i = BUCKETS.findIndex((b) => ms <= b);
  if (i < 0) i = BUCKETS.length;
  latency.buckets[i]++;
}

function bucketPercentile(p: number): number {
  if (!latency.count) return 0;
  const target = (p / 100) * latency.count;
  let seen = 0;
  for (let i = 0; i < latency.buckets.length; i++) {
    seen += latency.buckets[i];
    if (seen >= target) return i < BUCKETS.length ? BUCKETS[i] : Math.round(latency.maxMs);
  }
  return Math.round(latency.maxMs);
}

export function ingestLatencyMetrics() {
  return {
    eventsMeasured: latency.count,
    avgMs: latency.count ? Math.round((latency.totalMs / latency.count) * 100) / 100 : 0,
    maxMs: Math.round(latency.maxMs * 10) / 10,
    // Bucket-upper-bound estimates, labelled as such.
    p50MsApprox: bucketPercentile(50),
    p95MsApprox: bucketPercentile(95),
    p99MsApprox: bucketPercentile(99),
    bucketsMs: [...BUCKETS, '+Inf'],
    bucketCounts: [...latency.buckets],
  };
}

// --- Retention archival -------------------------------------------------------

export function eventArchiveDir(): string {
  return process.env.EVENT_ARCHIVE_DIR
    || path.join(process.cwd(), 'data', 'event-archive');
}

export interface ArchiveResult {
  file: string; eventsArchived: number; bytes: number; sha256: string;
}

/**
 * Append pruned events to <dir>/events-YYYY-MM-DD.ndjson and return the
 * manifest facts. Throws on any write failure (caller must not prune).
 */
export function archiveEvents(events: any[], retentionDays: number): ArchiveResult {
  const dir = eventArchiveDir();
  fs.mkdirSync(dir, { recursive: true });
  const day = new Date().toISOString().slice(0, 10);
  const file = path.join(dir, `events-${day}.ndjson`);
  const lines = events.map((e) => JSON.stringify(e)).join('\n') + (events.length ? '\n' : '');
  const sha256 = crypto.createHash('sha256').update(lines).digest('hex');
  fs.appendFileSync(file, lines, 'utf8');
  const manifest = {
    archivedAt: new Date().toISOString(), retentionDays,
    eventsArchived: events.length, bytes: Buffer.byteLength(lines),
    sha256OfChunk: sha256, file: path.basename(file),
  };
  fs.appendFileSync(path.join(dir, 'manifest.ndjson'), JSON.stringify(manifest) + '\n', 'utf8');
  return { file, eventsArchived: events.length, bytes: manifest.bytes, sha256 };
}

export function archiveStatus() {
  const dir = eventArchiveDir();
  try {
    const files = fs.readdirSync(dir)
      .filter((f) => f.startsWith('events-') && f.endsWith('.ndjson'))
      .map((f) => ({ file: f, bytes: fs.statSync(path.join(dir, f)).size }))
      .sort((a, b) => a.file.localeCompare(b.file));
    let manifestEntries = 0;
    let totalArchived = 0;
    const manifestPath = path.join(dir, 'manifest.ndjson');
    if (fs.existsSync(manifestPath)) {
      for (const line of fs.readFileSync(manifestPath, 'utf8').split('\n')) {
        if (!line.trim()) continue;
        manifestEntries++;
        try { totalArchived += Number(JSON.parse(line).eventsArchived) || 0; } catch { /* skip bad line */ }
      }
    }
    return { dir, configured: true, files, manifestEntries, totalEventsArchived: totalArchived };
  } catch {
    return { dir, configured: true, files: [], manifestEntries: 0, totalEventsArchived: 0 };
  }
}
