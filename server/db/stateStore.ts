import crypto from 'crypto';
import { getDb } from './index';

// ---------------------------------------------------------------------------
// Persistence for the server's working state.
//
// server.ts keeps its collections in memory for fast reads (as before), but
// every mutation is now written through to the database and the state is
// reloaded from the database on boot -- so agents, inventory, alerts,
// users/roles, API keys, integrations, dashboard aggregates, etc. survive
// restarts on PostgreSQL / SQL Server / MySQL / SQLite alike.
//
// A snapshot is { collections: { name: record[] }, kv: { key: value } }.
// Collections are stored one row per record in `documents`; singleton
// values go to `app_state`. Writes are serialized through a queue and
// coalesced, and each snapshot is applied in a single transaction.
//
// Scale (workstream E): writes are DIFFED against the last snapshot this
// process durably wrote. Only new/changed rows are upserted, only removed
// rows are deleted, and unchanged collections/KV keys are not touched at
// all. Before this, every mutating request deleted and re-inserted every
// row of every collection (measured: ~600 ms per POST at 5,000 stored
// events, growing linearly -- see docs/SCALE_AND_OPERATIONS.md). Row
// ordering (`sort_order`) is preserved without renumbering the world:
// existing rows keep their sort value while the sequence stays strictly
// increasing, new rows take values between their neighbours, and only a
// collection whose order cannot be expressed that way falls back to a
// full rewrite of that one collection.
//
// Change detection uses a two-level fingerprint per record (top-level
// fields plus one level of nested fields; nested objects/arrays are
// tracked by identity + length). That covers every mutation style in
// this codebase -- top-level assignment, wholesale nested replacement,
// nested array push -- without JSON-stringifying tens of thousands of
// records on every request. A mutation deeper than two levels inside an
// already-persisted record object would not be detected until some other
// field of that record changes; do not mutate records that way.
//
// The diff baseline is per-process. Anything that replaces database
// contents behind this module's back (backup restore) must call
// invalidatePersistBaseline() so the next write is a full write.
// ---------------------------------------------------------------------------

export interface StateSnapshot {
  collections: Record<string, any[]>;
  kv: Record<string, any>;
}

const INSERT_CHUNK = 200; // stays well under SQL Server's parameter limit

let writeQueue: Promise<void> = Promise.resolve();
let pendingSnapshot: StateSnapshot | null = null;

// Persist-queue metrics (phase 4D): real counters for /api/metrics.
// Phase 8C adds a last-write breakdown (collections diff+rows vs KV vs
// transaction commit) and row counts, so a persist regression -- e.g. a
// hot record set falling back to rewriting a whole blob -- is visible
// in /api/metrics instead of only as ingest latency.
const persistMetrics = {
  snapshotsQueued: 0, writesCompleted: 0, writesCoalesced: 0,
  writeErrors: 0, lastWriteMs: 0, maxWriteMs: 0, totalWriteMs: 0,
  queueDepth: 0, maxQueueDepth: 0, lastWriteAt: null as string | null,
  lastWriteBreakdown: null as null | {
    collectionsMs: number; kvMs: number; commitMs: number;
    rowsWritten: number; rowsDeleted: number; kvKeysWritten: number;
  },
};
export function getPersistMetrics() {
  return {
    ...persistMetrics,
    avgWriteMs: persistMetrics.writesCompleted
      ? Math.round((persistMetrics.totalWriteMs / persistMetrics.writesCompleted) * 10) / 10 : 0,
    pendingSnapshot: pendingSnapshot !== null,
  };
}

// --- Fingerprinting ---------------------------------------------------------

const identityIds = new WeakMap<object, number>();
let nextIdentityId = 1;
function identityId(obj: object): number {
  let id = identityIds.get(obj);
  if (id === undefined) {
    id = nextIdentityId++;
    identityIds.set(obj, id);
  }
  return id;
}

type SigEntry = [string, any, SigEntry[] | null];
type Signature = SigEntry[] | string;

/** Signature of one level: primitives by value, objects by identity,
 *  arrays by identity + length. Compared element-wise (no string
 *  building) so checking tens of thousands of records stays cheap. */
function shallowSig(value: any): Signature {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'undefined';
  if (Array.isArray(value)) return `a#${identityId(value)}:${value.length}`;
  return Object.keys(value).map((k): SigEntry => {
    const v = value[k];
    if (v !== null && typeof v === 'object' && !Array.isArray(v)) {
      // Expand nested plain objects one level: record.host.name = ...
      return [k, identityId(v), Object.keys(v).map((kk): SigEntry => [kk, sigValue(v[kk]), null])];
    }
    return [k, sigValue(v), null];
  });
}
function sigValue(v: any): any {
  if (v === null || typeof v !== 'object') return v;
  return Array.isArray(v) ? `a#${identityId(v)}:${v.length}` : `o#${identityId(v)}`;
}
function sigEqual(a: Signature, b: Signature): boolean {
  if (typeof a === 'string' || typeof b === 'string') return a === b;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const [ka, va, na] = a[i];
    const [kb, vb, nb] = b[i];
    if (ka !== kb || va !== vb) return false;
    if ((na === null) !== (nb === null)) return false;
    if (na && nb && !sigEqual(na, nb)) return false;
  }
  return true;
}

/** Allocation-free check: does `record` still match the cached signature?
 *  Walks cached entries and compares live fields; also verifies the key
 *  count so added/removed fields are detected. */
function sigMatches(record: any, sig: Signature): boolean {
  if (typeof sig === 'string') return shallowSig(record) === sig;
  if (record === null || typeof record !== 'object' || Array.isArray(record)) return false;
  let count = 0;
  for (const k in record) count++;
  if (count !== sig.length) return false;
  for (const [key, val, nested] of sig) {
    const v = record[key];
    if (nested) {
      if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
      if (identityId(v) !== val) return false;
      let ncount = 0;
      for (const k in v) ncount++;
      if (ncount !== nested.length) return false;
      for (const [kk, vv] of nested) {
        if (sigValue(v[kk]) !== vv) return false;
      }
    } else if (sigValue(v) !== val) {
      return false;
    }
  }
  return true;
}

const jsonCache = new WeakMap<object, { sig: Signature; json: string; fp: string }>();
/** Returns the record JSON and whether it changed since last computed.
 *  `changed` is only meaningful against this process's cache; the diff
 *  baseline additionally keys on the JSON hash below. */
function recordJson(record: any): { fp: string; json: string } {
  if (record === null || typeof record !== 'object') {
    const json = JSON.stringify(record ?? null);
    return { fp: json, json };
  }
  const cached = jsonCache.get(record);
  if (cached && sigMatches(record, cached.sig)) return cached;
  const sig = shallowSig(record);
  const json = JSON.stringify(record);
  const entry = { sig, json, fp: crypto.createHash('sha256').update(json).digest('hex') };
  jsonCache.set(record, entry);
  return entry;
}

/** KV value JSON + hash, recomputed only when the value's signature
 *  changes. The cache is keyed by KV key name, not object identity:
 *  several snapshot builders return a fresh wrapper object per snapshot
 *  (dashboard, agentChannel, neural cold state), and identity keying
 *  re-serialized those blobs on every persist even when nothing changed.
 *
 *  The signature is a cheap structural fingerprint, not a full
 *  serialization: primitives by value, nested objects recursively
 *  (depth-capped), arrays by length + head/tail identity + a rolling
 *  hash over each element's id/status/completedAt/y/at fields (the
 *  fields this codebase mutates in place on stored records: command
 *  completion, sample relabeling, scan status). Enumerating element
 *  identities into a giant string, as before, cost O(n) allocation per
 *  persist for large arrays (samples, IP lists, commands). A mutation
 *  to some other field deep inside a KV record may not move the
 *  fingerprint until a tracked field changes; do not rely on KV for
 *  records mutated that way (collections diff per record instead). */
const kvCache = new Map<string, { sig: string; json: string; hash: string }>();
function fnv(str: string, h: number): number {
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}
function kvSig(value: any, depth = 0): string {
  if (value === null || typeof value !== 'object')
    return JSON.stringify(value) ?? 'undefined';
  if (Array.isArray(value)) {
    let h = 0x811c9dc5;
    for (const v of value) {
      if (v !== null && typeof v === 'object') {
        h = fnv(`${v.id ?? ''}|${v.status ?? ''}|${v.completedAt ?? ''}|${v.y ?? ''}|${v.at ?? ''};`, h);
      } else {
        h = fnv(`${JSON.stringify(v)};`, h);
      }
    }
    const head = value[0], tail = value[value.length - 1];
    const idOf = (v: any) => v !== null && typeof v === 'object'
      ? `#${identityId(v)}` : JSON.stringify(v);
    return `a:${value.length}:${idOf(head)}:${idOf(tail)}:${h.toString(36)}`;
  }
  if (depth >= 3) return `o#${identityId(value)}`;
  return Object.keys(value).map((k) => `${k}=${kvSig(value[k], depth + 1)}`).join(';');
}
function kvJson(key: string, value: any): { json: string; hash: string } {
  if (value === null || typeof value !== 'object') {
    const json = JSON.stringify(value ?? null);
    return { json, hash: crypto.createHash('sha256').update(json).digest('hex') };
  }
  const sig = kvSig(value);
  const cached = kvCache.get(key);
  if (cached && cached.sig === sig) return cached;
  const json = JSON.stringify(value);
  const entry = { sig, json, hash: crypto.createHash('sha256').update(json).digest('hex') };
  kvCache.set(key, entry);
  return entry;
}

// --- Diff baseline ------------------------------------------------------------

interface BaselineRow { fp: string; sort: number }
interface BaselineCollection {
  rows: Map<string, BaselineRow>;
  arrayRef: any[] | null;
  head: any; tail: any; length: number;
}
let baseline: {
  collections: Map<string, BaselineCollection>;
  kv: Map<string, string>; // key -> hash
} | null = null;

// Collections whose records are immutable once added and only ever
// prepended/appended (SIEM events, audit trail). For these, a persist
// that only prepends/appends (optionally truncating the tail at a cap)
// writes just the new rows instead of re-checking every stored record.
// INVARIANT: never mutate a stored hscEvents/auditLog record in place;
// any other shape of change falls back to the full diff below.
const APPEND_ONLY = new Set([
  'hscEvents', 'auditLog',
  // Neural action/escalation records: created complete, only prepended
  // (unshift) with tail truncation at their caps. See engine.ts.
  'neuralActions', 'neuralEscalations',
]);

/** Forget what this process last wrote (e.g. after a backup restore
 *  replaced the database). The next persist is a full write. */
export function invalidatePersistBaseline(): void {
  baseline = null;
}

// After a backup restore, the database holds the restored snapshot while
// this process still holds pre-restore in-memory state. ANY further
// write-through would clobber the restore with stale state (the audit
// trail's post-response persist did exactly that -- found by the backup
// drill, scripts/backup-drill.mjs). So writes freeze until restart;
// server.ts additionally refuses mutating requests with 503.
let restorePendingRestart = false;
export function markRestorePendingRestart(): void {
  restorePendingRestart = true;
  baseline = null;
}
export function isRestorePendingRestart(): boolean {
  return restorePendingRestart;
}

function rowId(record: any, index: number, seen: Set<string>): string {
  let id = record && record.id !== undefined && record.id !== null
    ? String(record.id)
    : `__idx_${index}`;
  if (seen.has(id)) id = `${id}__dup_${index}`;
  seen.add(id);
  return id;
}

async function writeSnapshot(snapshot: StateSnapshot): Promise<void> {
  const db = getDb();
  const now = new Date().toISOString();
  const nextBaseline: NonNullable<typeof baseline> = {
    collections: new Map(),
    kv: new Map(),
  };

  const breakdown = { collectionsMs: 0, kvMs: 0, commitMs: 0,
    rowsWritten: 0, rowsDeleted: 0, kvKeysWritten: 0 };
  const tStart = performance.now();
  let tMark = tStart;
  await db.transaction(async (trx) => {
    for (const [collection, records] of Object.entries(snapshot.collections)) {
      const list = records || [];
      const prev = baseline?.collections.get(collection);
      const nextRows = new Map<string, BaselineRow>();
      const nextColl: BaselineCollection = {
        rows: nextRows, arrayRef: list,
        head: list[0] ?? null, tail: list[list.length - 1] ?? null,
        length: list.length,
      };
      nextBaseline.collections.set(collection, nextColl);

      // Append/prepend fast path for immutable-record collections.
      if (prev && APPEND_ONLY.has(collection) && prev.arrayRef === list && prev.length > 0) {
        let mode: 'prepend' | 'append' | 'same' | null = null;
        let k = 0;
        if (list.length === prev.length && list[0] === prev.head && list[list.length - 1] === prev.tail) {
          mode = 'same';
        } else if (list.length > prev.length && list.length - prev.length <= 1000 &&
            list[list.length - prev.length] === prev.head &&
            list[list.length - 1] === prev.tail) {
          mode = 'prepend'; k = list.length - prev.length;
        } else if (list.length > prev.length && list.length - prev.length <= 1000 &&
            list[0] === prev.head && list[prev.length - 1] === prev.tail) {
          mode = 'append'; k = list.length - prev.length;
        } else if (list.length <= prev.length) {
          // Prepend with tail truncation at a size cap.
          const at = list.slice(0, 1001).indexOf(prev.head);
          if (at > 0) { mode = 'prepend'; k = at; }
        }
        const headCached = prev.head && typeof prev.head === 'object'
          ? jsonCache.get(prev.head) : undefined;
        if (mode && (!headCached || sigMatches(prev.head, headCached.sig))) {
          const dropped = mode === 'prepend'
            ? Math.max(0, prev.length - (list.length - k)) : 0;
          const prevIds = [...prev.rows.keys()];
          const droppedIds = dropped ? prevIds.slice(-dropped) : [];
          const newRecords = mode === 'prepend' ? list.slice(0, k)
            : mode === 'append' ? list.slice(prev.length) : [];
          const headSort = prev.rows.get(prevIds[0])?.sort ?? 0;
          const tailSort = prev.rows.get(prevIds[prevIds.length - 1])?.sort ?? 0;
          const seenNew = new Set<string>(prevIds);
          const insertRows = newRecords.map((record: any, idx: number) => {
            const { fp, json } = recordJson(record);
            const id = rowId(record, idx, seenNew);
            const sort = mode === 'prepend' ? headSort - (k - idx) : tailSort + 1 + idx;
            return { collection, id, data: json, sort_order: sort, updated_at: now, fp };
          });
          for (let d = 0; d < droppedIds.length; d += INSERT_CHUNK) {
            await trx('documents').where({ collection })
              .whereIn('id', droppedIds.slice(d, d + INSERT_CHUNK)).delete();
            breakdown.rowsDeleted += Math.min(INSERT_CHUNK, droppedIds.length - d);
          }
          for (let d = 0; d < insertRows.length; d += INSERT_CHUNK) {
            await trx('documents').insert(
              insertRows.slice(d, d + INSERT_CHUNK).map(({ fp, ...row }) => row));
            breakdown.rowsWritten += Math.min(INSERT_CHUNK, insertRows.length - d);
          }
          if (mode === 'prepend') {
            for (const r of insertRows) nextRows.set(r.id, { fp: r.fp, sort: r.sort_order });
          }
          for (const [id, row] of prev.rows) {
            if (!droppedIds.includes(id)) nextRows.set(id, row);
          }
          if (mode === 'append') {
            for (const r of insertRows) nextRows.set(r.id, { fp: r.fp, sort: r.sort_order });
          }
          continue;
        }
      }

      const seen = new Set<string>();
      const rows = list.map((record, index) => {
        const { fp, json } = recordJson(record);
        return { id: rowId(record, index, seen), fp, json, index };
      });

      if (!prev) {
        // First write of this collection in this process: full rewrite
        // (also repairs any drift from a previous process/restore).
        breakdown.rowsDeleted += prev?.rows.size ?? 0;
        await trx('documents').where({ collection }).delete();
        const insertRows = rows.map((r) => ({
          collection, id: r.id, data: r.json, sort_order: r.index, updated_at: now,
        }));
        for (let i = 0; i < insertRows.length; i += INSERT_CHUNK) {
          await trx('documents').insert(insertRows.slice(i, i + INSERT_CHUNK));
          breakdown.rowsWritten += Math.min(INSERT_CHUNK, insertRows.length - i);
        }
        for (const r of rows) nextRows.set(r.id, { fp: r.fp, sort: r.index });
        continue;
      }

      // Assign sort values: keep existing rows' sort while the sequence
      // stays strictly increasing; new rows fit between neighbours.
      const sorts = new Array<number>(rows.length);
      let lastKept = -Infinity;
      let needsRenumber = false;
      const kept = rows.map((r) => {
        const p = prev.rows.get(r.id);
        if (p && p.sort > lastKept) {
          lastKept = p.sort;
          return p.sort;
        }
        return null;
      });
      // Fill gaps for new / out-of-order rows between kept neighbours.
      let i = 0;
      while (i < rows.length) {
        if (kept[i] !== null) { sorts[i] = kept[i] as number; i++; continue; }
        let j = i;
        while (j < rows.length && kept[j] === null) j++;
        const lo = i > 0 ? sorts[i - 1] : null;
        const hi = j < rows.length ? (kept[j] as number) : null;
        const count = j - i;
        if (lo === null && hi === null) {
          for (let k = 0; k < count; k++) sorts[i + k] = k;
        } else if (lo === null) {
          for (let k = 0; k < count; k++) sorts[i + k] = (hi as number) - (count - k);
        } else if (hi === null) {
          for (let k = 0; k < count; k++) sorts[i + k] = lo + 1 + k;
        } else if (hi - lo > count) {
          for (let k = 0; k < count; k++) sorts[i + k] = lo + 1 + k;
        } else {
          needsRenumber = true;
          break;
        }
        i = j;
      }

      if (needsRenumber) {
        breakdown.rowsDeleted += prev.rows.size;
        await trx('documents').where({ collection }).delete();
        const insertRows = rows.map((r) => ({
          collection, id: r.id, data: r.json, sort_order: r.index, updated_at: now,
        }));
        for (let k = 0; k < insertRows.length; k += INSERT_CHUNK) {
          await trx('documents').insert(insertRows.slice(k, k + INSERT_CHUNK));
          breakdown.rowsWritten += Math.min(INSERT_CHUNK, insertRows.length - k);
        }
        for (const r of rows) nextRows.set(r.id, { fp: r.fp, sort: r.index });
        continue;
      }

      const currentIds = new Set(rows.map((r) => r.id));
      const deletedIds = [...prev.rows.keys()].filter((id) => !currentIds.has(id));
      const upserts = rows.filter((r, idx) => {
        const p = prev.rows.get(r.id);
        return !p || p.fp !== r.fp || p.sort !== sorts[idx];
      });
      for (let k = 0; k < deletedIds.length; k += INSERT_CHUNK) {
        await trx('documents').where({ collection })
          .whereIn('id', deletedIds.slice(k, k + INSERT_CHUNK)).delete();
          breakdown.rowsDeleted += Math.min(INSERT_CHUNK, deletedIds.length - k);
      }
      if (upserts.length) {
        const upsertIds = upserts.map((r) => r.id);
        for (let k = 0; k < upsertIds.length; k += INSERT_CHUNK) {
          await trx('documents').where({ collection })
            .whereIn('id', upsertIds.slice(k, k + INSERT_CHUNK)).delete();
        }
        const insertRows = upserts.map((r) => ({
          collection, id: r.id, data: r.json,
          sort_order: sorts[r.index], updated_at: now,
        }));
        for (let k = 0; k < insertRows.length; k += INSERT_CHUNK) {
          await trx('documents').insert(insertRows.slice(k, k + INSERT_CHUNK));
          breakdown.rowsWritten += Math.min(INSERT_CHUNK, insertRows.length - k);
        }
      }
      rows.forEach((r, idx) => nextRows.set(r.id, { fp: r.fp, sort: sorts[idx] }));
    }

    breakdown.collectionsMs = Math.round((performance.now() - tMark) * 10) / 10;
    tMark = performance.now();
    for (const [key, value] of Object.entries(snapshot.kv)) {
      const { json, hash } = kvJson(key, value);
      nextBaseline.kv.set(key, hash);
      if (baseline?.kv.get(key) === hash) continue;
      const row = { key, value: json, updated_at: now };
      const existing = await trx('app_state').where({ key }).first();
      breakdown.kvKeysWritten++;
      if (existing) await trx('app_state').where({ key }).update(row);
      else await trx('app_state').insert(row);
    }
    breakdown.kvMs = Math.round((performance.now() - tMark) * 10) / 10;
  });
  breakdown.commitMs = Math.max(0,
    Math.round((performance.now() - tStart - breakdown.collectionsMs - breakdown.kvMs) * 10) / 10);
  persistMetrics.lastWriteBreakdown = breakdown;
  // Only advance the baseline after the transaction commits.
  baseline = nextBaseline;
}

/**
 * Queue a snapshot write. Returns a promise that resolves once this (or a
 * newer coalesced) snapshot is durably stored. Errors are logged, not
 * thrown into request handling, but the returned promise still resolves so
 * callers awaiting durability are never hung.
 */
export function persistState(snapshot: StateSnapshot): Promise<void> {
  if (restorePendingRestart) {
    console.warn('[Eyeofhorus] Persist skipped: backup restore pending restart.');
    return Promise.resolve();
  }
  if (pendingSnapshot) persistMetrics.writesCoalesced++;
  pendingSnapshot = snapshot;
  persistMetrics.snapshotsQueued++;
  persistMetrics.queueDepth++;
  persistMetrics.maxQueueDepth = Math.max(persistMetrics.maxQueueDepth, persistMetrics.queueDepth);
  writeQueue = writeQueue.then(async () => {
    persistMetrics.queueDepth = Math.max(0, persistMetrics.queueDepth - 1);
    const toWrite = pendingSnapshot;
    pendingSnapshot = null;
    if (!toWrite) return;
    const t0 = Date.now();
    try {
      await writeSnapshot(toWrite);
      const ms = Date.now() - t0;
      persistMetrics.writesCompleted++;
      persistMetrics.lastWriteMs = ms;
      persistMetrics.totalWriteMs += ms;
      persistMetrics.maxWriteMs = Math.max(persistMetrics.maxWriteMs, ms);
      persistMetrics.lastWriteAt = new Date().toISOString();
    } catch (e) {
      persistMetrics.writeErrors++;
      // Baseline was not advanced, so the next persist retries the diff
      // against the last durably-written state.
      console.error('[Eyeofhorus] Failed to persist state to database:', e);
    }
  });
  return writeQueue;
}

/** Load the stored snapshot, or null when the database has no state yet. */
export async function loadState(): Promise<StateSnapshot | null> {
  const db = getDb();
  const docRows = await db('documents').orderBy(['collection', 'sort_order']).select('*');
  const kvRows = await db('app_state').select('*');
  if (docRows.length === 0 && kvRows.length === 0) return null;

  const collections: Record<string, any[]> = {};
  for (const row of docRows) {
    try {
      (collections[row.collection] ||= []).push(JSON.parse(row.data));
    } catch {
      console.warn(`[Eyeofhorus] Skipping unparseable stored record ${row.collection}/${row.id}`);
    }
  }
  const kv: Record<string, any> = {};
  for (const row of kvRows) {
    try {
      kv[row.key] = JSON.parse(row.value);
    } catch {
      console.warn(`[Eyeofhorus] Skipping unparseable stored state value ${row.key}`);
    }
  }
  return { collections, kv };
}

/** Read a single app_state value (used for the generated auth secret). */
export async function getStateValue<T = any>(key: string): Promise<T | null> {
  const row = await getDb()('app_state').where({ key }).first();
  if (!row) return null;
  try {
    return JSON.parse(row.value) as T;
  } catch {
    return null;
  }
}

export async function setStateValue(key: string, value: any): Promise<void> {
  if (restorePendingRestart) {
    console.warn(`[Eyeofhorus] State write skipped (${key}): backup restore pending restart.`);
    return;
  }
  const db = getDb();
  const row = { key, value: JSON.stringify(value ?? null), updated_at: new Date().toISOString() };
  const existing = await db('app_state').where({ key }).first();
  if (existing) await db('app_state').where({ key }).update(row);
  else await db('app_state').insert(row);
}
