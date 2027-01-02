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
// Change detection uses a recursive fingerprint per record (phase 40):
// primitives by value at every level, objects/arrays by identity plus
// their children's fingerprints, to depth 6 within an 8,192-entry
// budget per record. Before phase 40 the fingerprint stopped two
// levels down, so a mutation deeper than that inside an
// already-persisted record (e.g. record.a.b.c = x, or a field change
// inside an object inside an array) was silently NOT persisted until
// some other field changed. A record too deep/large to fingerprint
// within budget is marked deep and re-serialized + hash-compared on
// every persist instead -- slower for that record, never wrong.
//
// The diff baseline is per-process. Anything that replaces database
// contents behind this module's back (backup restore) must call
// invalidatePersistBaseline() so the next write is a full write.
// ---------------------------------------------------------------------------

export interface StateSnapshot {
  collections: Record<string, any[]>;
  kv: Record<string, any>;
}

/** Phase 16 incremental persist: only the named collections/KV keys are
 *  diffed and written; every other collection's diff baseline is retained
 *  untouched. `upserts` writes individual records (by id) without
 *  scanning their collection at all -- e.g. an alert whose delivery
 *  receipts landed after its ingest write-through. A pending full
 *  snapshot subsumes pending partial work (it references the same live
 *  records), so the two coalesce safely in one queue. */
export interface PartialSnapshot {
  collections?: Record<string, any[]>;
  kv?: Record<string, any>;
  upserts?: Array<{ collection: string; record: any }>;
}

const INSERT_CHUNK = 200; // stays well under SQL Server's parameter limit

let writeQueue: Promise<void> = Promise.resolve();
let pendingSnapshot: StateSnapshot | null = null;
let pendingPartial: Required<Pick<PartialSnapshot, 'collections' | 'kv'>> | null = null;
let pendingUpserts = new Map<string, { collection: string; record: any }>();

// Persist-queue metrics (phase 4D): real counters for /api/metrics.
// Phase 8C adds a last-write breakdown (collections diff+rows vs KV vs
// transaction commit) and row counts, so a persist regression -- e.g. a
// hot record set falling back to rewriting a whole blob -- is visible
// in /api/metrics instead of only as ingest latency.
const persistMetrics = {
  snapshotsQueued: 0, writesCompleted: 0, writesCoalesced: 0,
  fullWrites: 0, partialWrites: 0, recordUpserts: 0,
  writeErrors: 0, lastWriteMs: 0, maxWriteMs: 0, totalWriteMs: 0,
  queueDepth: 0, maxQueueDepth: 0, lastWriteAt: null as string | null,
  lastWriteBreakdown: null as null | {
    collectionsMs: number; kvMs: number; commitMs: number;
    rowsWritten: number; rowsDeleted: number; kvKeysWritten: number;
    scope: 'full' | 'partial'; collectionsScanned: number;
  },
};
export function getPersistMetrics() {
  return {
    ...persistMetrics,
    avgWriteMs: persistMetrics.writesCompleted
      ? Math.round((persistMetrics.totalWriteMs / persistMetrics.writesCompleted) * 10) / 10 : 0,
    pendingSnapshot: pendingSnapshot !== null,
    pendingPartial: pendingPartial !== null || pendingUpserts.size > 0,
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

// Signature entry: primitives by value (v), objects/arrays by identity
// (oid; arrays also by length, alen), nested plain objects expanded one
// level. Phase 9C: identity is stored as a number, not an "o#123"
// string -- the previous form allocated a fresh string for every
// object/array field of every record on every persist check, which at
// 50k stored alerts was a measurable slice of single-event ingest cost.
interface SigEntry {
  k: string; v: any; oid: number; alen: number; nested: SigEntry[] | null;
  /** True when depth/budget ran out below this entry: the fingerprint
   *  cannot prove "unchanged", so matching always fails and the caller
   *  re-serializes + hash-compares (correct, just slower). */
  deep: boolean;
}
type Signature = SigEntry[] | string;

const SIG_MAX_DEPTH = 6;
const SIG_MAX_ENTRIES = 8192;

function sigEntry(k: string, v: any, depth: number, budget: { n: number }): SigEntry {
  if (v === null || typeof v !== 'object')
    return { k, v, oid: 0, alen: -1, nested: null, deep: false };
  if (depth >= SIG_MAX_DEPTH || budget.n <= 0)
    return { k, v: undefined, oid: identityId(v),
      alen: Array.isArray(v) ? v.length : -1, nested: null, deep: true };
  if (Array.isArray(v)) {
    const nested: SigEntry[] = [];
    for (let i = 0; i < v.length; i++) {
      if (--budget.n < 0) break;
      nested.push(sigEntry('', v[i], depth + 1, budget));
    }
    return { k, v: undefined, oid: identityId(v), alen: v.length,
      nested, deep: nested.length !== v.length };
  }
  const keys = Object.keys(v);
  const nested: SigEntry[] = [];
  for (const kk of keys) {
    if (--budget.n < 0) break;
    nested.push(sigEntry(kk, v[kk], depth + 1, budget));
  }
  return { k, v: undefined, oid: identityId(v), alen: -1,
    nested, deep: nested.length !== keys.length };
}
/** Recursive signature: primitives by value at every level, objects and
 *  arrays by identity plus their children's signatures. */
function shallowSig(value: any): Signature {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'undefined';
  if (Array.isArray(value)) {
    const e = sigEntry('', value, 0, { n: SIG_MAX_ENTRIES });
    return e.deep ? `a#${identityId(value)}:${value.length}:deep`
      : [e] as unknown as Signature;
  }
  const budget = { n: SIG_MAX_ENTRIES };
  return Object.keys(value).map((k) => sigEntry(k, value[k], 1, budget));
}
function sigEntryMatches(v: any, e: SigEntry): boolean {
  if (e.deep) return false; // cannot prove unchanged: re-hash decides
  if (e.oid === 0) return v === e.v;
  if (v === null || typeof v !== 'object') return false;
  if (identityId(v) !== e.oid) return false;
  if (e.alen >= 0) {
    if (!Array.isArray(v) || v.length !== e.alen) return false;
    if (e.nested) {
      if (e.nested.length !== v.length) return false;
      for (let i = 0; i < v.length; i++)
        if (!sigEntryMatches(v[i], e.nested[i])) return false;
    }
    return true;
  }
  if (Array.isArray(v)) return false;
  if (e.nested) {
    let ncount = 0;
    for (const kk in v) ncount++;
    if (ncount !== e.nested.length) return false;
    for (const ne of e.nested) if (!sigEntryMatches(v[ne.k], ne)) return false;
  }
  return true;
}

/** Allocation-free check: does `record` still match the cached signature?
 *  Walks cached entries and compares live fields; also verifies the key
 *  count so added/removed fields are detected. */
function sigMatches(record: any, sig: Signature): boolean {
  if (typeof sig === 'string')
    return !sig.endsWith(':deep') && shallowSig(record) === sig;
  if (Array.isArray(record))
    return sig.length === 1 && sigEntryMatches(record, sig[0]);
  if (record === null || typeof record !== 'object') return false;
  let count = 0;
  for (const k in record) count++;
  if (count !== sig.length) return false;
  for (const e of sig) {
    if (e.oid === 0) { if (record[e.k] !== e.v) return false; }
    else if (!sigEntryMatches(record[e.k], e)) return false;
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
 *  serialization: primitives by value, nested objects recursively to
 *  depth 6, arrays by length + head/tail identity + a rolling hash
 *  over EVERY primitive field of each element (phase 40 -- before, only
 *  id/status/completedAt/y/at were hashed, so an in-place mutation of
 *  any other field inside a KV array element was silently not
 *  persisted). Nested objects inside array elements contribute
 *  identity + their own primitive fields one level down. Past depth 6
 *  the signature is null and the value is re-serialized + hash-compared
 *  every persist: slower, never wrong. */
const kvCache = new Map<string, { sig: string; json: string; hash: string }>();
function fnv(str: string, h: number): number {
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}
function kvElementHash(v: any, h: number): number {
  // Every primitive field of an array element, plus one level into
  // nested objects/arrays (identity + length + their primitives).
  if (v === null || typeof v !== 'object') return fnv(`${JSON.stringify(v)};`, h);
  h = fnv(`#${identityId(v)}`, h);
  if (Array.isArray(v)) {
    h = fnv(`[${v.length}]`, h);
    for (const el of v)
      h = el !== null && typeof el === 'object'
        ? fnv(`#${identityId(el)};`, h) : fnv(`${JSON.stringify(el)};`, h);
    return h;
  }
  for (const k of Object.keys(v)) {
    const val = v[k];
    h = fnv(k, h);
    if (val === null || typeof val !== 'object') h = fnv(`=${JSON.stringify(val)};`, h);
    else if (Array.isArray(val)) h = fnv(`[#${identityId(val)}:${val.length}];`, h);
    else {
      h = fnv(`{#${identityId(val)}`, h);
      for (const kk of Object.keys(val)) {
        const vv = val[kk];
        h = fnv(kk, h);
        h = vv === null || typeof vv !== 'object'
          ? fnv(`=${JSON.stringify(vv)};`, h)
          : fnv(`#${identityId(vv)};`, h);
      }
      h = fnv('};', h);
    }
  }
  return h;
}
function kvSig(value: any, depth = 0): string | null {
  if (value === null || typeof value !== 'object')
    return JSON.stringify(value) ?? 'undefined';
  if (depth >= 6) return null; // too deep to fingerprint: hash decides
  if (Array.isArray(value)) {
    let h = 0x811c9dc5;
    for (const v of value) h = kvElementHash(v, h);
    const head = value[0], tail = value[value.length - 1];
    const idOf = (v: any) => v !== null && typeof v === 'object'
      ? `#${identityId(v)}` : JSON.stringify(v);
    return `a:${value.length}:${idOf(head)}:${idOf(tail)}:${h.toString(36)}`;
  }
  const parts: string[] = [];
  for (const k of Object.keys(value)) {
    const s = kvSig(value[k], depth + 1);
    if (s === null) return null;
    parts.push(`${k}=${s}`);
  }
  return parts.join(';');
}
function kvJson(key: string, value: any): { json: string; hash: string } {
  if (value === null || typeof value !== 'object') {
    const json = JSON.stringify(value ?? null);
    return { json, hash: crypto.createHash('sha256').update(json).digest('hex') };
  }
  const sig = kvSig(value);
  const cached = kvCache.get(key);
  if (sig !== null && cached && cached.sig === sig) return cached;
  const json = JSON.stringify(value);
  const entry = { sig: sig ?? '', json,
    hash: crypto.createHash('sha256').update(json).digest('hex') };
  if (sig !== null) kvCache.set(key, entry); else kvCache.delete(key);
  return entry;
}

// --- Diff baseline ------------------------------------------------------------

interface BaselineRow { fp: string; sort: number }
interface BaselineCollection {
  rows: Map<string, BaselineRow>;
  arrayRef: any[] | null;
  head: any; tail: any; length: number;
  // Ordered record references + row ids as last durably written. Lets
  // the shape fast paths verify "only k prepended/appended, rest is
  // the identical records in order" by reference scan, and lets the
  // append-only path find cap-dropped ids without copying the whole
  // baseline Map on every persist (phase 9C ingest cost).
  refs: any[]; ids: string[];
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
  // Neural drift observations: created complete, only appended (push)
  // with head truncation at the 1,000-observation rolling cap
  // (recordDrift). Before phase 16 these fell through to the full diff
  // on every persist once the window filled -- 1,000 records re-checked
  // per escalating alert. The rolling mode below handles them.
  'neuralDriftMalware', 'neuralDriftTriage',
]);

/** Forget what this process last wrote (e.g. after a backup restore
 *  replaced the database). The next persist is a full write. */
let baselineIsFull = false;
/** True once a full snapshot has been durably written in this process.
 *  Incremental (partial) persists are only sound on top of that: without
 *  it, a partial write would have to full-rewrite its collections and
 *  could not retain baselines it never saw. Callers fall back to a full
 *  persist until this is true (e.g. first mutation after a restart). */
export function hasPersistBaseline(): boolean { return baselineIsFull; }

export function invalidatePersistBaseline(): void {
  baseline = null;
  baselineIsFull = false;
  pendingPartial = null;
  pendingUpserts.clear();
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
  baselineIsFull = false;
  pendingPartial = null;
  pendingUpserts.clear();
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

async function writeSnapshot(snapshot: StateSnapshot,
    opts: { partial?: boolean;
            upserts?: Array<{ collection: string; record: any }> } = {}): Promise<void> {
  const db = getDb();
  const now = new Date().toISOString();
  // Partial writes retain every unscanned collection/KV baseline as-is;
  // only the named entries are replaced below. Dropping them here would
  // make the next full persist full-rewrite those collections.
  const nextBaseline: NonNullable<typeof baseline> = opts.partial && baseline
    ? { collections: new Map(baseline.collections), kv: new Map(baseline.kv) }
    : { collections: new Map(), kv: new Map() };

  const breakdown = { collectionsMs: 0, kvMs: 0, commitMs: 0,
    rowsWritten: 0, rowsDeleted: 0, kvKeysWritten: 0,
    scope: (opts.partial ? 'partial' : 'full') as 'full' | 'partial',
    collectionsScanned: Object.keys(snapshot.collections).length };
  // Fast paths reuse the previous baseline collection object and stage
  // their mutation here; deltas apply only after the transaction
  // commits, so a failed write leaves the baseline exactly as it was.
  const baselineDeltas: Array<() => void> = [];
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
        length: list.length, refs: [], ids: [],
      };
      nextBaseline.collections.set(collection, nextColl);

      // Append/prepend fast path for immutable-record collections.
      if (prev && APPEND_ONLY.has(collection) && prev.arrayRef === list && prev.length > 0) {
        let mode: 'prepend' | 'append' | 'same' | 'rolling' | null = null;
        let k = 0;
        let droppedHead = 0;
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
        if (!mode && prev.refs.length === prev.length) {
          // Rolling window (phase 16): appends at the tail with head
          // truncation at a cap (neural drift observations). The old
          // tail's position splits overlap from new records; the
          // overlap must be the identical records in order, verified
          // by reference scan, or this falls through to the full diff.
          const at = list.indexOf(prev.tail);
          const newK = at >= 0 ? list.length - at - 1 : -1;
          const drop = at >= 0 ? prev.length - at - 1 : -1;
          if (at >= 0 && newK >= 0 && newK <= 1000 && drop > 0 &&
              list[0] === prev.refs[drop]) {
            let overlapOk = true;
            for (let i = 0; i <= at; i++)
              if (list[i] !== prev.refs[drop + i]) { overlapOk = false; break; }
            if (overlapOk) { mode = 'rolling'; k = newK; droppedHead = drop; }
          }
        }
        const headCached = prev.head && typeof prev.head === 'object'
          ? jsonCache.get(prev.head) : undefined;
        if (mode && (!headCached || sigMatches(prev.head, headCached.sig))) {
          const dropped = mode === 'prepend'
            ? Math.max(0, prev.length - (list.length - k))
            : mode === 'rolling' ? droppedHead : 0;
          const droppedIds = dropped
            ? (mode === 'rolling' ? prev.ids.slice(0, dropped)
              : prev.ids.slice(-dropped)) : [];
          const newRecords = mode === 'prepend' ? list.slice(0, k)
            : mode === 'append' ? list.slice(prev.length)
            : mode === 'rolling' ? list.slice(list.length - k) : [];
          const headSort = prev.rows.get(prev.ids[0])?.sort ?? 0;
          const tailSort = prev.rows.get(prev.ids[prev.ids.length - 1])?.sort ?? 0;
          const seenNew = new Set<string>(prev.ids);
          for (const id of droppedIds) seenNew.delete(id);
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
          // Reuse prev baseline; stage the delta for post-commit.
          // Capture the written shape now: `list` is live and may grow
          // while the transaction runs; the baseline must describe
          // what was written, not what the array holds at apply time.
          const written = { length: list.length, head: list[0] ?? null,
            tail: list[list.length - 1] ?? null };
          nextBaseline.collections.set(collection, prev);
          baselineDeltas.push(() => {
            for (const id of droppedIds) prev.rows.delete(id);
            for (const r of insertRows) prev.rows.set(r.id, { fp: r.fp, sort: r.sort_order });
            if (mode === 'prepend') {
              prev.refs.unshift(...newRecords);
              prev.ids.unshift(...insertRows.map((r) => r.id));
              if (dropped) { prev.refs.length -= dropped; prev.ids.length -= dropped; }
            } else if (mode === 'append') {
              prev.refs.push(...newRecords);
              prev.ids.push(...insertRows.map((r) => r.id));
            } else if (mode === 'rolling') {
              prev.refs.splice(0, dropped);
              prev.ids.splice(0, dropped);
              prev.refs.push(...newRecords);
              prev.ids.push(...insertRows.map((r) => r.id));
            }
            prev.arrayRef = list;
            prev.head = written.head;
            prev.tail = written.tail;
            prev.length = written.length;
          });
          continue;
        }
      }

      // Shape fast path for mutable-record collections (phase 9C):
      // securityAlerts/cases/fimEvents/... only ever prepend (unshift)
      // or append between persists, but records DO mutate in place
      // (acknowledge, status, notes), so unlike APPEND_ONLY every old
      // record is still signature-checked and changed ones upserted.
      // What this skips is the allocation churn of the full diff --
      // rows array, id Sets, sort arrays and a fresh baseline Map for
      // tens of thousands of unchanged records on every single-event
      // ingest. Any other shape (deletion, reorder, array replaced,
      // duplicate new id) falls through to the full diff below.
      if (prev && prev.arrayRef === list && prev.length > 0 &&
          prev.refs.length === prev.length) {
        let mode: 'prepend' | 'append' | 'same' | null = null;
        let k = 0;
        if (list.length === prev.length) mode = 'same';
        else if (list.length > prev.length && list.length - prev.length <= 1000) {
          k = list.length - prev.length;
          mode = list[k] === prev.head ? 'prepend'
            : list[prev.length - 1] === prev.tail ? 'append' : null;
        }
        if (mode) {
          const offset = mode === 'prepend' ? k : 0;
          let shapeOk = true;
          for (let idx = 0; idx < prev.length; idx++) {
            if (list[idx + offset] !== prev.refs[idx]) { shapeOk = false; break; }
          }
          const newRecords = mode === 'prepend' ? list.slice(0, k)
            : mode === 'append' ? list.slice(prev.length) : [];
          const newIds: string[] = [];
          if (shapeOk) {
            const seenNew = new Set<string>();
            for (let idx = 0; idx < newRecords.length; idx++) {
              const id = rowId(newRecords[idx], idx, seenNew);
              // A new record reusing an existing id (or an index id)
              // needs the full diff's dedupe/renumber logic.
              if (prev.rows.has(id) || id.startsWith('__idx_')) { shapeOk = false; break; }
              newIds.push(id);
            }
          }
          if (shapeOk) {
            const headSort = prev.rows.get(prev.ids[0])?.sort ?? 0;
            const tailSort = prev.rows.get(prev.ids[prev.ids.length - 1])?.sort ?? 0;
            const upserts: Array<{ id: string; fp: string; json: string; sort: number }> = [];
            // Changed old records (in-place mutations) upsert at their
            // existing sort; unchanged ones cost only the sig check.
            for (let idx = 0; idx < prev.length; idx++) {
              const record = prev.refs[idx];
              const base = prev.rows.get(prev.ids[idx]);
              if (!base) { shapeOk = false; break; }
              const { fp, json } = recordJson(record);
              if (fp !== base.fp) upserts.push({ id: prev.ids[idx], fp, json, sort: base.sort });
            }
            if (shapeOk) {
              newRecords.forEach((record: any, idx: number) => {
                const { fp, json } = recordJson(record);
                upserts.push({ id: newIds[idx], fp, json,
                  sort: mode === 'prepend' ? headSort - (k - idx) : tailSort + 1 + idx });
              });
              if (upserts.length) {
                const upsertIds = upserts.map((r) => r.id);
                for (let d = 0; d < upsertIds.length; d += INSERT_CHUNK) {
                  await trx('documents').where({ collection })
                    .whereIn('id', upsertIds.slice(d, d + INSERT_CHUNK)).delete();
                }
                const insertRows = upserts.map((r) => ({
                  collection, id: r.id, data: r.json,
                  sort_order: r.sort, updated_at: now,
                }));
                for (let d = 0; d < insertRows.length; d += INSERT_CHUNK) {
                  await trx('documents').insert(insertRows.slice(d, d + INSERT_CHUNK));
                  breakdown.rowsWritten += Math.min(INSERT_CHUNK, insertRows.length - d);
                }
              }
              const written = { length: list.length, head: list[0] ?? null,
                tail: list[list.length - 1] ?? null };
              nextBaseline.collections.set(collection, prev);
              baselineDeltas.push(() => {
                for (const r of upserts) prev.rows.set(r.id, { fp: r.fp, sort: r.sort });
                if (mode === 'prepend') {
                  prev.refs.unshift(...newRecords);
                  prev.ids.unshift(...newIds);
                } else if (mode === 'append') {
                  prev.refs.push(...newRecords);
                  prev.ids.push(...newIds);
                }
                prev.arrayRef = list;
                prev.head = written.head;
                prev.tail = written.tail;
                prev.length = written.length;
              });
              continue;
            }
          }
        }
      }

      const seen = new Set<string>();
      const rows = list.map((record, index) => {
        const { fp, json } = recordJson(record);
        return { id: rowId(record, index, seen), fp, json, index };
      });
      nextColl.refs = list.slice();
      nextColl.ids = rows.map((r) => r.id);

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

    // Record-level upserts (phase 16): write named records by id
    // without scanning their collection. A collection already diffed
    // in this snapshot captured the record's current state, so its
    // upserts are skipped. Records with no baseline collection are
    // skipped too -- the caller's next full persist writes them.
    // New records are assumed newest-first (prepend collections) and
    // take sorts ahead of the current head, in caller order.
    const upsertList = (opts.upserts || []).filter((u) =>
      u.record && u.record.id !== undefined && u.record.id !== null &&
      !(u.collection in snapshot.collections));
    if (upsertList.length) {
      const newTotals = new Map<string, number>();
      for (const u of upsertList) {
        const coll = nextBaseline.collections.get(u.collection);
        if (coll && !coll.rows.has(String(u.record.id)))
          newTotals.set(u.collection, (newTotals.get(u.collection) || 0) + 1);
      }
      const newSeen = new Map<string, number>();
      const newByCollection = new Map<string, any[]>();
      for (const u of upsertList) {
        const coll = nextBaseline.collections.get(u.collection);
        if (!coll) continue;
        const id = String(u.record.id);
        const existing = coll.rows.get(id);
        const { fp, json } = recordJson(u.record);
        let sort: number;
        if (existing) {
          sort = existing.sort;
          if (existing.fp === fp) continue; // already durably current
        } else {
          const headSort = coll.ids.length
            ? coll.rows.get(coll.ids[0])?.sort ?? 0 : 0;
          const idx = newSeen.get(u.collection) || 0;
          newSeen.set(u.collection, idx + 1);
          sort = headSort - ((newTotals.get(u.collection) || 1) - idx);
        }
        await trx('documents').where({ collection: u.collection, id }).delete();
        await trx('documents').insert({ collection: u.collection, id,
          data: json, sort_order: sort, updated_at: now });
        breakdown.rowsWritten++;
        persistMetrics.recordUpserts++;
        const record = u.record;
        if (!existing) {
          const arr = newByCollection.get(u.collection) || [];
          arr.push(record); newByCollection.set(u.collection, arr);
        }
        baselineDeltas.push(() => {
          coll.rows.set(id, { fp, sort });
          if (existing) {
            const at = coll.ids.indexOf(id);
            if (at >= 0 && coll.refs[at] !== record) coll.refs[at] = record;
          }
        });
      }
      for (const [collection, records] of newByCollection) {
        const coll = nextBaseline.collections.get(collection)!;
        baselineDeltas.push(() => {
          coll.refs.unshift(...records);
          coll.ids.unshift(...records.map((r) => String(r.id)));
          coll.length += records.length;
          coll.head = records[0] ?? coll.head;
          if (!coll.tail) coll.tail = records[records.length - 1] ?? null;
        });
      }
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
  // Only advance the baseline after the transaction commits. Fast-path
  // deltas mutate the reused prev collection objects now, and only now.
  for (const apply of baselineDeltas) apply();
  baseline = nextBaseline;
  if (!opts.partial) baselineIsFull = true;
  if (opts.partial) persistMetrics.partialWrites++; else persistMetrics.fullWrites++;
}

/**
 * Queue a snapshot write. Returns a promise that resolves once this (or a
 * newer coalesced) snapshot is durably stored. Errors are logged, not
 * thrown into request handling, but the returned promise still resolves so
 * callers awaiting durability are never hung.
 *
 * Full and partial writes share one queue and coalesce: each queue step
 * drains whatever is pending at its turn. A pending full snapshot
 * subsumes pending partial collections/KV/upserts (the full snapshot
 * references the same live records, so their current state is what gets
 * diffed); pending partials merge per collection/KV key and per record
 * id, latest wins. A burst of escalations therefore costs one merged
 * incremental write, not one full-state diff per alert (phase 16).
 */
function enqueuePersist(): Promise<void> {
  persistMetrics.snapshotsQueued++;
  persistMetrics.queueDepth++;
  persistMetrics.maxQueueDepth = Math.max(persistMetrics.maxQueueDepth, persistMetrics.queueDepth);
  writeQueue = writeQueue.then(async () => {
    persistMetrics.queueDepth = Math.max(0, persistMetrics.queueDepth - 1);
    const full = pendingSnapshot;
    const partial = pendingPartial;
    const upserts = [...pendingUpserts.values()];
    pendingSnapshot = null;
    pendingPartial = null;
    pendingUpserts.clear();
    if (!full && !partial && !upserts.length) return;
    const t0 = Date.now();
    try {
      if (full) await writeSnapshot(full);
      else await writeSnapshot(
        { collections: partial?.collections || {}, kv: partial?.kv || {} },
        { partial: true, upserts });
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
      console.error('[Cyverax Horus Shield] Failed to persist state to database:', e);
    }
  });
  return writeQueue;
}

export function persistState(snapshot: StateSnapshot): Promise<void> {
  if (restorePendingRestart) {
    console.warn('[Cyverax Horus Shield] Persist skipped: backup restore pending restart.');
    return Promise.resolve();
  }
  if (pendingSnapshot || pendingPartial || pendingUpserts.size)
    persistMetrics.writesCoalesced++;
  pendingSnapshot = snapshot;
  return enqueuePersist();
}

/** Queue an incremental write of only the named collections/KV keys
 *  and/or individual records. Same durability/coalescing contract as
 *  persistState; see PartialSnapshot. Callers must only name state
 *  they actually mutated -- anything else waits for the next full
 *  persist, exactly as it would behind the coalesced scheduled save. */
export function persistPartialState(partial: PartialSnapshot): Promise<void> {
  if (restorePendingRestart) {
    console.warn('[Cyverax Horus Shield] Persist skipped: backup restore pending restart.');
    return Promise.resolve();
  }
  if (pendingSnapshot || pendingPartial || pendingUpserts.size)
    persistMetrics.writesCoalesced++;
  pendingPartial ||= { collections: {}, kv: {} };
  Object.assign(pendingPartial.collections, partial.collections || {});
  Object.assign(pendingPartial.kv, partial.kv || {});
  for (const u of partial.upserts || [])
    if (u.record && u.record.id !== undefined && u.record.id !== null)
      pendingUpserts.set(`${u.collection}:${u.record.id}`, u);
  return enqueuePersist();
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
      console.warn(`[Cyverax Horus Shield] Skipping unparseable stored record ${row.collection}/${row.id}`);
    }
  }
  const kv: Record<string, any> = {};
  for (const row of kvRows) {
    try {
      kv[row.key] = JSON.parse(row.value);
    } catch {
      console.warn(`[Cyverax Horus Shield] Skipping unparseable stored state value ${row.key}`);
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
    console.warn(`[Cyverax Horus Shield] State write skipped (${key}): backup restore pending restart.`);
    return;
  }
  const db = getDb();
  const row = { key, value: JSON.stringify(value ?? null), updated_at: new Date().toISOString() };
  const existing = await db('app_state').where({ key }).first();
  if (existing) await db('app_state').where({ key }).update(row);
  else await db('app_state').insert(row);
}
