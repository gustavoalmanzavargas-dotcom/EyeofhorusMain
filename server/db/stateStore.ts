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
// ---------------------------------------------------------------------------

export interface StateSnapshot {
  collections: Record<string, any[]>;
  kv: Record<string, any>;
}

const INSERT_CHUNK = 200; // stays well under SQL Server's parameter limit

let writeQueue: Promise<void> = Promise.resolve();
let pendingSnapshot: StateSnapshot | null = null;

async function writeSnapshot(snapshot: StateSnapshot): Promise<void> {
  const db = getDb();
  const now = new Date().toISOString();
  await db.transaction(async (trx) => {
    for (const [collection, records] of Object.entries(snapshot.collections)) {
      await trx('documents').where({ collection }).delete();
      const seen = new Set<string>();
      const rows = (records || []).map((record, index) => {
        let id = record && record.id !== undefined && record.id !== null
          ? String(record.id)
          : `__idx_${index}`;
        if (seen.has(id)) id = `${id}__dup_${index}`;
        seen.add(id);
        return {
          collection,
          id,
          data: JSON.stringify(record ?? null),
          sort_order: index,
          updated_at: now,
        };
      });
      for (let i = 0; i < rows.length; i += INSERT_CHUNK) {
        await trx('documents').insert(rows.slice(i, i + INSERT_CHUNK));
      }
    }
    for (const [key, value] of Object.entries(snapshot.kv)) {
      const row = { key, value: JSON.stringify(value ?? null), updated_at: now };
      const existing = await trx('app_state').where({ key }).first();
      if (existing) await trx('app_state').where({ key }).update(row);
      else await trx('app_state').insert(row);
    }
  });
}

/**
 * Queue a snapshot write. Returns a promise that resolves once this (or a
 * newer coalesced) snapshot is durably stored. Errors are logged, not
 * thrown into request handling, but the returned promise still resolves so
 * callers awaiting durability are never hung.
 */
export function persistState(snapshot: StateSnapshot): Promise<void> {
  pendingSnapshot = snapshot;
  writeQueue = writeQueue.then(async () => {
    const toWrite = pendingSnapshot;
    pendingSnapshot = null;
    if (!toWrite) return;
    try {
      await writeSnapshot(toWrite);
    } catch (e) {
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
  const db = getDb();
  const row = { key, value: JSON.stringify(value ?? null), updated_at: new Date().toISOString() };
  const existing = await db('app_state').where({ key }).first();
  if (existing) await db('app_state').where({ key }).update(row);
  else await db('app_state').insert(row);
}
