import fs from 'fs';
import path from 'path';
import knexFactory, { type Knex } from 'knex';
import { dbTimeouts, resolveDbConfig, type DbConfig } from './config';
import { migrationSource } from './migrations';

// ---------------------------------------------------------------------------
// Database layer (Knex).
//
// Why Knex: one query/schema builder across PostgreSQL (primary),
// Microsoft SQL Server (tedious), MySQL/MariaDB (mysql2), and SQLite
// (better-sqlite3), with first-class migrations -- and no ORM entity
// mapping to fight this app's schemaless SIEM records. App code only ever
// talks to this module / the state store; there is no dialect-specific
// raw SQL anywhere else.
// ---------------------------------------------------------------------------

let db: Knex | null = null;
let config: DbConfig | null = null;

export function getDbConfig(): DbConfig {
  if (!config) config = resolveDbConfig();
  return config;
}

export function getDb(): Knex {
  if (db) return db;
  const cfg = getDbConfig();
  if (cfg.client === 'better-sqlite3' && cfg.connection.filename !== ':memory:') {
    fs.mkdirSync(path.dirname(cfg.connection.filename), { recursive: true });
  }
  db = knexFactory({
    client: cfg.client,
    connection: cfg.connection,
    useNullAsDefault: cfg.client === 'better-sqlite3',
    // Phase 40: bounded pool waits -- acquiring a connection from a
    // wedged pool fails in DB_POOL_ACQUIRE_TIMEOUT_MS instead of
    // queueing forever; idle connections are reaped.
    pool: cfg.client === 'better-sqlite3'
      ? { min: 1, max: 1 }
      : { min: 0, max: 10,
          acquireTimeoutMillis: dbTimeouts().poolAcquireMs,
          createTimeoutMillis: dbTimeouts().connectMs + 5_000,
          idleTimeoutMillis: dbTimeouts().poolIdleMs,
          reapIntervalMillis: 1_000,
          propagateCreateError: false },
  });
  return db;
}

/** Connect, run migrations, and log which database is in use. */
export async function initDb(): Promise<Knex> {
  const cfg = getDbConfig();
  const instance = getDb();
  await instance.raw('select 1');
  await instance.migrate.latest({ migrationSource });
  console.log(`[Eyeofhorus] Database ready: ${cfg.description}`);
  return instance;
}

export async function closeDb(): Promise<void> {
  if (db) {
    await db.destroy();
    db = null;
  }
}
