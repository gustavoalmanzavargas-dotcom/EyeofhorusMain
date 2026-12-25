import path from 'path';

// ---------------------------------------------------------------------------
// Database configuration.
//
// PostgreSQL is the primary / recommended database. Microsoft SQL Server,
// MySQL / MariaDB, and SQLite (small / self-hosted installs) are also
// supported through the same Knex-based layer -- see server/db/index.ts.
//
// Configuration, in order of precedence:
//   1. DATABASE_URL  e.g. postgres://user:pass@host:5432/eyeofhorus
//                          sqlserver://user:pass@host:1433/eyeofhorus
//                          mysql://user:pass@host:3306/eyeofhorus
//                          sqlite:./data/eyeofhorus.sqlite
//   2. DB_CLIENT + DB_HOST / DB_PORT / DB_NAME / DB_USER / DB_PASSWORD
//      (DB_CLIENT: pg | mssql | mysql2 | better-sqlite3; aliases accepted)
//   3. Default: a local SQLite file at ./data/eyeofhorus.sqlite so the app
//      boots out of the box with zero setup. For production, point
//      DATABASE_URL at PostgreSQL (or SQL Server / MySQL).
// ---------------------------------------------------------------------------

export type DbClient = 'pg' | 'mssql' | 'mysql2' | 'better-sqlite3';

export interface DbConfig {
  client: DbClient;
  connection: Record<string, any>;
  /** Human-readable summary for boot logs. Never includes credentials. */
  description: string;
}

const CLIENT_ALIASES: Record<string, DbClient> = {
  pg: 'pg',
  postgres: 'pg',
  postgresql: 'pg',
  mssql: 'mssql',
  sqlserver: 'mssql',
  'sql-server': 'mssql',
  mysql: 'mysql2',
  mysql2: 'mysql2',
  mariadb: 'mysql2',
  sqlite: 'better-sqlite3',
  sqlite3: 'better-sqlite3',
  'better-sqlite3': 'better-sqlite3',
};

const DEFAULT_PORTS: Record<DbClient, number> = {
  pg: 5432,
  mssql: 1433,
  mysql2: 3306,
  'better-sqlite3': 0,
};

function boolEnv(name: string): boolean {
  return /^(1|true|yes)$/i.test(process.env[name] || '');
}

/** Phase 40: bounded database waits. Before, a hung/unreachable
 *  PostgreSQL (or a runaway query) could wedge requests and the
 *  persist queue indefinitely -- no connect, query, statement, idle or
 *  pool-acquire timeout was set anywhere. Every wait is now bounded by
 *  default and tunable per deployment; 0 disables the query/statement
 *  bounds only (an explicit operator choice, e.g. a giant restore). */
export interface DbTimeouts {
  connectMs: number; queryMs: number; statementMs: number;
  idleTxMs: number; poolIdleMs: number; poolAcquireMs: number;
}
function timeoutEnv(name: string, def: number, allowZero = false): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') return def;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return def;
  if (n === 0) return allowZero ? 0 : def;
  return Math.min(Math.max(Math.round(n), 250), 3_600_000);
}
export function dbTimeouts(): DbTimeouts {
  return {
    connectMs: timeoutEnv('DB_CONNECT_TIMEOUT_MS', 10_000),
    queryMs: timeoutEnv('DB_QUERY_TIMEOUT_MS', 120_000, true),
    statementMs: timeoutEnv('DB_STATEMENT_TIMEOUT_MS', 120_000, true),
    idleTxMs: timeoutEnv('DB_IDLE_TX_TIMEOUT_MS', 300_000, true),
    poolIdleMs: timeoutEnv('DB_POOL_IDLE_TIMEOUT_MS', 60_000),
    poolAcquireMs: timeoutEnv('DB_POOL_ACQUIRE_TIMEOUT_MS', 30_000),
  };
}

// Phase 41 timeout parity: PostgreSQL (phase 40) and SQL Server already
// bound connect + query waits; MySQL/MariaDB had connect only and SQLite
// had none. MySQL has no per-connection query-timeout option in mysql2,
// so each pooled connection gets session limits (applied in
// server/db/index.ts pool.afterCreate): innodb_lock_wait_timeout bounds
// row-lock waits, max_execution_time (MySQL 8, SELECT) /
// max_statement_time (MariaDB, seconds) bound statement runtime. The
// two statement variables are mutually exclusive across flavors; the
// unknown one errors and is ignored per-connection. Values come from
// the clamped dbTimeouts() numbers only -- safe to interpolate.
export function mysqlSessionTimeoutStatements(
  t: DbTimeouts = dbTimeouts(),
): string[] {
  const out: string[] = [];
  if (t.statementMs > 0)
    out.push(`SET SESSION innodb_lock_wait_timeout = ${Math.max(1, Math.ceil(t.statementMs / 1000))}`);
  if (t.queryMs > 0) {
    out.push(`SET SESSION max_execution_time = ${t.queryMs}`);
    out.push(`SET SESSION max_statement_time = ${Math.max(0.001, t.queryMs / 1000)}`);
  }
  return out;
}

/** SQLite lock-wait bound (PRAGMA busy_timeout). better-sqlite3 is
 *  synchronous, so a busy wait blocks the whole console process: cap it
 *  at 5 s (the driver's own default) even if DB_CONNECT_TIMEOUT_MS is
 *  larger. SQLite has no statement-timeout/interrupt API in
 *  better-sqlite3 -- that limit is stated, not faked. */
export function sqliteBusyTimeoutMs(t: DbTimeouts = dbTimeouts()): number {
  return Math.min(Math.max(250, t.connectMs), 5_000);
}

function sslOption(): Record<string, any> | undefined {
  if (!boolEnv('DB_SSL')) return undefined;
  return { rejectUnauthorized: boolEnv('DB_SSL_REJECT_UNAUTHORIZED') };
}

function connectionFor(
  client: DbClient,
  parts: { host?: string; port?: number; database?: string; user?: string; password?: string; filename?: string }
): Record<string, any> {
  if (client === 'better-sqlite3') {
    return { filename: parts.filename || defaultSqliteFile() };
  }
  const base: Record<string, any> = {
    host: parts.host || 'localhost',
    port: parts.port || DEFAULT_PORTS[client],
    database: parts.database || 'eyeofhorus',
    user: parts.user || 'eyeofhorus',
    password: parts.password || '',
  };
  const t = dbTimeouts();
  if (client === 'pg') {
    // node-postgres options (passed through Knex): connect + per-query
    // client timeouts, plus server-side statement / idle-in-transaction
    // limits so a wedged session is killed by PostgreSQL itself.
    base.connectionTimeoutMillis = t.connectMs;
    if (t.queryMs > 0) base.query_timeout = t.queryMs;
    if (t.statementMs > 0) base.statement_timeout = t.statementMs;
    if (t.idleTxMs > 0) base.idle_in_transaction_session_timeout = t.idleTxMs;
    base.keepAlive = true;
  }
  if (client === 'mssql') {
    base.options = {
      encrypt: boolEnv('DB_SSL'),
      trustServerCertificate: boolEnv('DB_TRUST_SERVER_CERTIFICATE'),
      connectTimeout: t.connectMs,
      requestTimeout: t.queryMs > 0 ? t.queryMs : undefined,
    };
  } else {
    const ssl = sslOption();
    if (ssl) base.ssl = ssl;
    if (client === 'mysql2') {
      base.connectTimeout = t.connectMs;
      base.enableKeepAlive = true;
      base.keepAliveInitialDelay = 10_000;
    }
    // MySQL 8 caching_sha2_password over a non-TLS connection needs the
    // server RSA public key; mysql2 refuses to fetch it unauthenticated
    // unless explicitly allowed. Prefer DB_SSL=true; use this only on
    // trusted networks.
    if (client === 'mysql2' && boolEnv('DB_ALLOW_PUBLIC_KEY_RETRIEVAL')) {
      base.allowPublicKeyRetrieval = true;
    }
  }
  return base;
}

function defaultSqliteFile(): string {
  return path.join(process.cwd(), 'data', 'eyeofhorus.sqlite');
}

function describe(client: DbClient, connection: Record<string, any>): string {
  if (client === 'better-sqlite3') return `SQLite file ${connection.filename}`;
  const label = client === 'pg' ? 'PostgreSQL' : client === 'mssql' ? 'Microsoft SQL Server' : 'MySQL/MariaDB';
  return `${label} at ${connection.host}:${connection.port}/${connection.database}`;
}

function fromDatabaseUrl(url: string): DbConfig {
  const sqliteMatch = /^sqlite3?:(.*)$/i.exec(url);
  if (sqliteMatch) {
    let filename = sqliteMatch[1].replace(/^\/\//, '');
    if (!filename || filename === ':memory:') filename = filename || defaultSqliteFile();
    else if (!path.isAbsolute(filename)) filename = path.join(process.cwd(), filename);
    const connection = { filename };
    return { client: 'better-sqlite3', connection, description: describe('better-sqlite3', connection) };
  }

  const parsed = new URL(url);
  const scheme = parsed.protocol.replace(':', '').toLowerCase();
  const client = CLIENT_ALIASES[scheme];
  if (!client || client === 'better-sqlite3') {
    throw new Error(
      `Unsupported DATABASE_URL scheme "${scheme}". Use postgres://, sqlserver://, mysql://, or sqlite:`
    );
  }
  const connection = connectionFor(client, {
    host: parsed.hostname,
    port: parsed.port ? parseInt(parsed.port, 10) : undefined,
    database: decodeURIComponent(parsed.pathname.replace(/^\//, '')) || undefined,
    user: parsed.username ? decodeURIComponent(parsed.username) : undefined,
    password: parsed.password ? decodeURIComponent(parsed.password) : undefined,
  });
  // Honour ?sslmode=require style URLs for PostgreSQL.
  if (client === 'pg' && /require|verify/.test(parsed.searchParams.get('sslmode') || '')) {
    connection.ssl = { rejectUnauthorized: boolEnv('DB_SSL_REJECT_UNAUTHORIZED') };
  }
  return { client, connection, description: describe(client, connection) };
}

export function resolveDbConfig(env: NodeJS.ProcessEnv = process.env): DbConfig {
  if (env.DATABASE_URL) return fromDatabaseUrl(env.DATABASE_URL.trim());

  const rawClient = (env.DB_CLIENT || '').trim().toLowerCase();
  if (rawClient) {
    const client = CLIENT_ALIASES[rawClient];
    if (!client) {
      throw new Error(
        `Unsupported DB_CLIENT "${rawClient}". Use pg, mssql, mysql2, or better-sqlite3.`
      );
    }
    const connection = connectionFor(client, {
      host: env.DB_HOST,
      port: env.DB_PORT ? parseInt(env.DB_PORT, 10) : undefined,
      database: env.DB_NAME,
      user: env.DB_USER,
      password: env.DB_PASSWORD,
      filename: env.DB_FILENAME
        ? path.isAbsolute(env.DB_FILENAME)
          ? env.DB_FILENAME
          : path.join(process.cwd(), env.DB_FILENAME)
        : undefined,
    });
    return { client, connection, description: describe(client, connection) };
  }

  const connection = { filename: defaultSqliteFile() };
  return { client: 'better-sqlite3', connection, description: describe('better-sqlite3', connection) };
}
