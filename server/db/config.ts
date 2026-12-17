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
  if (client === 'mssql') {
    base.options = {
      encrypt: boolEnv('DB_SSL'),
      trustServerCertificate: boolEnv('DB_TRUST_SERVER_CERTIFICATE'),
    };
  } else {
    const ssl = sslOption();
    if (ssl) base.ssl = ssl;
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
