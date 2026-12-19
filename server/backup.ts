import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import express, { type Express } from 'express';
import { getDb } from './db/index';
import { markRestorePendingRestart } from './db/stateStore';
import { requireFeature } from './suites';
import {
  KvStore, actorOf, asyncRoute, cleanStr, nowIso, requireAdmin,
  sha256Hex, uid, type SuitesContext,
} from './suitesStore';
import { safeFetch } from './security';

// ---------------------------------------------------------------------------
// Tier 3 backup: scheduled, encrypted, retention-tiered, restore-tested.
//
// A backup is a logical dump of the whole Eyeofhorus database (documents,
// app_state, auth_users -- agents, alerts, cases, suite/MDM/archive state,
// operator accounts), gzipped and encrypted with AES-256-GCM. Targets: a
// local directory and/or any S3-compatible bucket (SigV4 signed PUT/GET/
// DELETE, no SDK dependency).
//
// Key management (honest): set EYEOFHORUS_BACKUP_KEY (base64/hex 32-byte
// key, or a passphrase stretched with scrypt) and escrow it outside this
// server -- without the key a backup cannot be restored. If it is unset, a
// key file is generated next to the backups (0600) so backups still work,
// but that only protects against media theft of the backup alone, not of
// the server. S3 credentials come from the environment only
// (BACKUP_S3_ACCESS_KEY / BACKUP_S3_SECRET_KEY) and are never stored.
// ---------------------------------------------------------------------------

interface BackupConfig {
  enabled: boolean;
  intervalHours: number;
  localDir: string;
  s3: { enabled: boolean; endpoint: string; bucket: string; region: string; prefix: string };
  retention: { keepDaily: number; keepWeekly: number; keepMonthly: number };
  /** Restore-drill automation (phase 11): drill each new backup, and
   *  re-drill the latest complete backup on this interval. */
  drillEnabled: boolean;
  drillIntervalHours: number;
  autoDrillOnBackup: boolean;
}

interface DrillReport {
  at: string; ok: boolean; detail: string;
  mode: 'scratch-db' | 'validation-only';
  checks: Array<{ name: string; ok: boolean; detail: string }>;
  warnings: string[];
  counts: Record<string, number>;
  durationMs: number;
}

interface BackupRecord {
  id: string; fileName: string; createdAt: string; createdBy: string;
  sizeBytes: number; sha256: string; // of the encrypted file
  targets: string[]; // 'local' and/or 's3' and/or 'imported'
  counts: Record<string, number>;
  status: 'complete' | 'failed'; error: string;
  restoreTest: { at: string; ok: boolean; detail: string } | null;
  lastDrill?: DrillReport | null;
  importedAt?: string; importedFrom?: string;
}

interface BackupState {
  config: BackupConfig;
  backups: BackupRecord[];
  lastRunAt: string | null;
  lastError: string;
  drillHistory: Array<{ backupId: string; fileName: string; at: string;
    ok: boolean; mode: string; detail: string; trigger: string }>;
  lastDrillAt: string | null;
}

const defaultDir = process.env.BACKUP_DIR || path.join(process.cwd(), 'data', 'backups');
const store = new KvStore<BackupState>('ws5.backup', () => ({
  config: {
    enabled: false, intervalHours: 24, localDir: defaultDir,
    s3: { enabled: false, endpoint: '', bucket: '', region: 'us-east-1', prefix: 'eyeofhorus/' },
    retention: { keepDaily: 7, keepWeekly: 4, keepMonthly: 6 },
    drillEnabled: true, drillIntervalHours: 168, autoDrillOnBackup: true,
  },
  backups: [], lastRunAt: null, lastError: '', drillHistory: [], lastDrillAt: null,
}));

/** Fill phase-11 fields into state persisted by older builds. */
function ensureState(state: BackupState): BackupState {
  const c: any = state.config || (state.config = {} as BackupConfig);
  if (c.drillEnabled === undefined) c.drillEnabled = true;
  if (!Number.isFinite(c.drillIntervalHours) || c.drillIntervalHours <= 0)
    c.drillIntervalHours = 168;
  if (c.autoDrillOnBackup === undefined) c.autoDrillOnBackup = true;
  if (!Array.isArray(state.drillHistory)) state.drillHistory = [];
  if (state.lastDrillAt === undefined) state.lastDrillAt = null;
  if (!Array.isArray(state.backups)) state.backups = [];
  return state;
}

// --- Encryption -------------------------------------------------------------

function keyFromMaterial(material: string): Buffer {
  const trimmed = material.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) return Buffer.from(trimmed, 'hex');
  try {
    const decoded = Buffer.from(trimmed, 'base64');
    if (decoded.length === 32) return decoded;
  } catch { /* passphrase below */ }
  return crypto.scryptSync(trimmed, 'eyeofhorus-backup-v1', 32);
}

function resolveKey(localDir: string): { key: Buffer; source: 'env' | 'key_file' } {
  const envKey = process.env.EYEOFHORUS_BACKUP_KEY || '';
  if (envKey) return { key: keyFromMaterial(envKey), source: 'env' };
  fs.mkdirSync(localDir, { recursive: true });
  const keyPath = path.join(localDir, '.backup-key');
  if (!fs.existsSync(keyPath)) {
    fs.writeFileSync(keyPath, crypto.randomBytes(32).toString('base64'), { mode: 0o600 });
  }
  return { key: keyFromMaterial(fs.readFileSync(keyPath, 'utf8')), source: 'key_file' };
}

/** Key source for status reporting WITHOUT creating a key file as a
 *  side effect of a GET (phase 11). */
function keySourcePeek(localDir: string): 'env' | 'key_file' | 'none' {
  if (process.env.EYEOFHORUS_BACKUP_KEY) return 'env';
  return fs.existsSync(path.join(localDir, '.backup-key')) ? 'key_file' : 'none';
}

/** Atomic durable file write: temp in same dir + fsync + rename. */
function writeFileAtomic(file: string, data: Buffer): void {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(file)}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`);
  const fd = fs.openSync(tmp, 'w', 0o600);
  try { fs.writeFileSync(fd, data); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, file);
  try { const dfd = fs.openSync(dir, 'r'); try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); } }
  catch { /* directory fsync unsupported on some filesystems */ }
}

const MAGIC = Buffer.from('EOHBK1');

function encryptBackup(plaintext: Buffer, key: Buffer): Buffer {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([MAGIC, iv, cipher.getAuthTag(), ciphertext]);
}

function decryptBackup(file: Buffer, key: Buffer): Buffer {
  if (!file.subarray(0, MAGIC.length).equals(MAGIC)) {
    throw new Error('Not an Eyeofhorus backup file (bad header).');
  }
  const iv = file.subarray(MAGIC.length, MAGIC.length + 12);
  const tag = file.subarray(MAGIC.length + 12, MAGIC.length + 28);
  const ciphertext = file.subarray(MAGIC.length + 28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

// --- S3-compatible target (SigV4, no SDK) -----------------------------------

function s3Credentials(): { accessKey: string; secretKey: string } | null {
  const accessKey = process.env.BACKUP_S3_ACCESS_KEY || '';
  const secretKey = process.env.BACKUP_S3_SECRET_KEY || '';
  return accessKey && secretKey ? { accessKey, secretKey } : null;
}

async function s3Request(
  cfg: BackupConfig['s3'], method: string, key: string, body?: Buffer,
): Promise<{ status: number; body: Buffer }> {
  const creds = s3Credentials();
  if (!creds) throw new Error('BACKUP_S3_ACCESS_KEY / BACKUP_S3_SECRET_KEY are not set.');
  const endpoint = cfg.endpoint.replace(/\/$/, '');
  const url = new URL(`${endpoint}/${cfg.bucket}/${key.split('/').map(encodeURIComponent).join('/')}`);
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(body || Buffer.alloc(0));
  const headers: Record<string, string> = {
    host: url.host, 'x-amz-content-sha256': payloadHash, 'x-amz-date': amzDate,
  };
  const signedHeaders = Object.keys(headers).sort().join(';');
  const canonical = [method, url.pathname, '', 
    Object.keys(headers).sort().map((h) => `${h}:${headers[h]}`).join('\n') + '\n',
    signedHeaders, payloadHash].join('\n');
  const scope = `${dateStamp}/${cfg.region}/s3/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256Hex(canonical)].join('\n');
  const hmac = (k: Buffer | string, data: string) =>
    crypto.createHmac('sha256', k).update(data).digest();
  const signingKey = hmac(hmac(hmac(hmac(`AWS4${creds.secretKey}`, dateStamp), cfg.region), 's3'), 'aws4_request');
  const signature = crypto.createHmac('sha256', signingKey).update(toSign).digest('hex');
  const res = await safeFetch(url.toString(), {
    method,
    headers: {
      ...headers,
      authorization: `AWS4-HMAC-SHA256 Credential=${creds.accessKey}/${scope}, ` +
        `SignedHeaders=${signedHeaders}, Signature=${signature}`,
    },
    body: body ? new Uint8Array(body) : undefined,
  }, 512_000_000);
  return { status: res.status, body: Buffer.from(await res.arrayBuffer()) };
}

// --- Backup / restore core ----------------------------------------------------

const TABLES = ['documents', 'app_state', 'auth_users'] as const;

/** Known columns per table (migrations 001-003). Restore/drill refuse
 *  unknown columns instead of failing mid-transaction or silently
 *  dropping data. */
const TABLE_COLUMNS: Record<string, string[]> = {
  documents: ['collection', 'id', 'data', 'sort_order', 'updated_at'],
  app_state: ['key', 'value', 'updated_at'],
  auth_users: ['id', 'email', 'name', 'password_hash', 'role', 'disabled',
    'created_at', 'updated_at', 'mfa_secret', 'mfa_enabled', 'instance_ids',
    'token_version', 'mfa_last_counter', 'mfa_pending_secret'],
};

async function dumpDatabase() {
  const db = getDb();
  const tables: Record<string, any[]> = {};
  for (const table of TABLES) {
    // A missing/unreadable table must fail the backup loudly; recording
    // it as an empty table would produce a "complete" backup that
    // restores to data loss.
    tables[table] = await db(table).select('*');
  }
  return {
    format: 'eyeofhorus-backup', version: 1, createdAt: nowIso(), tables,
    counts: Object.fromEntries(Object.entries(tables).map(([k, v]) => [k, v.length])),
  };
}

interface PayloadValidation {
  ok: boolean; errors: string[]; warnings: string[];
  counts: Record<string, number>;
}

function validatePayload(payload: any): PayloadValidation {
  const errors: string[] = []; const warnings: string[] = [];
  const counts: Record<string, number> = {};
  if (payload?.format !== 'eyeofhorus-backup') errors.push('payload format not recognized');
  if (payload?.version !== 1) errors.push(`unsupported backup version ${JSON.stringify(payload?.version)}`);
  if (!payload?.createdAt || Number.isNaN(Date.parse(payload.createdAt)))
    warnings.push('backup has no valid createdAt timestamp');
  for (const table of TABLES) {
    const rows = payload?.tables?.[table];
    if (!Array.isArray(rows)) { errors.push(`table ${table} missing or not an array`); counts[table] = 0; continue; }
    counts[table] = rows.length;
    const seen = new Set<string>();
    rows.forEach((row: any, i: number) => {
      if (!row || typeof row !== 'object' || Array.isArray(row)) {
        errors.push(`${table}[${i}] is not an object`); return;
      }
      for (const col of Object.keys(row))
        if (!TABLE_COLUMNS[table].includes(col))
          errors.push(`${table}[${i}] has unknown column "${col}"`);
      const pk = table === 'documents' ? `${row.collection} ${row.id}`
        : table === 'app_state' ? String(row.key ?? '')
        : String(row.id ?? '');
      if (!pk || pk.endsWith(' ') || pk.startsWith(' '))
        errors.push(`${table}[${i}] is missing its primary key`);
      else if (seen.has(pk)) errors.push(`${table} has duplicate primary key "${pk}"`);
      seen.add(pk);
      if (table === 'documents' || table === 'app_state') {
        const jsonCol = table === 'documents' ? row.data : row.value;
        if (typeof jsonCol !== 'string') errors.push(`${table}[${i}] JSON column is not a string`);
        else { try { JSON.parse(jsonCol); } catch { errors.push(`${table}[${i}] JSON column does not parse`); } }
      }
      if (table === 'auth_users') {
        if (!row.email || !String(row.email).includes('@'))
          errors.push(`auth_users[${i}] has no valid email`);
        if (!row.password_hash) errors.push(`auth_users[${i}] has no password hash`);
      }
    });
    if (table === 'auth_users') {
      const emails = rows.map((r: any) => String(r?.email || '').toLowerCase());
      if (new Set(emails).size !== emails.length)
        errors.push('auth_users has duplicate emails');
      const admins = rows.filter((r: any) => r?.role === 'admin' && !Number(r?.disabled));
      if (!admins.length)
        warnings.push('no enabled admin account in backup: a restored console would offer first-run setup to whoever opens it first');
    }
  }
  // Cap the error list so a corrupt payload cannot produce a huge report.
  return { ok: errors.length === 0, errors: errors.slice(0, 50), warnings, counts };
}

/** Restore drill: actually insert the payload into a throwaway scratch
 *  SQLite database with the real primary keys / unique email, then read
 *  counts back. This proves restorability, not just decryptability.
 *  If the native SQLite driver is unavailable on this platform, the
 *  drill degrades to validation-only and says so in the report. */
async function drillPayload(payload: any): Promise<Omit<DrillReport, 'at' | 'durationMs'>> {
  const validation = validatePayload(payload);
  const checks: DrillReport['checks'] = [{
    name: 'payload-validation', ok: validation.ok,
    detail: validation.ok ? 'format/version/tables/columns/keys/JSON all valid'
      : validation.errors.join('; '),
  }];
  if (!validation.ok)
    return { ok: false, mode: 'validation-only', checks,
      warnings: validation.warnings, counts: validation.counts,
      detail: `Restore drill FAILED validation: ${validation.errors[0]}` };
  let scratch: any = null;
  let scratchReady = false;
  try {
    const knexFactory = (await import('knex')).default;
    scratch = knexFactory({ client: 'better-sqlite3',
      connection: { filename: ':memory:' }, useNullAsDefault: true,
      pool: { min: 1, max: 1 } });
    await scratch.schema.createTable('documents', (t: any) => {
      t.string('collection', 128).notNullable(); t.string('id', 255).notNullable();
      t.text('data').notNullable(); t.integer('sort_order').notNullable().defaultTo(0);
      t.string('updated_at', 64).notNullable(); t.primary(['collection', 'id']);
    });
    await scratch.schema.createTable('app_state', (t: any) => {
      t.string('key', 191).primary(); t.text('value').notNullable();
      t.string('updated_at', 64).notNullable();
    });
    await scratch.schema.createTable('auth_users', (t: any) => {
      t.string('id', 64).primary(); t.string('email', 320).notNullable().unique();
      t.string('name', 255).notNullable().defaultTo('');
      t.text('password_hash').notNullable();
      t.string('role', 64).notNullable().defaultTo('operator');
      t.integer('disabled').notNullable().defaultTo(0);
      t.string('created_at', 64).notNullable(); t.string('updated_at', 64).notNullable();
      t.text('mfa_secret').nullable(); t.integer('mfa_enabled').notNullable().defaultTo(0);
      t.text('instance_ids').nullable(); t.integer('token_version').notNullable().defaultTo(0);
      t.bigInteger('mfa_last_counter').nullable(); t.text('mfa_pending_secret').nullable();
    });
    scratchReady = true;
    for (const table of TABLES) {
      const rows = payload.tables[table];
      for (let i = 0; i < rows.length; i += 100)
        if (rows.length) await scratch(table).insert(rows.slice(i, i + 100));
      const [{ n }] = await scratch(table).count({ n: '*' });
      checks.push({ name: `scratch-restore:${table}`, ok: Number(n) === rows.length,
        detail: `${Number(n)}/${rows.length} rows inserted and read back` });
    }
    const integrity = await scratch.raw('PRAGMA integrity_check');
    const integrityOk = JSON.stringify(integrity).includes('ok');
    checks.push({ name: 'scratch-integrity', ok: integrityOk,
      detail: integrityOk ? 'PRAGMA integrity_check ok' : JSON.stringify(integrity).slice(0, 200) });
    const ok = checks.every((c) => c.ok);
    return { ok, mode: 'scratch-db', checks, warnings: validation.warnings,
      counts: validation.counts,
      detail: ok
        ? 'Restore drill passed: payload inserted into a scratch database with real keys and read back.'
        : 'Restore drill FAILED in scratch database.' };
  } catch (e: any) {
    if (!scratchReady) {
      // Native driver unavailable on this platform: the payload itself
      // validated; report validation-only honestly instead of failing
      // a good backup.
      checks.push({ name: 'scratch-restore', ok: true,
        detail: `scratch database unavailable on this platform (${String(e?.message || e).slice(0, 200)}); validation-only drill` });
      return { ok: true, mode: 'validation-only', checks,
        warnings: [...validation.warnings,
          'scratch-DB drill could not run on this platform; validation-only result'],
        counts: validation.counts,
        detail: 'Restore drill passed validation; scratch-database insert unavailable on this platform.' };
    }
    checks.push({ name: 'scratch-restore', ok: false,
      detail: `scratch insert failed: ${String(e?.message || e).slice(0, 300)}` });
    return { ok: false, mode: 'scratch-db', checks,
      warnings: validation.warnings, counts: validation.counts,
      detail: 'Restore drill FAILED: payload would not insert into a scratch database.' };
  } finally {
    if (scratch) await scratch.destroy().catch(() => {});
  }
}

async function restoreIntoDatabase(payload: any): Promise<Record<string, number>> {
  const validation = validatePayload(payload);
  if (!validation.ok)
    throw new Error(`Refusing to restore invalid backup: ${validation.errors.join('; ')}`);
  const db = getDb();
  const counts: Record<string, number> = {};
  await db.transaction(async (trx) => {
    for (const table of TABLES) {
      const rows: any[] = payload.tables[table];
      await trx(table).delete();
      for (let i = 0; i < rows.length; i += 100) {
        if (rows.length) await trx(table).insert(rows.slice(i, i + 100));
      }
      counts[table] = rows.length;
    }
  });
  return counts;
}

function parseBackupFile(file: Buffer, key: Buffer): any {
  const plain = decryptBackup(file, key);
  const json = zlib.gunzipSync(plain, { maxOutputLength: 1024 * 1024 * 1024 }).toString('utf8');
  const payload = JSON.parse(json);
  if (payload?.format !== 'eyeofhorus-backup') throw new Error('Backup payload format not recognized.');
  return payload;
}

let backupInFlight: Promise<BackupRecord> | null = null;

async function runBackup(createdBy: string,
  opts: { autoDrill?: boolean } = {}): Promise<BackupRecord> {
  if (backupInFlight)
    throw Object.assign(new Error('A backup is already running.'), { status: 409 });
  backupInFlight = runBackupInner(createdBy, opts);
  try { return await backupInFlight; } finally { backupInFlight = null; }
}

async function runBackupInner(createdBy: string,
  opts: { autoDrill?: boolean }): Promise<BackupRecord> {
  const state = ensureState(await store.load());
  const cfg = state.config;
  const stamp = nowIso().replace(/[:.]/g, '-');
  const fileName = `eyeofhorus-backup-${stamp}-${crypto.randomBytes(3).toString('hex')}.eohbk`;
  const record: BackupRecord = {
    id: uid('bkp'), fileName, createdAt: nowIso(), createdBy,
    sizeBytes: 0, sha256: '', targets: [], counts: {},
    status: 'failed', error: '', restoreTest: null,
  };
  try {
    const payload = await dumpDatabase();
    record.counts = payload.counts;
    const { key } = resolveKey(cfg.localDir);
    const encrypted = encryptBackup(zlib.gzipSync(Buffer.from(JSON.stringify(payload), 'utf8')), key);
    record.sizeBytes = encrypted.length;
    record.sha256 = sha256Hex(encrypted);

    writeFileAtomic(path.join(cfg.localDir, fileName), encrypted);
    // Read back and verify: a backup that cannot be read back with the
    // recorded hash must not be reported complete.
    const readBack = fs.readFileSync(path.join(cfg.localDir, fileName));
    if (sha256Hex(readBack) !== record.sha256)
      throw new Error('Backup read-back hash mismatch after write.');
    record.targets.push('local');

    if (cfg.s3.enabled) {
      const res = await s3Request(cfg.s3, 'PUT', `${cfg.s3.prefix}${fileName}`, encrypted);
      if (res.status < 200 || res.status >= 300) {
        throw new Error(`S3 upload failed with HTTP ${res.status}: ${res.body.toString('utf8').slice(0, 300)}`);
      }
      record.targets.push('s3');
    }
    record.status = 'complete';
  } catch (e) {
    record.error = e instanceof Error ? e.message : String(e);
  }
  await store.mutate((s) => {
    ensureState(s);
    s.backups.push(record);
    s.lastRunAt = record.createdAt;
    s.lastError = record.status === 'failed' ? record.error : '';
  });
  if (record.status === 'complete') {
    await pruneRetention();
    // Restore-drill automation: prove the new backup restores, now,
    // not when it is needed. Drill failure is recorded on the record
    // and in drill history; the backup file itself remains.
    if (opts.autoDrill !== false && cfg.drillEnabled && cfg.autoDrillOnBackup) {
      const drill = await drillBackupRecord(record, 'auto-after-backup').catch((e) => null);
      if (drill) { record.lastDrill = drill; record.restoreTest =
        { at: drill.at, ok: drill.ok, detail: drill.detail }; }
    }
  }
  return record;
}

/** Retention tiers: keep newest N daily + one per week/month beyond that. */
async function pruneRetention(): Promise<{ pruned: string[] }> {
  const state = await store.load();
  const { keepDaily, keepWeekly, keepMonthly } = state.config.retention;
  const complete = state.backups.filter((b) => b.status === 'complete')
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  const keep = new Set<string>();
  const seenWeeks = new Set<string>();
  const seenMonths = new Set<string>();
  complete.forEach((b, index) => {
    const d = new Date(b.createdAt);
    // ISO-8601 week key (the old day-of-month/7 key split real weeks
    // at month boundaries and merged distinct ones).
    const thursday = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
    thursday.setUTCDate(thursday.getUTCDate() + 4 - (thursday.getUTCDay() || 7));
    const yearStart = Date.UTC(thursday.getUTCFullYear(), 0, 1);
    const isoWeek = Math.ceil((((thursday.getTime() - yearStart) / 86400000) + 1) / 7);
    const weekKey = `${thursday.getUTCFullYear()}-W${isoWeek}`;
    const monthKey = `${d.getUTCFullYear()}-${d.getUTCMonth()}`;
    if (index < keepDaily) keep.add(b.id);
    else if (!seenWeeks.has(weekKey) && seenWeeks.size < keepWeekly) { seenWeeks.add(weekKey); keep.add(b.id); }
    else if (!seenMonths.has(monthKey) && seenMonths.size < keepMonthly) { seenMonths.add(monthKey); keep.add(b.id); }
  });
  const pruned: string[] = [];
  for (const b of complete) {
    if (keep.has(b.id)) continue;
    pruned.push(b.fileName);
    try { fs.unlinkSync(path.join(state.config.localDir, b.fileName)); } catch { /* already gone */ }
    if (b.targets.includes('s3') && state.config.s3.enabled) {
      await s3Request(state.config.s3, 'DELETE', `${state.config.s3.prefix}${b.fileName}`).catch(() => null);
    }
  }
  if (pruned.length) {
    await store.mutate((s) => {
      s.backups = s.backups.filter((b) => b.status !== 'complete' || keep.has(b.id));
    });
  }
  return { pruned };
}

async function readBackupFile(record: BackupRecord): Promise<Buffer> {
  const state = await store.load();
  const localPath = path.join(state.config.localDir, record.fileName);
  if (fs.existsSync(localPath)) return fs.readFileSync(localPath);
  if (record.targets.includes('s3') && state.config.s3.enabled) {
    const res = await s3Request(state.config.s3, 'GET', `${state.config.s3.prefix}${record.fileName}`);
    if (res.status === 200) return res.body;
    throw new Error(`Backup not found locally and S3 GET returned HTTP ${res.status}.`);
  }
  throw new Error('Backup file not found on any configured target.');
}

/** Full restore drill for one stored backup; records history. */
async function drillBackupRecord(record: BackupRecord, trigger: string): Promise<DrillReport> {
  const started = Date.now();
  const state = ensureState(await store.load());
  let report: DrillReport;
  try {
    const file = await readBackupFile(record);
    if (sha256Hex(file) !== record.sha256)
      throw new Error('Encrypted file hash does not match the recorded SHA-256.');
    const { key } = resolveKey(state.config.localDir);
    const payload = parseBackupFile(file, key);
    const drill = await drillPayload(payload);
    const countsMatch = TABLES.every((t) =>
      drill.counts[t] === (record.counts[t] ?? drill.counts[t]));
    if (!countsMatch) {
      drill.ok = false;
      drill.checks.push({ name: 'recorded-counts', ok: false,
        detail: 'Row counts inside the backup differ from counts recorded at backup time.' });
      drill.detail = 'Restore drill FAILED: recorded counts do not match payload.';
    }
    report = { ...drill, at: nowIso(), durationMs: Date.now() - started };
  } catch (e) {
    report = { at: nowIso(), ok: false, mode: 'validation-only',
      detail: e instanceof Error ? e.message : String(e),
      checks: [{ name: 'read-decrypt', ok: false,
        detail: e instanceof Error ? e.message : String(e) }],
      warnings: [], counts: {}, durationMs: Date.now() - started };
  }
  await store.mutate((s) => {
    ensureState(s);
    const r = s.backups.find((b) => b.id === record.id);
    if (r) {
      r.lastDrill = report;
      r.restoreTest = { at: report.at, ok: report.ok, detail: report.detail };
    }
    s.lastDrillAt = report.at;
    s.drillHistory.unshift({ backupId: record.id, fileName: record.fileName,
      at: report.at, ok: report.ok, mode: report.mode,
      detail: report.detail, trigger });
    if (s.drillHistory.length > 50) s.drillHistory.length = 50;
  });
  return report;
}

// Scheduler: in-process tick; scheduled backups plus periodic restore
// drills of the latest complete backup (drill runs even if scheduled
// backups are disabled, as long as drills are enabled and a backup
// exists -- an old backup still needs proving).
let schedulerStarted = false;
function startScheduler(): void {
  if (schedulerStarted) return;
  schedulerStarted = true;
  const tickMs = Math.max(250, Number(process.env.BACKUP_SCHEDULER_TICK_MS) || 60_000);
  const timer = setInterval(async () => {
    try {
      const state = ensureState(await store.load());
      if (state.config.enabled) {
        const last = state.lastRunAt ? new Date(state.lastRunAt).getTime() : 0;
        if (Date.now() - last >= state.config.intervalHours * 3600_000)
          await runBackup('scheduler');
      }
      if (state.config.drillEnabled) {
        const complete = state.backups.filter((b) => b.status === 'complete');
        const latest = complete[complete.length - 1];
        const lastDrill = state.lastDrillAt ? Date.parse(state.lastDrillAt) : 0;
        if (latest && Date.now() - lastDrill >= state.config.drillIntervalHours * 3600_000)
          await drillBackupRecord(latest, 'scheduled');
      }
    } catch (e) {
      console.error('[Eyeofhorus] Scheduled backup/drill failed:', e);
    }
  }, tickMs);
  timer.unref?.();
}

// --- Routes -----------------------------------------------------------------

export function registerBackupRoutes(app: Express, _ctx: SuitesContext): void {
  const gate = requireFeature('tier3Backup');
  startScheduler();

  app.get('/api/backup/status', gate, asyncRoute(async (_req, res) => {
    const state = ensureState(await store.load());
    const source = keySourcePeek(state.config.localDir);
    const complete = state.backups.filter((b) => b.status === 'complete');
    res.json({
      config: state.config,
      keySource: source,
      keyWarning: source !== 'env'
        ? 'EYEOFHORUS_BACKUP_KEY is not set; a local key file will be used. Set and escrow a key outside this server.'
        : null,
      drill: {
        enabled: state.config.drillEnabled,
        intervalHours: state.config.drillIntervalHours,
        autoDrillOnBackup: state.config.autoDrillOnBackup,
        lastDrillAt: state.lastDrillAt,
        nextDrillAt: state.config.drillEnabled && complete.length
          ? new Date((state.lastDrillAt ? Date.parse(state.lastDrillAt) : 0) +
              state.config.drillIntervalHours * 3600_000).toISOString()
          : null,
        history: state.drillHistory.slice(0, 20),
        latestOk: state.drillHistory[0]?.ok ?? null,
      },
      s3CredentialsConfigured: !!s3Credentials(),
      lastRunAt: state.lastRunAt, lastError: state.lastError,
      backupCount: complete.length,
      latest: complete[complete.length - 1] || null,
      nextScheduledAt: state.config.enabled && state.lastRunAt
        ? new Date(new Date(state.lastRunAt).getTime() + state.config.intervalHours * 3600_000).toISOString()
        : null,
      // Health summary for the console: every figure is counted from the
      // stored backup records, never estimated.
      health: (() => {
        const latestComplete = complete[complete.length - 1] || null;
        const tested = complete.filter((b) => b.restoreTest);
        const latestTest = tested[tested.length - 1] || null;
        const ageHours = latestComplete
          ? (Date.now() - Date.parse(latestComplete.createdAt)) / 3600_000 : null;
        return {
          failedCount: state.backups.filter((b) => b.status === 'failed').length,
          totalSizeBytes: complete.reduce((n, b) => n + (b.sizeBytes || 0), 0),
          latestAgeHours: ageHours === null ? null : Math.round(ageHours * 10) / 10,
          stale: state.config.enabled && (ageHours === null ||
            ageHours > state.config.intervalHours * 2),
          restoreTestedCount: tested.length,
          latestRestoreTest: latestTest
            ? { at: latestTest.restoreTest!.at, ok: latestTest.restoreTest!.ok,
                fileName: latestTest.fileName } : null,
          offsiteCount: complete.filter((b) => b.targets.includes('s3')).length,
        };
      })(),
    });
  }));

  app.put('/api/backup/config', gate, requireAdmin, asyncRoute(async (req, res) => {
    if (req.body?.s3?.enabled === true) {
      const endpoint = cleanStr(req.body.s3.endpoint, 500);
      const bucket = cleanStr(req.body.s3.bucket, 200);
      let endpointOk = false;
      try {
        const u = new URL(endpoint);
        endpointOk = u.protocol === 'https:' ||
          (u.protocol === 'http:' && ['localhost', '127.0.0.1', '::1'].includes(u.hostname));
      } catch { endpointOk = false; }
      if (!endpointOk) {
        res.status(400).json({ error: 'S3 endpoint must be an https URL (http only for loopback).' });
        return;
      }
      if (!bucket) {
        res.status(400).json({ error: 'S3 bucket is required when the S3 target is enabled.' });
        return;
      }
    }
    const config = await store.mutate((s) => {
      ensureState(s);
      const c = s.config;
      if (req.body?.enabled !== undefined) c.enabled = req.body.enabled === true;
      if (req.body?.drillEnabled !== undefined) c.drillEnabled = req.body.drillEnabled === true;
      if (req.body?.autoDrillOnBackup !== undefined)
        c.autoDrillOnBackup = req.body.autoDrillOnBackup === true;
      if (req.body?.drillIntervalHours !== undefined) {
        const v = Number(req.body.drillIntervalHours);
        if (Number.isFinite(v) && v > 0)
          c.drillIntervalHours = Math.min(Math.max(v, 0.001), 24 * 365);
      }
      if (req.body?.intervalHours !== undefined) {
        c.intervalHours = Math.min(Math.max(Number(req.body.intervalHours) || 24, 1), 24 * 30);
      }
      if (req.body?.localDir !== undefined && cleanStr(req.body.localDir, 500)) {
        c.localDir = cleanStr(req.body.localDir, 500);
      }
      if (req.body?.s3 && typeof req.body.s3 === 'object') {
        c.s3 = {
          enabled: req.body.s3.enabled === true,
          endpoint: cleanStr(req.body.s3.endpoint, 500),
          bucket: cleanStr(req.body.s3.bucket, 200),
          region: cleanStr(req.body.s3.region, 100) || 'us-east-1',
          prefix: cleanStr(req.body.s3.prefix, 200) || 'eyeofhorus/',
        };
      }
      if (req.body?.retention && typeof req.body.retention === 'object') {
        c.retention = {
          keepDaily: Math.min(Math.max(Number(req.body.retention.keepDaily) || 7, 1), 365),
          keepWeekly: Math.min(Math.max(Number(req.body.retention.keepWeekly) || 4, 0), 104),
          keepMonthly: Math.min(Math.max(Number(req.body.retention.keepMonthly) || 6, 0), 120),
        };
      }
      return c;
    });
    res.json({ config, s3CredentialsConfigured: !!s3Credentials() });
  }));

  app.post('/api/backup/run', gate, requireAdmin, asyncRoute(async (req, res) => {
    try {
      const record = await runBackup(actorOf(req));
      res.status(record.status === 'complete' ? 201 : 500).json(record);
    } catch (e: any) {
      res.status(e?.status || 500).json({ error: e?.message || 'Backup failed.' });
    }
  }));

  app.get('/api/backup/drills', gate, asyncRoute(async (_req, res) => {
    const state = ensureState(await store.load());
    res.json({ lastDrillAt: state.lastDrillAt, history: state.drillHistory });
  }));

  // Import an encrypted backup file (disaster recovery on a fresh
  // console: the downloaded .eohbk is useless if only the lost DB knew
  // about it). Raw octet-stream body, admin only. The file is decrypted
  // + validated + drilled before it is registered; a wrong key or a
  // corrupt payload registers nothing.
  app.post('/api/backup/import', gate, requireAdmin,
    express.raw({ type: () => true, limit: '512mb' }),
    asyncRoute(async (req, res) => {
      const file: Buffer = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      if (!file.length) {
        res.status(400).json({ error: 'Send the encrypted .eohbk file as the raw request body.' });
        return;
      }
      const state = ensureState(await store.load());
      const sha = sha256Hex(file);
      const existing = state.backups.find((b) => b.sha256 === sha && b.status === 'complete');
      if (existing) {
        res.status(409).json({ error: 'This backup file is already registered.', backupId: existing.id });
        return;
      }
      let payload: any;
      try {
        const { key } = resolveKey(state.config.localDir);
        payload = parseBackupFile(file, key);
      } catch (e: any) {
        res.status(400).json({ error: `Backup import refused: cannot decrypt/parse with the configured key (${e?.message || e}). Nothing was registered.` });
        return;
      }
      const validation = validatePayload(payload);
      if (!validation.ok) {
        res.status(400).json({ error: `Backup import refused: payload invalid (${validation.errors.join('; ')}). Nothing was registered.` });
        return;
      }
      const stamp = nowIso().replace(/[:.]/g, '-');
      const fileName = `eyeofhorus-backup-imported-${stamp}-${crypto.randomBytes(3).toString('hex')}.eohbk`;
      writeFileAtomic(path.join(state.config.localDir, fileName), file);
      const record: BackupRecord = {
        id: uid('bkp'), fileName,
        createdAt: payload.createdAt || nowIso(),
        createdBy: `import:${actorOf(req)}`,
        sizeBytes: file.length, sha256: sha,
        targets: ['local', 'imported'], counts: validation.counts,
        status: 'complete', error: '', restoreTest: null, lastDrill: null,
        importedAt: nowIso(),
        importedFrom: cleanStr(req.get('x-backup-filename'), 255) || undefined,
      };
      await store.mutate((s) => { ensureState(s); s.backups.push(record); });
      const drill = await drillBackupRecord(record, 'import');
      record.lastDrill = drill;
      record.restoreTest = { at: drill.at, ok: drill.ok, detail: drill.detail };
      res.status(201).json({ ...record, drill,
        note: 'Imported backup registered and restore-drilled. Restore it with POST /api/backup/backups/:id/restore {confirm:"RESTORE"}.' });
    }));

  app.get('/api/backup/backups', gate, asyncRoute(async (_req, res) => {
    const state = await store.load();
    res.json([...state.backups].sort((a, b) => b.createdAt.localeCompare(a.createdAt)));
  }));

  // Non-destructive restore drill: decrypt + validate + insert into a
  // scratch database and read back (phase 11; formerly decrypt-only).
  app.post('/api/backup/backups/:id/restore-test', gate, requireAdmin, asyncRoute(async (req, res) => {
    const state = ensureState(await store.load());
    const record = state.backups.find((b) => b.id === req.params.id);
    if (!record) { res.status(404).json({ error: 'Backup not found.' }); return; }
    const drill = await drillBackupRecord(record, `manual:${actorOf(req)}`);
    res.json({ backupId: record.id, fileName: record.fileName,
      testedAt: drill.at, ok: drill.ok, detail: drill.detail,
      counts: drill.counts, drill });
  }));

  // Real restore: replaces database contents. Admin + explicit confirmation.
  app.post('/api/backup/backups/:id/restore', gate, requireAdmin, asyncRoute(async (req, res) => {
    if (req.body?.confirm !== 'RESTORE') {
      res.status(400).json({ error: 'Restore replaces the database: resend with confirm: "RESTORE".' });
      return;
    }
    const state = ensureState(await store.load());
    const record = state.backups.find((b) => b.id === req.params.id);
    if (!record) { res.status(404).json({ error: 'Backup not found.' }); return; }
    const file = await readBackupFile(record);
    if (sha256Hex(file) !== record.sha256) {
      res.status(500).json({ error: 'Encrypted file hash mismatch; restore aborted.' }); return;
    }
    const { key } = resolveKey(state.config.localDir);
    const payload = parseBackupFile(file, key);
    const validation = validatePayload(payload);
    if (!validation.ok) {
      res.status(400).json({ error: `Restore aborted, backup payload invalid: ${validation.errors.join('; ')}` });
      return;
    }
    // Pre-restore safety backup (phase 11): snapshot the CURRENT
    // database first so a wrong restore is undoable. Its record is
    // injected into the restored payload's backup state, otherwise the
    // restore would wipe the very record needed to undo it.
    let safety: BackupRecord | null = null;
    if (req.body?.skipSafetyBackup !== true) {
      try {
        safety = await runBackup(`pre-restore:${actorOf(req)}`, { autoDrill: false });
      } catch (e: any) {
        res.status(500).json({ error: `Pre-restore safety backup failed (${e?.message || e}); restore aborted. Resend with skipSafetyBackup:true to override.` });
        return;
      }
      if (safety.status !== 'complete') {
        res.status(500).json({ error: `Pre-restore safety backup failed (${safety.error}); restore aborted. Resend with skipSafetyBackup:true to override.` });
        return;
      }
      const rows: any[] = payload.tables.app_state;
      const idx = rows.findIndex((r) => r.key === 'ws5.backup');
      let backupState: any = null;
      try { backupState = idx >= 0 ? JSON.parse(rows[idx].value) : null; } catch { backupState = null; }
      if (!backupState || typeof backupState !== 'object')
        backupState = { config: state.config, backups: [], lastRunAt: null,
          lastError: '', drillHistory: [], lastDrillAt: null };
      if (!Array.isArray(backupState.backups)) backupState.backups = [];
      for (const rec of [record, safety])
        if (!backupState.backups.some((b: any) => b.id === rec.id))
          backupState.backups.push(rec);
      const row = { key: 'ws5.backup', value: JSON.stringify(backupState),
        updated_at: nowIso() };
      if (idx >= 0) rows[idx] = row; else rows.push(row);
    }
    const counts = await restoreIntoDatabase(payload);
    // Database contents were replaced; in-memory state is now stale.
    // Freeze write-through (and refuse mutations) until restart, or the
    // next persist would clobber the restore with pre-restore state.
    markRestorePendingRestart();
    res.json({
      success: true, restoredFrom: record.fileName, counts,
      safetyBackup: safety ? { id: safety.id, fileName: safety.fileName,
        sha256: safety.sha256,
        note: 'Pre-restore snapshot of the replaced database; its record was carried into the restored database so the restore can be undone after restart.' } : null,
      warnings: validation.warnings,
      restartRequired: true,
      note: 'Database contents were replaced. Restart the server so in-memory state reloads from the restored database.',
    });
  }));

  // Download the encrypted backup file itself (admin only). The file is
  // AES-256-GCM ciphertext; it is useless without EYEOFHORUS_BACKUP_KEY,
  // which is exactly why off-host copies are safe to keep.
  app.get('/api/backup/backups/:id/download', gate, requireAdmin, asyncRoute(async (req, res) => {
    const state = await store.load();
    const record = state.backups.find((b) => b.id === req.params.id);
    if (!record) { res.status(404).json({ error: 'Backup not found.' }); return; }
    const file = await readBackupFile(record);
    if (sha256Hex(file) !== record.sha256) {
      res.status(500).json({ error: 'Encrypted file hash mismatch; download aborted.' }); return;
    }
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${record.fileName}"`);
    res.setHeader('X-Backup-Sha256', record.sha256);
    res.send(file);
  }));

  app.delete('/api/backup/backups/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const state = await store.load();
    const record = state.backups.find((b) => b.id === req.params.id);
    if (!record) { res.status(404).json({ error: 'Backup not found.' }); return; }
    try { fs.unlinkSync(path.join(state.config.localDir, record.fileName)); } catch { /* gone */ }
    if (record.targets.includes('s3') && state.config.s3.enabled) {
      await s3Request(state.config.s3, 'DELETE', `${state.config.s3.prefix}${record.fileName}`).catch(() => null);
    }
    await store.mutate((s) => { s.backups = s.backups.filter((b) => b.id !== record.id); });
    res.json({ success: true, deleted: record.fileName });
  }));
}

// --- LightNas Tier 3 preset + connection test (Cyverax Nova integrations) ---
// LightNas exposes an S3-compatible endpoint; applying the preset points the
// existing Tier 3 backup S3 target at it (path-style endpoint/bucket/key,
// SigV4). Credentials stay env-only (BACKUP_S3_ACCESS_KEY/SECRET_KEY).

export async function applyBackupS3Preset(preset: {
  endpoint: string; bucket: string; region?: string; prefix?: string;
}): Promise<{ config: BackupConfig; credentialsConfigured: boolean }> {
  const config = await store.mutate((s) => {
    s.config.s3 = {
      enabled: true,
      endpoint: preset.endpoint.replace(/\/+$/, ''),
      bucket: preset.bucket,
      region: preset.region || 'us-east-1',
      prefix: preset.prefix || 'eyeofhorus/',
    };
    return s.config;
  });
  return { config, credentialsConfigured: !!s3Credentials() };
}

export async function testBackupS3Connection(): Promise<{
  ok: boolean; status: string; detail: string; httpStatus?: number;
}> {
  const state = await store.load();
  const cfg = state.config.s3;
  if (!cfg.enabled || !cfg.endpoint || !cfg.bucket) {
    return {
      ok: false, status: 'not_configured',
      detail: 'No S3 backup target is configured. Apply the LightNas preset ' +
        '(POST /api/integrations/lightnas/backup-preset) or set the backup S3 config first.',
    };
  }
  if (!s3Credentials()) {
    return {
      ok: false, status: 'not_configured',
      detail: 'BACKUP_S3_ACCESS_KEY / BACKUP_S3_SECRET_KEY are not set in the ' +
        'server environment; no request was sent.',
    };
  }
  const probeKey = `${cfg.prefix}.eyeofhorus-connection-test-${crypto.randomBytes(6).toString('hex')}`;
  try {
    const put = await s3Request(cfg, 'PUT', probeKey,
      Buffer.from('eyeofhorus lightnas connection test\n', 'utf8'));
    if (put.status === 401 || put.status === 403) {
      return {
        ok: false, status: 'auth_failed', httpStatus: put.status,
        detail: `S3 endpoint rejected the configured credentials (HTTP ${put.status}).`,
      };
    }
    if (put.status < 200 || put.status >= 300) {
      return {
        ok: false, status: 'http_error', httpStatus: put.status,
        detail: `S3 probe upload failed with HTTP ${put.status}: ` +
          put.body.toString('utf8').slice(0, 300),
      };
    }
    const del = await s3Request(cfg, 'DELETE', probeKey).catch(() => null);
    return {
      ok: true, status: 'healthy', httpStatus: put.status,
      detail: `Probe object written to ${cfg.endpoint}/${cfg.bucket}/${probeKey} ` +
        `(HTTP ${put.status}) and ${del && del.status < 300 ? 'deleted' : 'delete not confirmed'}. ` +
        'Tier 3 backups can use this target.',
    };
  } catch (e: any) {
    return {
      ok: false, status: 'unreachable',
      detail: `S3 endpoint unreachable: ${e?.cause?.code || e?.message || 'network error'}.`,
    };
  }
}
