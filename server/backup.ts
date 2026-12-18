import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import type { Express } from 'express';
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
}

interface BackupRecord {
  id: string; fileName: string; createdAt: string; createdBy: string;
  sizeBytes: number; sha256: string; // of the encrypted file
  targets: string[]; // 'local' and/or 's3'
  counts: Record<string, number>;
  status: 'complete' | 'failed'; error: string;
  restoreTest: { at: string; ok: boolean; detail: string } | null;
}

interface BackupState {
  config: BackupConfig;
  backups: BackupRecord[];
  lastRunAt: string | null;
  lastError: string;
}

const defaultDir = process.env.BACKUP_DIR || path.join(process.cwd(), 'data', 'backups');
const store = new KvStore<BackupState>('ws5.backup', () => ({
  config: {
    enabled: false, intervalHours: 24, localDir: defaultDir,
    s3: { enabled: false, endpoint: '', bucket: '', region: 'us-east-1', prefix: 'eyeofhorus/' },
    retention: { keepDaily: 7, keepWeekly: 4, keepMonthly: 6 },
  },
  backups: [], lastRunAt: null, lastError: '',
}));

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

async function dumpDatabase() {
  const db = getDb();
  const tables: Record<string, any[]> = {};
  for (const table of TABLES) {
    tables[table] = await db(table).select('*').catch(() => []);
  }
  return {
    format: 'eyeofhorus-backup', version: 1, createdAt: nowIso(), tables,
    counts: Object.fromEntries(Object.entries(tables).map(([k, v]) => [k, v.length])),
  };
}

async function restoreIntoDatabase(payload: any): Promise<Record<string, number>> {
  const db = getDb();
  const counts: Record<string, number> = {};
  await db.transaction(async (trx) => {
    for (const table of TABLES) {
      const rows: any[] = Array.isArray(payload?.tables?.[table]) ? payload.tables[table] : [];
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
  const json = zlib.gunzipSync(plain).toString('utf8');
  const payload = JSON.parse(json);
  if (payload?.format !== 'eyeofhorus-backup') throw new Error('Backup payload format not recognized.');
  return payload;
}

async function runBackup(createdBy: string): Promise<BackupRecord> {
  const state = await store.load();
  const cfg = state.config;
  const stamp = nowIso().replace(/[:.]/g, '-');
  const fileName = `eyeofhorus-backup-${stamp}.eohbk`;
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

    fs.mkdirSync(cfg.localDir, { recursive: true });
    fs.writeFileSync(path.join(cfg.localDir, fileName), encrypted, { mode: 0o600 });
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
    s.backups.push(record);
    s.lastRunAt = record.createdAt;
    s.lastError = record.status === 'failed' ? record.error : '';
  });
  if (record.status === 'complete') await pruneRetention();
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
    const weekKey = `${d.getUTCFullYear()}-W${Math.ceil(d.getUTCDate() / 7)}-${d.getUTCMonth()}`;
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

// Scheduler: in-process minute tick; runs when enabled and interval elapsed.
let schedulerStarted = false;
function startScheduler(): void {
  if (schedulerStarted) return;
  schedulerStarted = true;
  const timer = setInterval(async () => {
    try {
      const state = await store.load();
      if (!state.config.enabled) return;
      const last = state.lastRunAt ? new Date(state.lastRunAt).getTime() : 0;
      if (Date.now() - last >= state.config.intervalHours * 3600_000) {
        await runBackup('scheduler');
      }
    } catch (e) {
      console.error('[Eyeofhorus] Scheduled backup failed:', e);
    }
  }, 60_000);
  timer.unref?.();
}

// --- Routes -----------------------------------------------------------------

export function registerBackupRoutes(app: Express, _ctx: SuitesContext): void {
  const gate = requireFeature('tier3Backup');
  startScheduler();

  app.get('/api/backup/status', gate, asyncRoute(async (_req, res) => {
    const state = await store.load();
    const { source } = resolveKey(state.config.localDir);
    const complete = state.backups.filter((b) => b.status === 'complete');
    res.json({
      config: state.config,
      keySource: source,
      keyWarning: source === 'key_file'
        ? 'EYEOFHORUS_BACKUP_KEY is not set; a local key file is in use. Set and escrow a key outside this server.'
        : null,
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
      const c = s.config;
      if (req.body?.enabled !== undefined) c.enabled = req.body.enabled === true;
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
    const record = await runBackup(actorOf(req));
    res.status(record.status === 'complete' ? 201 : 500).json(record);
  }));

  app.get('/api/backup/backups', gate, asyncRoute(async (_req, res) => {
    const state = await store.load();
    res.json([...state.backups].sort((a, b) => b.createdAt.localeCompare(a.createdAt)));
  }));

  // Non-destructive restore test: decrypt + parse + verify counts/hashes.
  app.post('/api/backup/backups/:id/restore-test', gate, requireAdmin, asyncRoute(async (req, res) => {
    const state = await store.load();
    const record = state.backups.find((b) => b.id === req.params.id);
    if (!record) { res.status(404).json({ error: 'Backup not found.' }); return; }
    let report: { ok: boolean; detail: string; counts?: Record<string, number> };
    try {
      const file = await readBackupFile(record);
      if (sha256Hex(file) !== record.sha256) throw new Error('Encrypted file hash does not match the recorded SHA-256.');
      const { key } = resolveKey(state.config.localDir);
      const payload = parseBackupFile(file, key);
      const counts = Object.fromEntries(
        TABLES.map((t) => [t, Array.isArray(payload.tables?.[t]) ? payload.tables[t].length : 0]));
      const countsMatch = TABLES.every((t) => counts[t] === (record.counts[t] ?? counts[t]));
      report = {
        ok: countsMatch, counts,
        detail: countsMatch
          ? `Decrypt (AES-256-GCM), gunzip, parse and row-count verification passed for ${record.fileName}.`
          : 'Row counts inside the backup differ from the counts recorded at backup time.',
      };
    } catch (e) {
      report = { ok: false, detail: e instanceof Error ? e.message : String(e) };
    }
    await store.mutate((s) => {
      const r = s.backups.find((b) => b.id === record.id);
      if (r) r.restoreTest = { at: nowIso(), ok: report.ok, detail: report.detail };
    });
    res.json({ backupId: record.id, fileName: record.fileName, testedAt: nowIso(), ...report });
  }));

  // Real restore: replaces database contents. Admin + explicit confirmation.
  app.post('/api/backup/backups/:id/restore', gate, requireAdmin, asyncRoute(async (req, res) => {
    if (req.body?.confirm !== 'RESTORE') {
      res.status(400).json({ error: 'Restore replaces the database: resend with confirm: "RESTORE".' });
      return;
    }
    const state = await store.load();
    const record = state.backups.find((b) => b.id === req.params.id);
    if (!record) { res.status(404).json({ error: 'Backup not found.' }); return; }
    const file = await readBackupFile(record);
    if (sha256Hex(file) !== record.sha256) {
      res.status(500).json({ error: 'Encrypted file hash mismatch; restore aborted.' }); return;
    }
    const { key } = resolveKey(state.config.localDir);
    const payload = parseBackupFile(file, key);
    const counts = await restoreIntoDatabase(payload);
    // Database contents were replaced; in-memory state is now stale.
    // Freeze write-through (and refuse mutations) until restart, or the
    // next persist would clobber the restore with pre-restore state.
    markRestorePendingRestart();
    res.json({
      success: true, restoredFrom: record.fileName, counts,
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
