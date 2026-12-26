import crypto from 'crypto';
import type { NextFunction, Request, Response } from 'express';
import { getStateValue, setStateValue } from './db/stateStore';

// ---------------------------------------------------------------------------
// Shared plumbing for the Cyverax suites workstream (suites/licensing, MDM,
// email archiving, Tier 3 backup, penetration testing).
//
// Each module persists its own state as a single app_state KV value through
// the existing database layer (PostgreSQL / SQL Server / MySQL / SQLite).
// That keeps these modules independent of server.ts's snapshot collections:
// the write-through snapshot only rewrites the collections/KV keys it owns,
// so module state survives restarts without touching that code path.
// ---------------------------------------------------------------------------

export interface SuitesContext {
  /** Real enrolled/pre-registered endpoint agents from server.ts. */
  getAgents: () => any[];
  /** Count of enrolled MDM devices (wired by suitesRegister). */
  /** Count enrolled MDM devices; pass instance ids to scope to a tenant (null = all). */
  getMdmDeviceCount: (instanceIds?: string[] | null) => Promise<number>;
}

export function uid(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(9).toString('base64url')}`;
}

export function nowIso(): string {
  return new Date().toISOString();
}

export function sha256Hex(value: string | Buffer): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function timingSafeEqualStr(a: unknown, b: unknown): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

export function isAdmin(req: Request): boolean {
  return (req as any).auth?.role === 'admin';
}

/**
 * Phase 45 tenancy model (Gustavo, 2026-12-26): the master admin
 * (Gustavo) creates clients/workspaces and controls licensing and
 * master accounts. A master admin is an admin assigned to the main
 * ('default') workspace or unscoped. An admin assigned only to
 * client workspace(s) is a client admin: confined to those
 * workspaces, cannot create clients, cannot issue licenses, and
 * cannot delete/demote/disable master-side accounts.
 */
export function isMasterAdmin(req: Request): boolean {
  const auth = (req as any).auth;
  if (auth?.role !== 'admin') return false;
  if (typeof auth.masterAdmin === 'boolean') return auth.masterAdmin;
  const ids: string[] = auth.instanceIds || [];
  return ids.length === 0 || ids.includes('default');
}

/** Admin-only gate for destructive / licensing / credential actions. */
export function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  if (!isAdmin(req)) {
    res.status(403).json({ error: 'Forbidden: this action requires an admin operator account.' });
    return;
  }
  next();
}

/** Master-admin-only gate (phase 46): global/deployment surfaces.
 *  A client admin (admin confined to client workspace(s)) is denied;
 *  only the master admin (Gustavo, main/default workspace) passes. */
export function requireMasterAdmin(req: Request, res: Response, next: NextFunction): void {
  if (!isMasterAdmin(req)) {
    res.status(403).json({ error: 'Forbidden: master-admin only. Client admins manage only their own workspace; deployment-global configuration, billing, audit forwarding/export, agent updates, threat-feed and integration controls are master-admin only.' });
    return;
  }
  next();
}

export function actorOf(req: Request): string {
  return (req as any).auth?.email || (req as any).auth?.uid || 'operator';
}

export function cleanStr(value: unknown, max = 500): string {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}

export function cleanStrArray(value: unknown, maxItems = 200, maxLen = 500): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((v) => typeof v === 'string')
    .map((v) => v.trim().slice(0, maxLen))
    .filter(Boolean)
    .slice(0, maxItems);
}

/**
 * One module's persisted state: lazily loaded from app_state, cached in
 * memory, and written through on every save. Saves are serialized so
 * concurrent requests cannot interleave a stale overwrite.
 */
export class KvStore<T> {
  private cache: T | null = null;
  private loading: Promise<T> | null = null;
  private queue: Promise<void> = Promise.resolve();

  constructor(
    private readonly key: string,
    private readonly defaults: () => T,
  ) {}

  async load(): Promise<T> {
    if (this.cache !== null) return this.cache;
    if (!this.loading) {
      this.loading = (async () => {
        const stored = await getStateValue<T>(this.key).catch(() => null);
        this.cache = stored ?? this.defaults();
        return this.cache;
      })();
    }
    return this.loading;
  }

  /** Synchronous peek for counters; null until first load completes. */
  peek(): T | null {
    return this.cache;
  }

  async save(): Promise<void> {
    if (this.cache === null) await this.load();
    const snapshot = JSON.parse(JSON.stringify(this.cache));
    // A failed save must not poison every later save.
    this.queue = this.queue.catch(() => undefined).then(() => setStateValue(this.key, snapshot));
    return this.queue;
  }

  /** Load, mutate, persist, and return the state. */
  async mutate<R>(fn: (state: T) => R): Promise<R> {
    const state = await this.load();
    const result = fn(state);
    await this.save();
    return result;
  }
}

/** Wrap an async route handler so rejections become a clean 500. */
export function asyncRoute(
  fn: (req: Request, res: Response) => Promise<void>,
): (req: Request, res: Response, next: NextFunction) => void {
  return (req, res, next) => {
    fn(req, res).catch(next);
  };
}
