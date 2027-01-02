import crypto from 'crypto';
import { totpCounter } from './siem/totp';
import argon2 from 'argon2';
import { getDb } from './db/index';
import { getStateValue, setStateValue } from './db/stateStore';

// ---------------------------------------------------------------------------
// Local operator authentication (replaces Firebase Auth).
//
// Accounts live in the `auth_users` table in whichever database is
// configured (PostgreSQL primary; SQL Server / MySQL / SQLite supported).
// Passwords are hashed with argon2id. Sessions are server-issued HS256
// JWTs verified by the /api middleware in server.ts; the signing secret
// comes from JWT_SECRET (or AUTH_SECRET) and, if unset, is generated once
// and stored in the database so sessions survive restarts. Set JWT_SECRET
// explicitly in production.
//
// First admin: set ADMIN_EMAIL + ADMIN_PASSWORD (seeded on boot if the
// account does not exist yet), run `npm run create-admin`, or use the
// first-run setup screen in the web console (POST /api/auth/setup),
// which is open only while zero admin accounts exist and closes
// permanently once one does.
// Public sign-up is OFF by default: registration is allowed only when
// invite-only since phase 69 (first-admin setup or an administrator invite).
// ---------------------------------------------------------------------------

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  role: string;
  disabled: boolean;
  createdAt: string;
  mfaEnabled?: boolean;
  emailVerified?: boolean;
  instanceIds?: string[];
  tokenVersion?: number;
}

function toAuthUser(row: any): AuthUser {
  return {
    id: row.id,
    email: row.email,
    name: row.name || '',
    role: row.role || 'operator',
    disabled: !!row.disabled,
    createdAt: row.created_at,
    mfaEnabled: !!row.mfa_enabled,
    emailVerified: !!row.email_verified_at,
    tokenVersion: Number(row.token_version || 0),
    instanceIds: (() => { try { return row.instance_ids ? JSON.parse(row.instance_ids) : []; } catch { return []; } })(),
  };
}

export async function findAuthUserByEmail(email: string): Promise<any | null> {
  if (identifierTooLong(email)) return null;
  const row = await getDb()('auth_users')
    .where({ email: email.trim().toLowerCase() })
    .first();
  return row || null;
}

export async function findAuthUserById(id: string): Promise<AuthUser | null> {
  const row = await getDb()('auth_users').where({ id }).first();
  return row ? toAuthUser(row) : null;
}

export async function countAuthUsers(): Promise<number> {
  const rows = await getDb()('auth_users').count({ n: '*' });
  return Number((rows[0] as any)?.n || 0);
}

export async function countAdmins(): Promise<number> {
  const rows = await getDb()('auth_users').where({ role: 'admin' }).count({ n: '*' });
  return Number((rows[0] as any)?.n || 0);
}

// --- First-run setup (web console) ---------------------------------------
// Open only while zero admin accounts exist. The check-and-create runs
// under an in-process lock so two concurrent setup requests cannot both
// create an admin; the console is a single server process (state is
// held in memory), so the lock covers every request this deployment
// serves. Once an admin exists -- created here, seeded by the installer
// from ADMIN_EMAIL/ADMIN_PASSWORD, or via `npm run create-admin` --
// setup is closed and stays closed.

let setupChain: Promise<unknown> = Promise.resolve();

/** Phase 41: hard password length cap. Passwords were unbounded (the
 *  JSON body limit was the only bound), so an unauthenticated login
 *  attempt could force argon2 to hash a multi-megabyte "password" --
 *  CPU/memory amplification on every attempt. 1024 chars matches the
 *  existing LDAP bind cap and is far above any real passphrase.
 *  Existing passwords longer than this can no longer sign in and must
 *  be reset by an admin (stated in docs/PHASE41.md). */
export const MAX_PASSWORD_LENGTH = 1024;
export function passwordTooLong(password: string): boolean {
  return typeof password !== 'string' || password.length > MAX_PASSWORD_LENGTH;
}
function assertPasswordLength(password: string): void {
  if (passwordTooLong(password))
    throw new Error(`Password must be at most ${MAX_PASSWORD_LENGTH} characters long.`);
}

/** Phase 42: hard login-identifier length cap. The identifier was
 *  uncapped, and a non-email identifier forced resolveLoginAccount to
 *  load and scan EVERY auth_users row on each unauthenticated attempt
 *  -- a multi-megabyte identifier (JSON body limit only) made that
 *  scan + string compare arbitrarily expensive. 254 chars is the
 *  maximum email length and covers usernames/display names (capped
 *  at 160 on create). Oversize identifiers resolve to no account and
 *  fail with the same generic message (dummy hash keeps timing
 *  non-enumerating); no real account can have an identifier this long. */
export const MAX_LOGIN_IDENTIFIER_LENGTH = 254;
export function identifierTooLong(identifier: unknown): boolean {
  return typeof identifier !== 'string' ||
    identifier.trim().length > MAX_LOGIN_IDENTIFIER_LENGTH;
}

/** Minimum length for the first admin password: never below 12, and
 *  never below the operator password policy when that is stricter. */
export function setupPasswordMinLength(policyMinLength: number): number {
  return Math.max(12, Number(policyMinLength) || 0);
}

const COMMON_SETUP_PASSWORDS = new Set([
  'password123!', 'password1234', 'admin123456!', 'administrator1',
  'changeme123!', 'letmein12345', 'eyeofhorus123', 'cyverax12345',
]);

/** Strength rules for the first admin password. Returns an error
 *  message, or null when the password is acceptable. */
export function validateSetupPassword(
  email: string, password: string, policyMinLength: number,
): string | null {
  if (passwordTooLong(password)) {
    return `Password must be at most ${MAX_PASSWORD_LENGTH} characters long.`;
  }
  const minLength = setupPasswordMinLength(policyMinLength);
  if (password.length < minLength) {
    return `Password must be at least ${minLength} characters long.`;
  }
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/]
    .filter((re) => re.test(password)).length;
  if (classes < 3) {
    return 'Password must mix at least three of: lowercase letters, uppercase letters, numbers, and symbols.';
  }
  const localPart = email.split('@')[0].toLowerCase();
  if (localPart.length >= 3 && password.toLowerCase().includes(localPart)) {
    return 'Password must not contain your email name.';
  }
  if (COMMON_SETUP_PASSWORDS.has(password.toLowerCase())) {
    return 'That password is too common. Choose a less predictable one.';
  }
  return null;
}

/**
 * Create the first admin iff zero admins exist. Returns the created
 * admin, or null when setup is already closed (an admin exists, or the
 * email is taken by a non-admin account -- setup never promotes or
 * overwrites an existing account).
 */
export function createFirstAdmin(input: {
  email: string; password: string; name?: string;
}): Promise<AuthUser | null> {
  const run = async (): Promise<AuthUser | null> => {
    if ((await countAdmins()) > 0) return null;
    if (await findAuthUserByEmail(input.email)) return null;
    // Phase 62: the first admin creates the console on their own
    // server — that proves control. Starting them unverified with
    // no SMTP configured made verification impossible and nagged
    // forever (the verify-email loop).
    return createAuthUser({
      email: input.email,
      password: input.password,
      name: input.name || undefined,
      role: 'admin',
      instanceIds: ['default'],
      emailVerified: true,
    });
  };
  const result = setupChain.then(run, run);
  setupChain = result.catch(() => undefined);
  return result;
}

export async function createAuthUser(input: {
  email: string;
  password: string;
  name?: string;
  role?: string;
  instanceIds?: string[];
  /** True only when the address was already proven (e.g. an OIDC
   *  email_verified claim). Local sign-ups start unverified and prove
   *  the address through the hashed, expiring verification token. */
  emailVerified?: boolean;
}): Promise<AuthUser> {
  assertPasswordLength(input.password);
  const email = input.email.trim().toLowerCase();
  const now = new Date().toISOString();
  const row = {
    id: crypto.randomUUID(),
    email,
    name: (input.name || email.split('@')[0]).trim(),
    password_hash: await argon2.hash(input.password),
    role: input.role || 'operator',
    disabled: 0,
    instance_ids: input.instanceIds ? JSON.stringify(input.instanceIds) : null,
    email_verified_at: input.emailVerified ? now : null,
    created_at: now,
    updated_at: now,
  };
  await getDb()('auth_users').insert(row);
  return toAuthUser(row);
}

export async function setAuthUserPassword(email: string, password: string): Promise<boolean> {
  assertPasswordLength(password);
  const updated = await getDb()('auth_users')
    .where({ email: email.trim().toLowerCase() })
    .update({
      password_hash: await argon2.hash(password),
      updated_at: new Date().toISOString(),
    });
  return updated > 0;
}

/**
 * Resolve a sign-in identifier to an account row (phase 25):
 * operators may sign in with their full email address OR their
 * username. The username is the email local part (the part before
 * @); the display name is also accepted when it is a single token.
 * Matching is case-insensitive. An identifier that matches more
 * than one distinct account (e.g. the same local part on two
 * domains) resolves to null -- sign-in then fails with the same
 * generic message as a wrong password, so nothing is enumerated,
 * and the operator signs in with the full email instead.
 */
export async function resolveLoginAccount(identifier: string): Promise<any | null> {
  if (identifierTooLong(identifier)) return null;
  const id = String(identifier || '').trim().toLowerCase();
  if (!id) return null;
  if (id.includes('@')) return findAuthUserByEmail(id);
  const rows = await getDb()('auth_users').select('*');
  const matches = rows.filter((row: any) => {
    const email = String(row.email || '').toLowerCase();
    const localPart = email.split('@')[0];
    const name = String(row.name || '').trim().toLowerCase();
    return localPart === id || (name && !/\s/.test(name) && name === id);
  });
  return matches.length === 1 ? matches[0] : null;
}

/** Verify username-or-email + password. Returns the user, or null
 *  (never reveals which part failed). */
export async function verifyCredentials(identifier: string, password: string): Promise<AuthUser | null> {
  if (identifierTooLong(identifier)) {
    await argon2.hash('eyeofhorus-oversize-identifier-dummy').catch(() => undefined);
    return null;
  }
  if (passwordTooLong(password)) {
    // Refuse before argon2 sees the oversize input; hash a fixed dummy
    // so timing matches a normal failed attempt (no enumeration).
    await argon2.hash('eyeofhorus-oversize-password-dummy').catch(() => undefined);
    return null;
  }
  const row = await resolveLoginAccount(identifier);
  if (!row || row.disabled) {
    // Spend comparable time hashing so response timing does not reveal
    // whether the account exists.
    await argon2.hash(password).catch(() => undefined);
    return null;
  }
  const ok = await argon2.verify(row.password_hash, password).catch(() => false);
  return ok ? toAuthUser(row) : null;
}

// --- Session tokens (HS256 JWT, issued and verified by this server) ---

let cachedSecret: string | null = null;

async function authSecret(): Promise<string> {
  if (cachedSecret) return cachedSecret;
  const fromEnv = process.env.JWT_SECRET || process.env.AUTH_SECRET;
  if (fromEnv) {
    cachedSecret = fromEnv;
    return cachedSecret;
  }
  const stored = await getStateValue<string>('authSecret');
  if (stored) {
    cachedSecret = stored;
    return cachedSecret;
  }
  cachedSecret = crypto.randomBytes(48).toString('base64url');
  await setStateValue('authSecret', cachedSecret);
  console.warn(
    '[Cyverax Horus Shield] JWT_SECRET is not set; generated a signing secret and stored it in the database. ' +
      'Set JWT_SECRET explicitly in production.'
  );
  return cachedSecret;
}

/** Phase 20: the signing secret, for deriving encryption keys for
 *  persisted ephemeral state (server/ephemeralStore.ts). Never exposed
 *  over the API; callers must derive, never store or log it. */
export async function authSecretForDerivedKeys(): Promise<string> {
  return authSecret();
}

function base64UrlJson(segment: string): any {
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
}

/** Phase 51: session TTL is clamped, fail-safe. AUTH_TOKEN_TTL_HOURS
 *  was only floored at 1h: a huge value minted effectively
 *  never-expiring sessions, and NaN/Infinity produced a null exp.
 *  Now: unset/invalid/non-finite -> 12h default; finite values clamp
 *  to 1..168h (7 days). verifyToken enforces the same bound, so a
 *  token minted under a looser past config cannot outlive it. */
export const AUTH_TOKEN_TTL_DEFAULT_HOURS = 12;
export const AUTH_TOKEN_TTL_MAX_HOURS = 168;
export function authTokenTtlHours(): number {
  const raw = process.env.AUTH_TOKEN_TTL_HOURS;
  if (raw === undefined || raw.trim() === '') return AUTH_TOKEN_TTL_DEFAULT_HOURS;
  const n = Number(raw);
  if (!Number.isFinite(n)) return AUTH_TOKEN_TTL_DEFAULT_HOURS;
  return Math.min(AUTH_TOKEN_TTL_MAX_HOURS, Math.max(1, n));
}

export async function issueToken(user: AuthUser): Promise<string> {
  const ttlHours = authTokenTtlHours();
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      sub: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      tv: Number(user.tokenVersion || 0),
      iat: now,
      exp: now + Math.round(ttlHours * 3600),
    })
  ).toString('base64url');
  const signature = crypto
    .createHmac('sha256', await authSecret())
    .update(`${header}.${payload}`)
    .digest('base64url');
  return `${header}.${payload}.${signature}`;
}

export async function verifyToken(token: string): Promise<any> {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Malformed token');
  const header = base64UrlJson(parts[0]);
  if (header.alg !== 'HS256') throw new Error('Unexpected token header');
  const expected = crypto
    .createHmac('sha256', await authSecret())
    .update(`${parts[0]}.${parts[1]}`)
    .digest();
  const presented = Buffer.from(parts[2], 'base64url');
  if (presented.length !== expected.length || !crypto.timingSafeEqual(presented, expected)) {
    throw new Error('Bad signature');
  }
  const payload = base64UrlJson(parts[1]);
  const now = Math.floor(Date.now() / 1000);
  if (!payload.sub || typeof payload.sub !== 'string') throw new Error('Missing subject');
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) ||
      payload.exp < now - 30) throw new Error('Token expired');
  if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat) ||
      payload.iat > now + 30) throw new Error('Token issued in the future');
  // Phase 51: lifetime bound matching issueToken's clamp (plus the
  // 30s clock skew already allowed above).
  if (payload.exp - payload.iat > AUTH_TOKEN_TTL_MAX_HOURS * 3600 + 30)
    throw new Error('Token lifetime exceeds maximum');
  return payload;
}

// --- Browser session cookie (phase 57) ----------------------------------
// Authentication (password / MFA / SSO proof) is separate from the
// session that follows it. The web console's session travels ONLY in
// this HttpOnly cookie -- never in localStorage, where any script
// could read it. The same signed token is still returned in login
// JSON and accepted as a Bearer credential for non-browser API /
// native clients; the web client ignores that copy and never stores
// it. Revocation is unchanged: token_version is checked on every
// request, cookie or Bearer, so logout / password / MFA changes kill
// every outstanding session. Mutating cookie-authenticated requests
// are CSRF-guarded by SameSite=Lax plus the foreign-Origin guard in
// server/proxy.ts.
export const SESSION_COOKIE_NAME = 'eoh_session';

export function sessionCookieSecure(req: any): boolean {
  if (/^(1|true|yes)$/i.test(process.env.SESSION_COOKIE_SECURE || '')) return true;
  // req.secure reflects the socket, or X-Forwarded-Proto only when a
  // trusted proxy is configured (Express trust proxy) -- a raw
  // forwarded header from an untrusted peer cannot force Secure on
  // (which would break plain-HTTP LAN consoles) or off.
  return !!(req?.secure || req?.protocol === 'https');
}

export function setSessionCookie(req: any, res: any, token: string): void {
  const maxAge = Math.round(authTokenTtlHours() * 3600);
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAge}`,
  ];
  if (sessionCookieSecure(req)) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(req: any, res: any): void {
  const parts = [
    `${SESSION_COOKIE_NAME}=`, 'Path=/', 'HttpOnly', 'SameSite=Lax',
    'Max-Age=0', 'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
  ];
  if (sessionCookieSecure(req)) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

/** Read the session cookie from a request (no cookie-parser needed). */
export function sessionCookieToken(req: any): string {
  const header = String(req?.headers?.cookie || '');
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === SESSION_COOKIE_NAME) {
      try { return decodeURIComponent(part.slice(eq + 1).trim()); }
      catch { return ''; }
    }
  }
  return '';
}

// --- Admin two-factor enforcement (phase 57) -----------------------------
// An admin account without TOTP enrolled gets a RESTRICTED session:
// sign-in succeeds (so the admin can reach My Account and enroll --
// refusing sign-in would lock the console permanently), but the API
// middleware serves only self-service routes until MFA is enabled.
// REQUIRE_ADMIN_2FA=false is the documented break-glass opt-out.
export function adminTwoFactorRequired(): boolean {
  return !/^(0|false|no|off)$/i.test(
    (process.env.REQUIRE_ADMIN_2FA || '').trim());
}

export function mfaEnrollmentRequired(user: {
  role?: string; mfaEnabled?: boolean;
} | null | undefined): boolean {
  return !!user && adminTwoFactorRequired() &&
    String(user.role || '').toLowerCase() === 'admin' && !user.mfaEnabled;
}

/** Mark an account's email address proven (verification token or a
 *  verified IdP claim). Idempotent; never un-verifies. */
export async function markEmailVerified(id: string): Promise<void> {
  await getDb()('auth_users').where({ id })
    .whereNull('email_verified_at')
    .update({ email_verified_at: new Date().toISOString(),
      updated_at: new Date().toISOString() })
    .catch(async () => {
      // Column exists from migration 005; a pre-migration database in
      // a unit harness must not break sign-in over verification state.
      await getDb()('auth_users').where({ id })
        .update({ updated_at: new Date().toISOString() }).catch(() => undefined);
    });
}

/**
 * Seed the first admin from ADMIN_EMAIL / ADMIN_PASSWORD if configured and
 * the account does not exist yet. Never overwrites an existing password.
 */
export async function seedAdminFromEnv(): Promise<AuthUser | null> {
  const email = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD || '';
  if (!email || !password) return null;
  if (passwordTooLong(password)) {
    console.error(`[Cyverax Horus Shield] ADMIN_PASSWORD exceeds ${MAX_PASSWORD_LENGTH} characters; refusing to seed the admin account. Shorten it and restart.`);
    return null;
  }
  const existing = await findAuthUserByEmail(email);
  if (existing) return toAuthUser(existing);
  const admin = await createAuthUser({
    email,
    password,
    name: process.env.ADMIN_NAME || email.split('@')[0],
    role: 'admin',
    emailVerified: true,
  });
  console.log(`[Cyverax Horus Shield] Seeded admin account ${email} from ADMIN_EMAIL/ADMIN_PASSWORD.`);
  return admin;
}


// --- User management / MFA (RBAC workstream) ---
export async function listAuthUsers(): Promise<AuthUser[]> {
  const rows = await getDb()('auth_users').orderBy('created_at').select('*');
  return rows.map(toAuthUser);
}
export async function updateAuthUser(id: string, patch: {
  name?: string; role?: string; disabled?: boolean; instanceIds?: string[];
}): Promise<AuthUser | null> {
  const update: any = { updated_at: new Date().toISOString() };
  if (patch.name !== undefined) update.name = patch.name;
  if (patch.role !== undefined) update.role = patch.role;
  if (patch.disabled !== undefined) update.disabled = patch.disabled ? 1 : 0;
  if (patch.instanceIds !== undefined) update.instance_ids = JSON.stringify(patch.instanceIds);
  if (patch.role !== undefined || patch.disabled !== undefined || patch.instanceIds !== undefined) {
    const current = await findAuthUserById(id);
    update.token_version = Number(current?.tokenVersion || 0) + 1;
  }
  await getDb()('auth_users').where({ id }).update(update);
  return findAuthUserById(id);
}
export async function deleteAuthUser(id: string): Promise<boolean> {
  return (await getDb()('auth_users').where({ id }).delete()) > 0;
}
export async function setAuthUserPasswordById(id: string, password: string): Promise<boolean> {
  assertPasswordLength(password);
  const user = await findAuthUserById(id);
  return (await getDb()('auth_users').where({ id }).update({
    password_hash: await argon2.hash(password), updated_at: new Date().toISOString(),
    token_version: Number(user?.tokenVersion || 0) + 1,
  })) > 0;
}
/** Revoke every outstanding session for an account (logout, disable,
 *  role/tenant change, password change, MFA change). */
export async function revokeSessions(id: string): Promise<void> {
  const user = await findAuthUserById(id);
  if (!user) return;
  await getDb()('auth_users').where({ id }).update({
    token_version: Number(user.tokenVersion || 0) + 1,
    updated_at: new Date().toISOString(),
  });
}
export async function getMfaState(id: string): Promise<{
  secret: string | null; enabled: boolean; pendingSecret: string | null; lastCounter: number | null;
}> {
  const row = await getDb()('auth_users').where({ id }).first();
  return {
    secret: row?.mfa_secret || null, enabled: !!row?.mfa_enabled,
    pendingSecret: row?.mfa_pending_secret || null,
    lastCounter: row?.mfa_last_counter == null ? null : Number(row.mfa_last_counter),
  };
}
export async function setMfaSecret(id: string, secret: string | null, enabled: boolean): Promise<void> {
  await getDb()('auth_users').where({ id }).update({
    mfa_secret: secret, mfa_enabled: enabled ? 1 : 0,
    mfa_pending_secret: null,
    updated_at: new Date().toISOString(),
  });
  await revokeSessions(id);
}
export async function setMfaPendingSecret(id: string, secret: string): Promise<void> {
  await getDb()('auth_users').where({ id }).update({
    mfa_pending_secret: secret, updated_at: new Date().toISOString(),
  });
}
/** Verify a TOTP code AND consume its time step: replay is refused. */
export async function consumeTotp(id: string, secret: string, code: string): Promise<boolean> {
  const counter = totpCounter(secret, code);
  if (counter === null) return false;
  const updated = await getDb()('auth_users').where({ id })
    .where((qb: any) => qb.whereNull('mfa_last_counter').orWhere('mfa_last_counter', '<', counter))
    .update({ mfa_last_counter: counter, updated_at: new Date().toISOString() });
  return updated > 0;
}
