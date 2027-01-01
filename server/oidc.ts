import crypto from 'crypto';
import { createAuthUser, findAuthUserByEmail, findAuthUserById, issueToken, updateAuthUser, setSessionCookie, markEmailVerified, mfaEnrollmentRequired } from './auth';
import { putEphemeral, takeEphemeral } from './ephemeralStore';
import { readJsonCapped } from './security';
import { resolveSsoTenant, type TenantLookup } from './tenantClaim';

// ---------------------------------------------------------------------------
// Generic OpenID Connect SSO login (authorization code flow + PKCE).
//
// Works with any standards-compliant IdP (Microsoft Entra ID, Google
// Workspace, Okta, Auth0, Keycloak, ...) via OIDC discovery. Configuration
// is environment-only (operator-supplied credentials; nothing is baked in):
//
//   OIDC_ISSUER            e.g. https://login.microsoftonline.com/<tenant>/v2.0
//   OIDC_CLIENT_ID         client/application id registered at the IdP
//   OIDC_CLIENT_SECRET     client secret (confidential client)
//   OIDC_REDIRECT_URI      https://<console-host>/api/auth/oidc/callback
//                          (defaults to <PUBLIC_BASE_URL>/api/auth/oidc/callback)
//   OIDC_PROVIDER_NAME     label for the login button (default "SSO")
//   OIDC_ALLOWED_DOMAINS   comma list; if set, only these email domains may
//                          sign in via SSO
//   OIDC_JIT_PROVISIONING  "true" to auto-create an operator account on
//                          first SSO login (default off: the account must
//                          already exist, so SSO alone never grants access
//                          to a stranger the IdP happens to authenticate)
//   OIDC_ADMIN_GROUPS      comma list of IdP group names/ids; members get
//                          the admin role (existing admins are never
//                          demoted by SSO; group mapping only promotes /
//                          assigns on JIT creation)
//   OIDC_GROUPS_CLAIM      claim carrying groups (default "groups")
//
// Security properties:
//   - PKCE (S256) + state + nonce on every flow; state/nonce/verifier are
//     single-use, server-side, and expire in 10 minutes. Phase 20: pending
//     flows and exchange codes persist (hashed keys, encrypted values) in
//     the database, so a restart/replica mid-login neither invalidates the
//     flow nor resurrects a consumed code.
//   - The ID token is verified against the IdP JWKS (RS256/ES256), with
//     issuer, audience, expiry and nonce all checked. email_verified=false
//     is refused. Discovery document issuer must match OIDC_ISSUER exactly.
//   - Issuer/endpoints must be HTTPS (plain HTTP only for loopback, so a
//     local mock IdP can be used in tests/development).
//   - The local session token is never placed in a URL: the callback
//     redirects with a single-use 60-second exchange code that the login
//     page swaps for the session via POST.
//   - Disabled local accounts stay disabled; ALLOWED_USER_EMAILS gating in
//     server.ts is applied by the caller deps exactly as for password login.
// ---------------------------------------------------------------------------

export interface OidcDeps {
  allowedUserEmails: string[];
  normalizeRole: (role: string) => string;
  ensureDirectoryUser: (account: any, roleId: string) => void;
  audit: (req: any, action: string, detail?: any) => void;
  tenantLookup?: TenantLookup;
}

interface OidcConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  providerName: string;
  allowedDomains: string[];
  jitProvisioning: boolean;
  adminGroups: string[];
  groupsClaim: string;
}

function isLoopback(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';
}

function safeUrl(raw: string): URL | null {
  try {
    const u = new URL(raw);
    if (u.protocol === 'https:') return u;
    if (u.protocol === 'http:' && isLoopback(u.hostname)) return u;
    return null;
  } catch {
    return null;
  }
}

function oidcConfig(): OidcConfig | null {
  const issuer = (process.env.OIDC_ISSUER || '').trim().replace(/\/+$/, '');
  const clientId = (process.env.OIDC_CLIENT_ID || '').trim();
  const clientSecret = process.env.OIDC_CLIENT_SECRET || '';
  if (!issuer || !clientId || !clientSecret) return null;
  if (!safeUrl(issuer)) return null;
  let redirectUri = (process.env.OIDC_REDIRECT_URI || '').trim();
  if (!redirectUri && process.env.PUBLIC_BASE_URL) {
    redirectUri = `${process.env.PUBLIC_BASE_URL.trim().replace(/\/+$/, '')}/api/auth/oidc/callback`;
  }
  if (!redirectUri || !safeUrl(redirectUri)) return null;
  const list = (v?: string) => (v || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  return {
    issuer,
    clientId,
    clientSecret,
    redirectUri,
    providerName: (process.env.OIDC_PROVIDER_NAME || 'SSO').trim().slice(0, 60) || 'SSO',
    allowedDomains: list(process.env.OIDC_ALLOWED_DOMAINS),
    jitProvisioning: /^(true|1|yes)$/i.test(process.env.OIDC_JIT_PROVISIONING || ''),
    adminGroups: list(process.env.OIDC_ADMIN_GROUPS),
    groupsClaim: (process.env.OIDC_GROUPS_CLAIM || 'groups').trim() || 'groups',
  };
}

interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}

let discoveryCache: { issuer: string; doc: Discovery; at: number } | null = null;
let jwksCache: { uri: string; keys: any[]; at: number } | null = null;

async function fetchJson(url: string, init?: any): Promise<any> {
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(10000), redirect: 'error' });
  // Phase 38: discovery/JWKS/token bodies are capped while streaming;
  // a compromised/misbehaving IdP cannot OOM the console with a huge
  // chunked response (res.json() buffered without limit).
  const data = await readJsonCapped(res, 1_000_000).catch(() => null);
  if (!res.ok) throw new Error(`IdP request failed (${res.status})`);
  if (data === null) throw new Error('IdP response was not valid JSON within the size cap');
  return data;
}

async function discover(cfg: OidcConfig): Promise<Discovery> {
  if (discoveryCache && discoveryCache.issuer === cfg.issuer && Date.now() - discoveryCache.at < 3600_000) {
    return discoveryCache.doc;
  }
  const doc = await fetchJson(`${cfg.issuer}/.well-known/openid-configuration`);
  if (String(doc.issuer || '').replace(/\/+$/, '') !== cfg.issuer) {
    throw new Error('IdP discovery issuer mismatch');
  }
  for (const field of ['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as const) {
    if (!doc[field] || !safeUrl(String(doc[field]))) throw new Error(`IdP discovery has no safe ${field}`);
  }
  discoveryCache = { issuer: cfg.issuer, doc, at: Date.now() };
  return doc;
}

async function jwks(uri: string, force = false): Promise<any[]> {
  if (!force && jwksCache && jwksCache.uri === uri && Date.now() - jwksCache.at < 3600_000) {
    return jwksCache.keys;
  }
  const doc = await fetchJson(uri);
  const keys = Array.isArray(doc.keys) ? doc.keys : [];
  if (!keys.length) throw new Error('IdP JWKS is empty');
  jwksCache = { uri, keys, at: Date.now() };
  return keys;
}

function b64urlJson(segment: string): any {
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
}

async function verifyIdToken(cfg: OidcConfig, doc: Discovery, idToken: string, expectedNonce: string): Promise<any> {
  const parts = String(idToken || '').split('.');
  if (parts.length !== 3) throw new Error('Malformed ID token');
  const header = b64urlJson(parts[0]);
  const alg = String(header.alg || '');
  if (!['RS256', 'ES256'].includes(alg)) throw new Error(`Unsupported ID token alg ${alg}`);
  let keys = await jwks(doc.jwks_uri);
  let jwk = keys.find((k) => k.kid === header.kid) || (keys.length === 1 ? keys[0] : null);
  if (!jwk) {
    keys = await jwks(doc.jwks_uri, true); // key rotation: refetch once
    jwk = keys.find((k) => k.kid === header.kid) || null;
  }
  if (!jwk) throw new Error('ID token signing key not found in JWKS');
  const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' } as any);
  const signed = Buffer.from(`${parts[0]}.${parts[1]}`);
  const signature = Buffer.from(parts[2], 'base64url');
  const ok = alg === 'RS256'
    ? crypto.verify('sha256', signed, { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, signature)
    : crypto.verify('sha256', signed, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature);
  if (!ok) throw new Error('ID token signature verification failed');
  const claims = b64urlJson(parts[1]);
  const now = Math.floor(Date.now() / 1000);
  if (String(claims.iss || '').replace(/\/+$/, '') !== cfg.issuer) throw new Error('ID token issuer mismatch');
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(cfg.clientId)) throw new Error('ID token audience mismatch');
  if (typeof claims.exp !== 'number' || claims.exp < now - 60) throw new Error('ID token expired');
  if (typeof claims.iat === 'number' && claims.iat > now + 300) throw new Error('ID token issued in the future');
  if (claims.nonce !== expectedNonce) throw new Error('ID token nonce mismatch');
  return claims;
}

interface PendingFlow { nonce: string; verifier: string }
const OIDC_FLOWS_KEY = 'p20.oidcFlows';
const OIDC_EXCHANGE_KEY = 'p20.oidcExchange';

export function registerOidc(app: any, deps: OidcDeps): void {
  app.get('/api/auth/oidc/status', (_req: any, res: any) => {
    const cfg = oidcConfig();
    res.json({ configured: !!cfg, providerName: cfg?.providerName || null, flowsPersisted: true });
  });

  app.get('/api/auth/oidc/start', async (_req: any, res: any) => {
    const cfg = oidcConfig();
    if (!cfg) return res.status(501).json({ error: 'SSO is not configured on this server (OIDC_ISSUER / OIDC_CLIENT_ID / OIDC_CLIENT_SECRET / OIDC_REDIRECT_URI).' });
    try {
      const doc = await discover(cfg);
      const state = crypto.randomBytes(32).toString('base64url');
      const nonce = crypto.randomBytes(32).toString('base64url');
      const verifier = crypto.randomBytes(48).toString('base64url');
      const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
      await putEphemeral(OIDC_FLOWS_KEY, state, { nonce, verifier } as PendingFlow, 10 * 60_000);
      const url = new URL(doc.authorization_endpoint);
      url.searchParams.set('response_type', 'code');
      url.searchParams.set('client_id', cfg.clientId);
      url.searchParams.set('redirect_uri', cfg.redirectUri);
      url.searchParams.set('scope', 'openid email profile');
      url.searchParams.set('state', state);
      url.searchParams.set('nonce', nonce);
      url.searchParams.set('code_challenge', challenge);
      url.searchParams.set('code_challenge_method', 'S256');
      return res.redirect(302, url.toString());
    } catch (e: any) {
      return res.status(502).json({ error: `SSO provider unreachable: ${e.message}` });
    }
  });

  app.get('/api/auth/oidc/callback', async (req: any, res: any) => {
    const fail = (message: string) => res.redirect(302, `/?sso_error=${encodeURIComponent(message)}`);
    const cfg = oidcConfig();
    if (!cfg) return fail('SSO is not configured on this server.');
    const state = String(req.query?.state || '');
    const code = String(req.query?.code || '');
    // Single-use, whatever happens next (persisted: consumed across
    // restarts/replicas too).
    const flow = state ? await takeEphemeral<PendingFlow>(OIDC_FLOWS_KEY, state) : null;
    if (!flow || !code) return fail('SSO sign-in expired or was tampered with. Please try again.');
    try {
      const doc = await discover(cfg);
      const tokenRes = await fetchJson(doc.token_endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${Buffer.from(`${cfg.clientId}:${cfg.clientSecret}`).toString('base64')}`,
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          redirect_uri: cfg.redirectUri,
          code_verifier: flow.verifier,
        }).toString(),
      });
      const claims = await verifyIdToken(cfg, doc, tokenRes.id_token, flow.nonce);
      const email = String(claims.email || '').trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return fail('SSO provider did not return a usable email address.');
      if (claims.email_verified === false) return fail('SSO provider reports this email address as unverified.');
      const domain = email.split('@')[1];
      if (cfg.allowedDomains.length && !cfg.allowedDomains.includes(domain)) {
        return fail('This email domain is not allowed to sign in via SSO.');
      }
      if (deps.allowedUserEmails.length && !deps.allowedUserEmails.includes(email)) {
        return fail('Forbidden: account is not an authorized operator');
      }
      const groupsRaw = claims[cfg.groupsClaim];
      const groups = (Array.isArray(groupsRaw) ? groupsRaw : groupsRaw ? [groupsRaw] : [])
        .map((g: any) => String(g).toLowerCase());
      const inAdminGroup = cfg.adminGroups.length > 0 && groups.some((g) => cfg.adminGroups.includes(g));

      // Phase 68: signed tenant claim decides landing workspace.
      const tenantClaimName = (process.env.OIDC_TENANT_CLAIM || 'horus_tenant').trim() || 'horus_tenant';
      const tenantClaim = claims[tenantClaimName] ?? claims.horus_tenant ?? claims.tenant_id;
      let row = await findAuthUserByEmail(email);
      const existingIds = row ? await findAuthUserById(row.id).then(a => a?.instanceIds ?? []) : null;
      const tenant = resolveSsoTenant({ claim: tenantClaim, existingInstanceIds: existingIds, tenantLookup: deps.tenantLookup });
      if (!tenant.ok) {
        deps.audit(req, 'auth.oidc.tenant-refused', `${email}: ${tenant.error}`);
        return fail(tenant.error!);
      }
      if (!row) {
        if (!cfg.jitProvisioning) {
          return fail('No operator account exists for this SSO identity. Ask an administrator to create one first.');
        }
        const created = await createAuthUser({
          email,
          // Random unusable password: SSO accounts sign in via the IdP;
          // a local password can be set later by an admin if ever needed.
          password: crypto.randomBytes(48).toString('base64url'),
          name: String(claims.name || email.split('@')[0]).slice(0, 120),
          role: inAdminGroup ? 'admin' : 'operator',
          instanceIds: tenant.instanceIds,
          // Phase 57: an IdP email_verified=true claim proves the
          // address (false is refused above); absent claim = unverified.
          emailVerified: claims.email_verified === true,
        });
        deps.ensureDirectoryUser(created, inAdminGroup ? 'r1' : 'r2');
        row = await findAuthUserByEmail(email);
      }
      if (!row || row.disabled) return fail('This operator account is disabled.');
      let account = await findAuthUserById(row.id);
      if (!account) return fail('Operator account lookup failed.');
      if (inAdminGroup && deps.normalizeRole(account.role) !== 'admin') {
        account = (await updateAuthUser(account.id, { role: 'admin' })) || account;
        deps.audit(req, 'auth.oidc.admin-group-promotion', email);
      }
      if (claims.email_verified === true && !account.emailVerified) {
        await markEmailVerified(account.id);
        account = { ...account, emailVerified: true };
      }
      const token = await issueToken(account);
      const exchangeCode = crypto.randomBytes(32).toString('base64url');
      await putEphemeral(OIDC_EXCHANGE_KEY, exchangeCode, {
        token,
        user: {
          email: account.email, name: account.name, uid: account.id,
          role: deps.normalizeRole(account.role),
          instanceIds: tenant.instanceIds, landingInstanceId: tenant.landingInstanceId,
          mfaEnabled: !!account.mfaEnabled,
          emailVerified: !!account.emailVerified,
          mfaEnrollmentRequired: mfaEnrollmentRequired({ role: deps.normalizeRole(account.role), mfaEnabled: !!account.mfaEnabled }),
        },
      }, 60_000);
      deps.audit(req, 'auth.oidc.login', `${email} via ${cfg.providerName} tenant=${tenant.landingInstanceId}`);
      return res.redirect(302, `/?sso_code=${encodeURIComponent(exchangeCode)}`);
    } catch (e: any) {
      return fail(`SSO sign-in failed: ${e.message}`);
    }
  });

  app.post('/api/auth/oidc/exchange', async (req: any, res: any) => {
    const code = String(req.body?.code || '');
    const entry = code
      ? await takeEphemeral<{ token: string; user: any }>(OIDC_EXCHANGE_KEY, code)
      : null; // single-use, persisted
    if (!entry) return res.status(401).json({ error: 'SSO exchange code is invalid or expired. Please sign in again.' });
    setSessionCookie(req, res, entry.token);
    return res.json({ token: entry.token, user: entry.user });
  });
}
