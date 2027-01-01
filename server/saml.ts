import crypto from 'crypto';
import { SAML } from '@node-saml/node-saml';
import { createAuthUser, findAuthUserByEmail, findAuthUserById, issueToken, revokeSessions, updateAuthUser, verifyToken, setSessionCookie, sessionCookieToken, mfaEnrollmentRequired } from './auth';
import type { OidcDeps } from './oidc';
import { resolveSsoTenant } from './tenantClaim';
import { getStateValue, setStateValue } from './db/stateStore';
import {
  getEphemeral, putEphemeral, putEphemeralIfAbsent,
  takeEphemeral,
} from './ephemeralStore';

// ---------------------------------------------------------------------------
// SAML 2.0 service-provider (SP) login, SP-initiated only.
//
// Works with enterprise IdPs (Microsoft Entra ID, Okta, Ping, AD FS,
// Keycloak, Google Workspace SAML, ...) using the maintained
// @node-saml/node-saml library for XML signature verification -- SAML
// canonicalization/signature checking is never hand-rolled here.
// Configuration is environment-only (operator-supplied; nothing baked in):
//
//   SAML_ENTRY_POINT       IdP SSO URL (HTTP-Redirect binding)
//   SAML_IDP_ENTITY_ID     IdP entity ID / issuer (assertions from any
//                          other issuer are refused)
//   SAML_IDP_CERT          IdP signing certificate (PEM, or bare base64;
//                          literal "\n" escapes are accepted)
//   SAML_SP_ENTITY_ID      this console's entity ID / audience
//                          (default: <PUBLIC_BASE_URL>/api/auth/saml/metadata)
//   SAML_CALLBACK_URL      ACS URL (default
//                          <PUBLIC_BASE_URL>/api/auth/saml/callback)
//   SAML_PROVIDER_NAME     label for the login button (default "SAML SSO")
//   SAML_ALLOWED_DOMAINS   comma list; only these email domains may sign in
//   SAML_JIT_PROVISIONING  "true" to auto-create an operator on first login
//                          (default off, same rule as OIDC)
//   SAML_ADMIN_GROUPS      comma list of group attribute values -> admin
//   SAML_GROUPS_ATTRIBUTE  attribute carrying groups (default "groups";
//                          common IdP claim URIs are also checked)
//   SAML_EMAIL_ATTRIBUTE   attribute carrying the email (default: NameID,
//                          then common mail claim URIs)
//   SAML_NAME_ATTRIBUTE    attribute carrying the display name
//   SAML_SP_PRIVATE_KEY    SP signing key (PEM or bare base64, literal
//                          "\n" escapes accepted). When set, AuthnRequests
//                          are signed (HTTP-Redirect binding, RSA-SHA256)
//                          for IdPs that mandate signed requests.
//   SAML_SP_CERT           SP signing certificate (PEM or bare base64);
//                          advertised in SP metadata so the IdP can verify.
//                          Required with SAML_SP_PRIVATE_KEY.
//   SAML_SP_ENCRYPTION_KEY SP decryption private key (PEM or bare
//                          base64). When set with its cert, encrypted
//                          assertions (EncryptedAssertion) are accepted
//                          and decrypted; the signed assertion inside
//                          is still signature/issuer/audience checked.
//   SAML_SP_ENCRYPTION_CERT SP encryption certificate, advertised in
//                          SP metadata (KeyDescriptor use="encryption")
//                          so the IdP encrypts to it. Required with
//                          SAML_SP_ENCRYPTION_KEY.
//   SAML_REQUIRE_ENCRYPTED_ASSERTIONS
//                          "true" refuses plaintext assertions -- only
//                          EncryptedAssertion responses sign in.
//                          Requires the encryption key pair.
//   SAML_SLO_URL           IdP Single Logout endpoint (HTTP-Redirect
//                          binding). Enables SP-initiated logout
//                          (POST /api/auth/saml/logout returns the IdP
//                          logout URL after revoking local sessions)
//                          and IdP-initiated logout at the SLO callback.
//   SAML_SLO_CALLBACK_URL  this console's SLO endpoint (default
//                          <PUBLIC_BASE_URL>/api/auth/saml/slo, else
//                          derived from the ACS URL origin); advertised
//                          in SP metadata as SingleLogoutService.
//
// Security properties:
//   - Signed assertions are REQUIRED (wantAssertionsSigned); the audience
//     must be this SP, conditions/clock skew are checked by the library,
//     and the assertion issuer must equal SAML_IDP_ENTITY_ID.
//   - validateInResponseTo = always: only responses to AuthnRequests this
//     process issued are accepted (IdP-initiated SSO is refused -- an
//     unsolicited assertion is a replay/CSRF vector). Request IDs and
//     assertion IDs are single-use (replay protection), 10-minute expiry.
//   - Entry point / callback must be HTTPS (plain HTTP only for loopback,
//     so a local mock IdP can be used in tests/development).
//   - The local session token is never placed in a URL: the ACS redirects
//     with a single-use 60-second exchange code, exactly like OIDC.
//   - Disabled local accounts stay disabled; ALLOWED_USER_EMAILS gating is
//     applied exactly as for password/OIDC login.
//   - SP metadata is served at GET /api/auth/saml/metadata for IdP setup.
//   - Encrypted assertions (Phase 17A): decryption happens inside
//     @node-saml/node-saml (xml-encryption); a plaintext assertion is
//     refused when SAML_REQUIRE_ENCRYPTED_ASSERTIONS=true, and an
//     encrypted assertion with no decryption key configured fails
//     closed. Encryption never substitutes for the assertion signature.
//   - Single Logout (Phase 17A): SP-initiated via an authenticated
//     POST that revokes every local session first, then hands back the
//     signed (when an SP key is configured) IdP LogoutRequest URL with
//     the NameID/SessionIndex captured at login. IdP-initiated
//     LogoutRequests (Redirect or POST binding) must carry a valid IdP
//     signature -- unsigned logout messages are refused -- and revoke
//     that account's local sessions before the LogoutResponse is sent.
//     LogoutResponses must be signed and answer a LogoutRequest this
//     process issued (InResponseTo is single-use).
//   Phase 19: SAML session bindings persist in the database
//   (app_state), so SP-initiated logout keeps its SessionIndex across
//   restarts and replicas. Honest limits: no encrypted NameID in
//   LogoutRequests, no SOAP/front-channel multi-SP propagation beyond
//   the IdP's own handling.
// ---------------------------------------------------------------------------

function isLoopback(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';
}
function safeUrl(raw: string): URL | null {
  try {
    const u = new URL(raw);
    if (u.protocol === 'https:') return u;
    if (u.protocol === 'http:' && isLoopback(u.hostname)) return u;
    return null;
  } catch { return null; }
}

interface SamlConfig {
  entryPoint: string;
  idpEntityId: string;
  idpCert: string;
  spEntityId: string;
  callbackUrl: string;
  providerName: string;
  allowedDomains: string[];
  jitProvisioning: boolean;
  adminGroups: string[];
  groupsAttribute: string;
  emailAttribute: string;
  nameAttribute: string;
  spPrivateKey: string;
  spCert: string;
  spEncryptionKey: string;
  spEncryptionCert: string;
  requireEncryptedAssertions: boolean;
  sloUrl: string;
  sloCallbackUrl: string;
}

function samlConfig(): SamlConfig | null {
  const entryPoint = (process.env.SAML_ENTRY_POINT || '').trim();
  const idpEntityId = (process.env.SAML_IDP_ENTITY_ID || '').trim();
  const idpCert = (process.env.SAML_IDP_CERT || '').trim();
  if (!entryPoint || !idpEntityId || !idpCert) return null;
  if (!safeUrl(entryPoint)) return null;
  const base = (process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');
  const callbackUrl = (process.env.SAML_CALLBACK_URL || '').trim() ||
    (base ? `${base}/api/auth/saml/callback` : '');
  if (!callbackUrl || !safeUrl(callbackUrl)) return null;
  const spEntityId = (process.env.SAML_SP_ENTITY_ID || '').trim() ||
    (base ? `${base}/api/auth/saml/metadata` : callbackUrl);
  const list = (v?: string) => (v || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  // Signing is all-or-nothing: a key without its cert (or vice versa)
  // would silently produce unsigned/unverifiable requests, so the whole
  // SAML config is refused until both are set.
  const hasSpKey = !!(process.env.SAML_SP_PRIVATE_KEY || '').trim();
  const hasSpCert = !!(process.env.SAML_SP_CERT || '').trim();
  if (hasSpKey !== hasSpCert) return null;
  // Encryption is all-or-nothing the same way: a decryption key whose
  // cert is never advertised (or a cert with no key behind it) would
  // make the IdP encrypt assertions this SP cannot read.
  const hasEncKey = !!(process.env.SAML_SP_ENCRYPTION_KEY || '').trim();
  const hasEncCert = !!(process.env.SAML_SP_ENCRYPTION_CERT || '').trim();
  if (hasEncKey !== hasEncCert) return null;
  const requireEncryptedAssertions =
    /^(true|1|yes)$/i.test(process.env.SAML_REQUIRE_ENCRYPTED_ASSERTIONS || '');
  // Requiring encryption without a decryption key would refuse every
  // login; refuse the config instead so the misconfiguration is loud.
  if (requireEncryptedAssertions && !hasEncKey) return null;
  const sloUrl = (process.env.SAML_SLO_URL || '').trim();
  if (sloUrl && !safeUrl(sloUrl)) return null;
  let sloCallbackUrl = '';
  if (sloUrl) {
    sloCallbackUrl = (process.env.SAML_SLO_CALLBACK_URL || '').trim() ||
      (base ? `${base}/api/auth/saml/slo`
        : `${new URL(callbackUrl).origin}/api/auth/saml/slo`);
    if (!safeUrl(sloCallbackUrl)) return null;
  }
  return {
    entryPoint, idpEntityId,
    idpCert: idpCert.replace(/\\n/g, '\n'),
    spEntityId, callbackUrl,
    providerName: (process.env.SAML_PROVIDER_NAME || 'SAML SSO').trim().slice(0, 60) || 'SAML SSO',
    allowedDomains: list(process.env.SAML_ALLOWED_DOMAINS),
    jitProvisioning: /^(true|1|yes)$/i.test(process.env.SAML_JIT_PROVISIONING || ''),
    adminGroups: list(process.env.SAML_ADMIN_GROUPS),
    groupsAttribute: (process.env.SAML_GROUPS_ATTRIBUTE || 'groups').trim() || 'groups',
    emailAttribute: (process.env.SAML_EMAIL_ATTRIBUTE || '').trim(),
    nameAttribute: (process.env.SAML_NAME_ATTRIBUTE || '').trim(),
    spPrivateKey: (process.env.SAML_SP_PRIVATE_KEY || '').trim().replace(/\\n/g, '\n'),
    spCert: (process.env.SAML_SP_CERT || '').trim().replace(/\\n/g, '\n'),
    spEncryptionKey: (process.env.SAML_SP_ENCRYPTION_KEY || '').trim().replace(/\\n/g, '\n'),
    spEncryptionCert: (process.env.SAML_SP_ENCRYPTION_CERT || '').trim().replace(/\\n/g, '\n'),
    requireEncryptedAssertions,
    sloUrl,
    sloCallbackUrl,
  };
}

// Single-use request/assertion ID store. Phase 20: persisted in
// app_state (hashed keys, encrypted values; server/ephemeralStore.ts),
// so an in-flight login survives a restart/replica hop and a replayed
// assertion is still refused after a restart inside its validity
// window. Previously in-memory: a restart invalidated in-flight logins
// (fail-safe, but disruptive, and replay protection reset with it).
const SAML_REPLAY_KEY = 'p20.samlReplay';
const SAML_EXCHANGE_KEY = 'p20.samlExchange';
class PersistedCacheProvider {
  async saveAsync(key: string, value: string) {
    const createdAt = Date.now();
    await putEphemeral(SAML_REPLAY_KEY, key, value, 10 * 60_000, 5000);
    return { value, createdAt };
  }
  async getAsync(key: string) {
    return getEphemeral<string>(SAML_REPLAY_KEY, key, 5000);
  }
  async removeAsync(key: string | null) {
    if (!key) return null;
    return takeEphemeral<string>(SAML_REPLAY_KEY, key, 5000);
  }
  async consumeAsync(key: string) { return this.removeAsync(key); }
  async saveIfAbsentAsync(key: string, value: string, expiresAtMs: number) {
    // Fail closed: false (already seen, or database unavailable) makes
    // node-saml refuse the assertion as a replay.
    return putEphemeralIfAbsent(SAML_REPLAY_KEY, key, value, expiresAtMs, 5000);
  }
}
const cacheProvider = new PersistedCacheProvider();

function samlClient(cfg: SamlConfig): SAML {
  return new SAML({
    entryPoint: cfg.entryPoint,
    issuer: cfg.spEntityId,
    callbackUrl: cfg.callbackUrl,
    idpCert: cfg.idpCert,
    audience: cfg.spEntityId,
    wantAssertionsSigned: true,
    wantAuthnResponseSigned: false,
    validateInResponseTo: 'always' as any,
    rejectReplayedAssertions: true,
    cacheProvider: cacheProvider as any,
    acceptedClockSkewMs: 60_000,
    identifierFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    disableRequestedAuthnContext: true,
    ...(cfg.spPrivateKey ? {
      privateKey: cfg.spPrivateKey,
      signatureAlgorithm: 'sha256',
      digestAlgorithm: 'sha256',
    } : {}),
    ...(cfg.spEncryptionKey ? { decryptionPvk: cfg.spEncryptionKey } : {}),
    ...(cfg.sloUrl ? {
      logoutUrl: cfg.sloUrl,
      logoutCallbackUrl: cfg.sloCallbackUrl,
    } : {}),
  } as any);
}


// SAML session bindings captured at login for Single Logout: the
// NameID + SessionIndex the IdP issued, keyed by local account id.
// Phase 19: persisted in app_state (loaded fresh on every use, so a
// restart or a second replica still sends SessionIndex on SP-initiated
// logout; previously in-memory and forgotten on restart). 12h expiry
// matches the session token TTL default; expired bindings are pruned
// on every read/write and never used. Mutations are serialized in
// process; concurrent replicas could last-write-wins a binding, which
// only degrades that logout to NameID-only -- local revocation is
// unaffected either way.
interface SamlSessionBinding {
  userId: string; email: string; nameID: string;
  nameIDFormat: string; sessionIndex: string; expiresAt: number;
}
const SAML_SESSIONS_KEY = 'p19.samlSessions';
const SAML_SESSIONS_CAP = 2000;
let samlBindingQueue: Promise<unknown> = Promise.resolve();
function validBinding(v: any): v is SamlSessionBinding {
  return !!v && typeof v.userId === 'string' && !!v.userId &&
    typeof v.email === 'string' && typeof v.nameID === 'string' &&
    typeof v.nameIDFormat === 'string' &&
    typeof v.sessionIndex === 'string' &&
    typeof v.expiresAt === 'number' && v.expiresAt > Date.now();
}
async function loadSamlBindings(): Promise<SamlSessionBinding[]> {
  const stored = await getStateValue<any>(SAML_SESSIONS_KEY).catch(() => null);
  const list = Array.isArray(stored) ? stored.filter(validBinding) : [];
  return list.slice(-SAML_SESSIONS_CAP);
}
function mutateSamlBindings<T>(
  fn: (list: SamlSessionBinding[]) => { list: SamlSessionBinding[]; result: T },
): Promise<T> {
  const run = async (): Promise<T> => {
    const { list, result } = fn(await loadSamlBindings());
    await setStateValue(SAML_SESSIONS_KEY, list.slice(-SAML_SESSIONS_CAP));
    return result;
  };
  const p = samlBindingQueue.catch(() => undefined).then(run);
  samlBindingQueue = p;
  return p;
}
async function putSamlBinding(binding: SamlSessionBinding): Promise<void> {
  await mutateSamlBindings((list) => ({
    list: [...list.filter((b) => b.userId !== binding.userId), binding],
    result: undefined,
  })).catch(() => { /* binding loss degrades SLO to NameID-only */ });
}
async function takeSamlBinding(userId: string): Promise<SamlSessionBinding | null> {
  return mutateSamlBindings((list) => ({
    list: list.filter((b) => b.userId !== userId),
    result: list.find((b) => b.userId === userId) || null,
  })).catch(() => null);
}
async function bindingForNameId(nameID: string): Promise<SamlSessionBinding | null> {
  const wanted = String(nameID || '').trim().toLowerCase();
  const list = await loadSamlBindings();
  return list.find((b) => b.nameID.toLowerCase() === wanted ||
    b.email === wanted) || null;
}
async function deleteSamlBinding(userId: string): Promise<void> {
  await mutateSamlBindings((list) => ({
    list: list.filter((b) => b.userId !== userId), result: undefined,
  })).catch(() => { /* expired bindings prune themselves */ });
}

const EMAIL_ATTRS = [
  'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
  'urn:oid:0.9.2342.19200300.100.1.3', 'mail', 'email', 'emailAddress',
];
const NAME_ATTRS = [
  'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
  'urn:oid:2.5.4.3', 'displayName', 'name', 'cn',
];
const GROUP_ATTRS = [
  'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups',
  'http://schemas.xmlsoap.org/claims/Group', 'groups', 'memberOf', 'Group',
];
function attrValues(profile: any, names: string[]): string[] {
  for (const n of names) {
    const v = profile?.[n];
    if (v === undefined || v === null || v === '') continue;
    return (Array.isArray(v) ? v : [v]).map((x) => String(x));
  }
  return [];
}

export function registerSaml(app: any, deps: OidcDeps): void {
  app.get('/api/auth/saml/status', (_req: any, res: any) => {
    const cfg = samlConfig();
    res.json({
      configured: !!cfg, providerName: cfg?.providerName || null,
      signedAuthnRequests: !!cfg?.spPrivateKey,
      encryptedAssertions: !!cfg?.spEncryptionKey,
      requireEncryptedAssertions: !!cfg?.requireEncryptedAssertions,
      singleLogout: !!cfg?.sloUrl,
      sessionBindingsPersisted: true,
      replayCachePersisted: true,
    });
  });

  app.get('/api/auth/saml/metadata', (_req: any, res: any) => {
    const cfg = samlConfig();
    if (!cfg) return res.status(501).json({ error: 'SAML SSO is not configured on this server (SAML_ENTRY_POINT / SAML_IDP_ENTITY_ID / SAML_IDP_CERT).' });
    try {
      const xml = samlClient(cfg).generateServiceProviderMetadata(
        cfg.spEncryptionCert || null, cfg.spCert || null);
      res.setHeader('Content-Type', 'application/samlmetadata+xml');
      return res.send(xml);
    } catch (e: any) {
      return res.status(500).json({ error: `SAML metadata generation failed: ${e.message}` });
    }
  });

  app.get('/api/auth/saml/start', async (_req: any, res: any) => {
    const cfg = samlConfig();
    if (!cfg) return res.status(501).json({ error: 'SAML SSO is not configured on this server (SAML_ENTRY_POINT / SAML_IDP_ENTITY_ID / SAML_IDP_CERT).' });
    try {
      const relayState = crypto.randomBytes(24).toString('base64url');
      const url = await samlClient(cfg).getAuthorizeUrlAsync(relayState, undefined, {});
      return res.redirect(302, url);
    } catch (e: any) {
      return res.status(502).json({ error: `SAML sign-in could not start: ${e.message}` });
    }
  });

  // Assertion Consumer Service: the IdP POSTs the signed response here.
  app.post('/api/auth/saml/callback', async (req: any, res: any) => {
    const fail = (message: string) => res.redirect(302, `/?sso_error=${encodeURIComponent(message)}`);
    const cfg = samlConfig();
    if (!cfg) return fail('SAML SSO is not configured on this server.');
    const samlResponse = String(req.body?.SAMLResponse || '');
    if (!samlResponse || samlResponse.length > 512_000) {
      return fail('SAML sign-in failed: missing or oversized response.');
    }
    try {
      if (cfg.requireEncryptedAssertions) {
        // Presence check only -- decryption + signature verification
        // still happen inside the library below. A plaintext assertion
        // (or an encrypted NameID alone) does not satisfy the policy.
        const rawXml = Buffer.from(samlResponse, 'base64').toString('utf8');
        if (!/<(?:[A-Za-z0-9_-]+:)?EncryptedAssertion[\s>]/.test(rawXml))
          return fail('SAML sign-in failed: this server requires encrypted assertions.');
      }
      const { profile } = await samlClient(cfg).validatePostResponseAsync({ SAMLResponse: samlResponse });
      if (!profile) return fail('SAML sign-in failed: no assertion profile.');
      if (String((profile as any).issuer || '') !== cfg.idpEntityId) {
        return fail('SAML sign-in failed: assertion issuer does not match the configured IdP.');
      }
      const email = (attrValues(profile, cfg.emailAttribute ? [cfg.emailAttribute] : EMAIL_ATTRS)[0] ||
        String((profile as any).nameID || '')).trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
        return fail('SAML provider did not return a usable email address (NameID or mail attribute).');
      }
      const domain = email.split('@')[1];
      if (cfg.allowedDomains.length && !cfg.allowedDomains.includes(domain)) {
        return fail('This email domain is not allowed to sign in via SAML SSO.');
      }
      if (deps.allowedUserEmails.length && !deps.allowedUserEmails.includes(email)) {
        return fail('Forbidden: account is not an authorized operator');
      }
      const groups = attrValues(profile, [cfg.groupsAttribute, ...GROUP_ATTRS])
        .map((g) => g.toLowerCase());
      const inAdminGroup = cfg.adminGroups.length > 0 && groups.some((g) => cfg.adminGroups.includes(g));
      const displayName = attrValues(profile, cfg.nameAttribute ? [cfg.nameAttribute] : NAME_ATTRS)[0] || '';

      const tenantAttr = (process.env.SAML_TENANT_ATTRIBUTE || 'horus_tenant').trim() || 'horus_tenant';
      const tenantClaim = attrValues(profile, [tenantAttr, 'horus_tenant', 'tenant_id'])[0] || '';
      let row = await findAuthUserByEmail(email);
      const existingIds = row ? await findAuthUserById(row.id).then(a => a?.instanceIds ?? []) : null;
      const tenant = resolveSsoTenant({ claim: tenantClaim, existingInstanceIds: existingIds, tenantLookup: deps.tenantLookup });
      if (!tenant.ok) {
        deps.audit(req, 'auth.saml.tenant-refused', `${email}: ${tenant.error}`);
        return fail(tenant.error!);
      }
      if (!row) {
        if (!cfg.jitProvisioning) {
          return fail('No operator account exists for this SAML identity. Ask an administrator to create one first.');
        }
        const created = await createAuthUser({
          email,
          password: crypto.randomBytes(48).toString('base64url'),
          name: (displayName || email.split('@')[0]).slice(0, 120),
          role: inAdminGroup ? 'admin' : 'operator',
          instanceIds: tenant.instanceIds,
        });
        deps.ensureDirectoryUser(created, inAdminGroup ? 'r1' : 'r2');
        row = await findAuthUserByEmail(email);
      }
      if (!row || row.disabled) return fail('This operator account is disabled.');
      let account = await findAuthUserById(row.id);
      if (!account) return fail('Operator account lookup failed.');
      if (inAdminGroup && deps.normalizeRole(account.role) !== 'admin') {
        account = (await updateAuthUser(account.id, { role: 'admin' })) || account;
        deps.audit(req, 'auth.saml.admin-group-promotion', email);
      }
      const token = await issueToken(account);
      // Capture the IdP session binding for Single Logout (persisted).
      await putSamlBinding({
        userId: account.id, email: account.email.toLowerCase(),
        nameID: String((profile as any).nameID || email),
        nameIDFormat: String((profile as any).nameIDFormat ||
          'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'),
        sessionIndex: String((profile as any).sessionIndex || ''),
        expiresAt: Date.now() + 12 * 3600_000,
      });
      const exchangeCode = crypto.randomBytes(32).toString('base64url');
      await putEphemeral(SAML_EXCHANGE_KEY, exchangeCode, {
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
      deps.audit(req, 'auth.saml.login', `${email} via ${cfg.providerName} tenant=${tenant.landingInstanceId}`);
      return res.redirect(302, `/?sso_code=${encodeURIComponent(exchangeCode)}`);
    } catch (e: any) {
      return fail(`SAML sign-in failed: ${String(e.message || e).slice(0, 200)}`);
    }
  });

  // SP-initiated Single Logout. This route sits under the public
  // /auth/saml/ prefix (the IdP-facing endpoints must be), so it
  // authenticates the bearer token itself, exactly like the session
  // middleware: signature, expiry, disabled account, token version.
  // Local sessions are revoked FIRST -- the account is signed out of
  // this console even if the browser never follows the IdP URL.
  app.post('/api/auth/saml/logout', async (req: any, res: any) => {
    const bearer = /^Bearer\s+(.+)$/i.exec(req.get('authorization') || '')?.[1] ||
      sessionCookieToken(req);
    if (!bearer) return res.status(401).json({ error: 'Unauthorized: session token required' });
    let account: any;
    try {
      const payload = await verifyToken(bearer.trim());
      account = await findAuthUserById(payload.sub);
      if (!account || account.disabled) throw new Error('Account no longer active');
      if (Number(payload.tv || 0) !== Number(account.tokenVersion || 0))
        throw new Error('Session revoked');
    } catch {
      return res.status(401).json({ error: 'Unauthorized: invalid or expired token' });
    }
    const cfg = samlConfig();
    const binding = await takeSamlBinding(account.id);
    let logoutUrl: string | null = null;
    if (cfg?.sloUrl) {
      try {
        logoutUrl = await samlClient(cfg).getLogoutUrlAsync({
          nameID: binding?.nameID || account.email,
          nameIDFormat: binding?.nameIDFormat ||
            'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
          ...(binding?.sessionIndex
            ? { sessionIndex: binding.sessionIndex } : {}),
        } as any, crypto.randomBytes(24).toString('base64url'), {});
      } catch (e: any) {
        // Local logout below still happens; say plainly that the IdP
        // leg could not be built instead of claiming full SLO.
        await revokeSessions(account.id);
        deps.audit(req, 'auth.saml.logout',
          `${account.email}: local sessions revoked; IdP logout URL failed: ${String(e.message || e).slice(0, 160)}`);
        return res.status(502).json({
          success: true, localSessionsRevoked: true, sloConfigured: true,
          logoutUrl: null,
          error: `Signed out of this console, but the IdP logout request could not be built: ${String(e.message || e).slice(0, 200)}`,
        });
      }
    }
    await revokeSessions(account.id);
    deps.audit(req, 'auth.saml.logout',
      `${account.email}: local sessions revoked${logoutUrl
        ? `; IdP Single Logout redirect issued${binding?.sessionIndex ? ' with SessionIndex' : ' (NameID only, no captured SessionIndex)'}`
        : '; SAML Single Logout is not configured (SAML_SLO_URL)'}`);
    return res.json({
      success: true, localSessionsRevoked: true,
      sloConfigured: !!cfg?.sloUrl, logoutUrl,
      ...(logoutUrl ? {} : {
        note: 'SAML Single Logout is not configured on this server (SAML_SLO_URL); local sessions were revoked, the IdP session was not ended.',
      }),
    });
  });

  // IdP-initiated Single Logout + LogoutResponse callback, Redirect
  // binding (GET, signed query) and POST binding (form). Unsigned or
  // badly signed logout messages are refused by the library; a valid
  // LogoutRequest revokes that account's local sessions, then the
  // signed LogoutResponse goes back to the IdP.
  const handleSloProfile = async (req: any, res: any, cfg: SamlConfig,
    profile: any, relayState: string) => {
    const nameID = String(profile?.nameID || '');
    const binding = await bindingForNameId(nameID);
    const email = binding?.email ||
      (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(nameID)
        ? nameID.toLowerCase() : '');
    let revoked = false;
    if (binding) {
      await revokeSessions(binding.userId);
      await deleteSamlBinding(binding.userId);
      revoked = true;
    } else if (email) {
      const row = await findAuthUserByEmail(email);
      if (row) { await revokeSessions(row.id); revoked = true; }
    }
    deps.audit(req, 'auth.saml.slo-request',
      `${email || nameID || 'unknown NameID'}: IdP-initiated logout, local sessions ${revoked ? 'revoked' : 'not found (already signed out)'}`);
    try {
      const url = await samlClient(cfg).getLogoutResponseUrlAsync(
        profile, relayState || '', {}, true);
      return res.redirect(302, url);
    } catch (e: any) {
      return res.status(502).json({
        error: `Local sessions ${revoked ? 'revoked' : 'not found'}, but the SAML LogoutResponse could not be built: ${String(e.message || e).slice(0, 200)}`,
      });
    }
  };
  app.get('/api/auth/saml/slo', async (req: any, res: any) => {
    const cfg = samlConfig();
    if (!cfg?.sloUrl)
      return res.status(501).json({ error: 'SAML Single Logout is not configured on this server (SAML_SLO_URL).' });
    const rawQuery = String(req.url || '').split('?')[1] || '';
    if (!rawQuery) return res.status(400).json({ error: 'Missing SAML logout message.' });
    try {
      const { profile, loggedOut, relayState } =
        await samlClient(cfg).validateRedirectAsync(rawQuery) as any;
      if (profile) return handleSloProfile(req, res, cfg, profile, relayState || '');
      if (loggedOut) {
        deps.audit(req, 'auth.saml.slo-response', 'IdP confirmed Single Logout');
        return res.redirect(302, '/?sso_logged_out=1');
      }
      return res.status(400).json({ error: 'Unrecognized SAML logout message.' });
    } catch (e: any) {
      deps.audit(req, 'auth.saml.slo-refused',
        `Redirect-binding logout refused: ${String(e.message || e).slice(0, 160)}`);
      return res.status(400).json({
        error: `SAML logout message refused: ${String(e.message || e).slice(0, 200)}`,
      });
    }
  });
  app.post('/api/auth/saml/slo', async (req: any, res: any) => {
    const cfg = samlConfig();
    if (!cfg?.sloUrl)
      return res.status(501).json({ error: 'SAML Single Logout is not configured on this server (SAML_SLO_URL).' });
    const relayState = String(req.body?.RelayState || '');
    try {
      if (req.body?.SAMLRequest) {
        const { profile } = await samlClient(cfg).validatePostRequestAsync({
          SAMLRequest: String(req.body.SAMLRequest),
          ...(relayState ? { RelayState: relayState } : {}),
        }) as any;
        if (!profile) return res.status(400).json({ error: 'Unrecognized SAML logout request.' });
        if (String(profile.issuer || '') !== cfg.idpEntityId)
          return res.status(400).json({ error: 'SAML logout request issuer does not match the configured IdP.' });
        return handleSloProfile(req, res, cfg, profile, relayState);
      }
      if (req.body?.SAMLResponse) {
        const { loggedOut } = await samlClient(cfg).validatePostResponseAsync({
          SAMLResponse: String(req.body.SAMLResponse),
          ...(relayState ? { RelayState: relayState } : {}),
        }) as any;
        if (loggedOut) {
          deps.audit(req, 'auth.saml.slo-response', 'IdP confirmed Single Logout (POST)');
          return res.redirect(302, '/?sso_logged_out=1');
        }
        return res.status(400).json({ error: 'Unrecognized SAML logout response.' });
      }
      return res.status(400).json({ error: 'Missing SAML logout message.' });
    } catch (e: any) {
      deps.audit(req, 'auth.saml.slo-refused',
        `POST-binding logout refused: ${String(e.message || e).slice(0, 160)}`);
      return res.status(400).json({
        error: `SAML logout message refused: ${String(e.message || e).slice(0, 200)}`,
      });
    }
  });

  app.post('/api/auth/saml/exchange', async (req: any, res: any) => {
    const code = String(req.body?.code || '');
    const entry = code
      ? await takeEphemeral<{ token: string; user: any }>(SAML_EXCHANGE_KEY, code)
      : null; // single-use, persisted
    if (!entry) return res.status(401).json({ error: 'SSO exchange code is invalid or expired. Please sign in again.' });
    setSessionCookie(req, res, entry.token);
    return res.json({ token: entry.token, user: entry.user });
  });
}
