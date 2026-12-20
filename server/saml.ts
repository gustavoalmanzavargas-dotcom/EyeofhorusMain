import crypto from 'crypto';
import { SAML } from '@node-saml/node-saml';
import { createAuthUser, findAuthUserByEmail, findAuthUserById, issueToken, updateAuthUser } from './auth';
import type { OidcDeps } from './oidc';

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
//   Honest limits: no encrypted assertions, no Single Logout. Signed
//   AuthnRequests are supported when SAML_SP_PRIVATE_KEY + SAML_SP_CERT
//   are configured (Phase 15); without them requests are unsigned, as
//   most IdPs accept.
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
  };
}

// Single-use request/assertion ID store (in-memory: a restart invalidates
// in-flight logins, which simply restart the flow -- never accepts them).
class MemoryCacheProvider {
  private store = new Map<string, { value: string; createdAt: number; expiresAt: number }>();
  private sweep() {
    const now = Date.now();
    for (const [k, v] of this.store) if (v.expiresAt < now) this.store.delete(k);
  }
  async saveAsync(key: string, value: string) {
    this.sweep();
    const item = { value, createdAt: Date.now(), expiresAt: Date.now() + 10 * 60_000 };
    this.store.set(key, item);
    return { value, createdAt: item.createdAt };
  }
  async getAsync(key: string) {
    this.sweep();
    return this.store.get(key)?.value ?? null;
  }
  async removeAsync(key: string | null) {
    if (!key) return null;
    const v = this.store.get(key)?.value ?? null;
    this.store.delete(key);
    return v;
  }
  async consumeAsync(key: string) { return this.removeAsync(key); }
  async saveIfAbsentAsync(key: string, value: string, expiresAtMs: number) {
    this.sweep();
    if (this.store.has(key)) return false;
    this.store.set(key, { value, createdAt: Date.now(), expiresAt: expiresAtMs });
    return true;
  }
}
const cacheProvider = new MemoryCacheProvider();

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
  } as any);
}

const exchangeCodes = new Map<string, { token: string; user: any; expiresAt: number }>();
function sweepCodes() {
  const now = Date.now();
  for (const [k, v] of exchangeCodes) if (v.expiresAt < now) exchangeCodes.delete(k);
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
    res.json({ configured: !!cfg, providerName: cfg?.providerName || null, signedAuthnRequests: !!cfg?.spPrivateKey });
  });

  app.get('/api/auth/saml/metadata', (_req: any, res: any) => {
    const cfg = samlConfig();
    if (!cfg) return res.status(501).json({ error: 'SAML SSO is not configured on this server (SAML_ENTRY_POINT / SAML_IDP_ENTITY_ID / SAML_IDP_CERT).' });
    try {
      const xml = samlClient(cfg).generateServiceProviderMetadata(null, cfg.spCert || null);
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

      let row = await findAuthUserByEmail(email);
      if (!row) {
        if (!cfg.jitProvisioning) {
          return fail('No operator account exists for this SAML identity. Ask an administrator to create one first.');
        }
        const created = await createAuthUser({
          email,
          password: crypto.randomBytes(48).toString('base64url'),
          name: (displayName || email.split('@')[0]).slice(0, 120),
          role: inAdminGroup ? 'admin' : 'operator',
          instanceIds: ['default'],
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
      sweepCodes();
      const exchangeCode = crypto.randomBytes(32).toString('base64url');
      exchangeCodes.set(exchangeCode, {
        token,
        user: {
          email: account.email, name: account.name, uid: account.id,
          role: deps.normalizeRole(account.role),
          instanceIds: account.instanceIds || ['default'],
          mfaEnabled: !!account.mfaEnabled,
        },
        expiresAt: Date.now() + 60_000,
      });
      deps.audit(req, 'auth.saml.login', `${email} via ${cfg.providerName}`);
      return res.redirect(302, `/?sso_code=${encodeURIComponent(exchangeCode)}`);
    } catch (e: any) {
      return fail(`SAML sign-in failed: ${String(e.message || e).slice(0, 200)}`);
    }
  });

  app.post('/api/auth/saml/exchange', (req: any, res: any) => {
    sweepCodes();
    const code = String(req.body?.code || '');
    const entry = exchangeCodes.get(code);
    if (entry) exchangeCodes.delete(code);
    if (!entry) return res.status(401).json({ error: 'SSO exchange code is invalid or expired. Please sign in again.' });
    return res.json({ token: entry.token, user: entry.user });
  });
}
