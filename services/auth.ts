// Local operator authentication client (replaces Firebase Auth).
//
// Phase 25: every request here is a relative same-origin path
// (/api/...), so sign-in works identically from https://<lan-ip>:3000,
// a reverse-proxy hostname, and a Cloudflare Tunnel hostname -- there
// is no baked-in base URL to go stale. Network failures are reported
// as a friendly, actionable message, never the browser's raw
// "Failed to fetch".
// Phase 57: authentication is separate from the session. The server
// sets the session as an HttpOnly cookie (eoh_session) on sign-in;
// the web console never stores or reads the session token -- nothing
// in localStorage can grant access, and App.tsx validates the cookie
// session against GET /api/auth/me on load. Login JSON still carries
// a token copy for non-browser API/native clients; this client
// deliberately ignores it.

import { apiUrl } from './serverUrl';

export interface OperatorUser {
  email: string;
  name: string;
  uid?: string;
  role?: string;
  emailVerified?: boolean;
  mfaEnabled?: boolean;
  mfaEnrollmentRequired?: boolean;
}

const LEGACY_TOKEN_KEY = 'eoh_auth_token';
const USER_KEY = 'eoh_operator_user';

export function clearSession() {
  // Also drop any pre-phase-57 token copy an older console stored.
  localStorage.removeItem(LEGACY_TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

function storeSession(user: OperatorUser) {
  localStorage.removeItem(LEGACY_TOKEN_KEY);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export class AuthError extends Error {
  mfaRequired?: boolean;
  status?: number;
}

export const NETWORK_ERROR_MESSAGE =
  'Could not reach the Eye of Horus server. Check that this console is ' +
  'still reachable at this address (network, VPN, or Cloudflare Tunnel), ' +
  'then try again.';

async function authRequest(path: string, body?: Record<string, any>): Promise<any> {
  let res: Response;
  try {
    res = await fetch(apiUrl(path), {
      method: body ? 'POST' : 'GET',
      credentials: 'same-origin',
      headers: {
        ...(body ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      // A hung connection (dead LAN route, tunnel down) must surface
      // as a friendly error, not spin forever or fail raw.
      signal: AbortSignal.timeout(20000),
    });
  } catch {
    throw new AuthError(NETWORK_ERROR_MESSAGE);
  }
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const err = new AuthError(
      data?.error ||
        (data === null
          ? `The server returned an unexpected response (HTTP ${res.status}). ` +
            'If a proxy or Cloudflare Tunnel fronts this console, check that it ' +
            'is forwarding to the running Eye of Horus service, then try again.'
          : 'Authentication failed. Please check your credentials and try again.'));
    err.mfaRequired = !!data?.mfaRequired;
    err.status = res.status;
    throw err;
  }
  return data;
}

/** Sign in with a username (email local part / display name) or the
 *  full email address, case-insensitive (phase 25). */
export async function login(
  identifier: string, password: string, totpCode?: string,
): Promise<OperatorUser> {
  const data = await authRequest('/api/auth/login', {
    identifier, password, ...(totpCode ? { totpCode } : {}),
  });
  storeSession(data.user);
  return data.user;
}

/** First-run setup: required only while no admin account exists yet
 *  (fresh install without installer seeding). Any failure means the
 *  normal sign-in screen -- setup never blocks an existing console. */
export async function fetchSetupStatus(): Promise<{ setupRequired: boolean; passwordMinLength: number }> {
  try {
    const res = await fetch(apiUrl('/api/auth/setup-status'), { credentials: 'same-origin' });
    if (!res.ok) return { setupRequired: false, passwordMinLength: 12 };
    const data = await res.json();
    return {
      setupRequired: !!data?.setupRequired,
      passwordMinLength: Number(data?.passwordMinLength) || 12,
    };
  } catch {
    return { setupRequired: false, passwordMinLength: 12 };
  }
}

/** Create the first administrator and sign straight in. The server
 *  refuses once any admin exists. */
export async function setupFirstAdmin(email: string, password: string, name?: string, termsAccepted = false): Promise<OperatorUser> {
  const data = await authRequest('/api/auth/setup', { email, password, name, termsAccepted });
  storeSession(data.user);
  return data.user;
}

/** Phase 49 forgot-password: enumeration-safe request (the server
 *  always answers the same generic message) and single-use confirm. */
export async function requestPasswordReset(identifier: string): Promise<{ message: string }> {
  return authRequest('/api/auth/password-reset/request', { identifier });
}
export async function confirmPasswordReset(token: string, newPassword: string): Promise<{ message: string }> {
  return authRequest('/api/auth/password-reset/confirm', { token, newPassword });
}

/** Phase 57 email verification: resend for the signed-in operator
 *  (honest not-configured answer when SMTP is missing) and confirm a
 *  single-use token from the verification email. */
export async function requestEmailVerification(): Promise<any> {
  return authRequest('/api/auth/email-verification/request', {});
}
export async function confirmEmailVerification(token: string): Promise<{ message: string }> {
  return authRequest('/api/auth/email-verification/confirm', { token });
}

export async function register(email: string, password: string, name?: string): Promise<OperatorUser> {
  const data = await authRequest('/api/auth/register', { email, password, name });
  storeSession(data.user);
  return data.user;
}

/** Accept a client invite: creates the invited login and signs in. */
export async function acceptInvite(token: string, password: string, name?: string): Promise<OperatorUser> {
  const data = await authRequest('/api/client/invites/accept', { token, password, name });
  storeSession(data.user);
  return data.user;
}

/** Validate the stored session against the server; null when signed out. */
export async function fetchCurrentUser(): Promise<OperatorUser | null> {
  try {
    const data = await authRequest('/api/auth/me');
    localStorage.setItem(USER_KEY, JSON.stringify(data.user));
    return data.user;
  } catch {
    clearSession();
    return null;
  }
}

export async function logout(): Promise<void> {
  try {
    await authRequest('/api/auth/logout', {});
  } catch {
    // Stateless token: local cleanup below is what signs the operator out.
  }
  clearSession();
}

/** OIDC SSO: whether the server has an IdP configured, and its label. */
export async function fetchOidcStatus(): Promise<{ configured: boolean; providerName: string | null }> {
  try {
    const res = await fetch(apiUrl('/api/auth/oidc/status'), { credentials: 'same-origin' });
    if (!res.ok) return { configured: false, providerName: null };
    return await res.json();
  } catch {
    return { configured: false, providerName: null };
  }
}

/** Swap the single-use SSO exchange code (from the IdP callback redirect)
 *  for a local session. The session token itself never travels in a URL. */
export async function exchangeOidcCode(code: string): Promise<OperatorUser> {
  const data = await authRequest('/api/auth/oidc/exchange', { code });
  storeSession(data.user);
  return data.user;
}

export async function fetchSamlStatus(): Promise<{ configured: boolean; providerName: string | null }> {
  try {
    const res = await fetch(apiUrl('/api/auth/saml/status'), { credentials: 'same-origin' });
    if (!res.ok) return { configured: false, providerName: null };
    return await res.json();
  } catch {
    return { configured: false, providerName: null };
  }
}

/** Swap an SSO exchange code (OIDC or SAML callback redirect) for a local
 *  session. Each code lives in exactly one namespace and is single-use. */
export async function exchangeSsoCode(code: string): Promise<OperatorUser> {
  try {
    return await exchangeOidcCode(code);
  } catch {
    const data = await authRequest('/api/auth/saml/exchange', { code });
    storeSession(data.user);
    return data.user;
  }
}

/** LDAP/LDAPS directory sign-in: whether configured, and its label. */
export async function fetchLdapStatus(): Promise<{ configured: boolean; providerName: string | null }> {
  try {
    const res = await fetch(apiUrl('/api/auth/ldap/status'), { credentials: 'same-origin' });
    if (!res.ok) return { configured: false, providerName: null };
    return await res.json();
  } catch {
    return { configured: false, providerName: null };
  }
}

/** Sign in with directory (LDAP/LDAPS/AD) credentials. */
export async function loginLdap(username: string, password: string): Promise<OperatorUser> {
  const data = await authRequest('/api/auth/ldap/login', { username, password });
  storeSession(data.user);
  return data.user;
}
