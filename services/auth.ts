// Local operator authentication client (replaces Firebase Auth).
//
// Phase 25: every request here is a relative same-origin path
// (/api/...), so sign-in works identically from https://<lan-ip>:3000,
// a reverse-proxy hostname, and a Cloudflare Tunnel hostname -- there
// is no baked-in base URL to go stale. Network failures are reported
// as a friendly, actionable message, never the browser's raw
// "Failed to fetch".
// The server issues a JWT from POST /api/auth/login; it is stored locally
// and attached to API calls by authFetch in services/api.ts. A stored
// token alone never grants access -- App.tsx validates it against
// GET /api/auth/me on load, and the server verifies it on every request.

import { apiUrl } from './serverUrl';

export interface OperatorUser {
  email: string;
  name: string;
  uid?: string;
  role?: string;
}

const TOKEN_KEY = 'eoh_auth_token';
const USER_KEY = 'eoh_operator_user';

export function getAuthToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function clearSession() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

/** Replace the stored session token after password/MFA changes revoke
 *  every other session (the server returns a fresh token). */
export function applySessionToken(token: string) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
}

function storeSession(token: string, user: OperatorUser) {
  localStorage.setItem(TOKEN_KEY, token);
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
  const token = getAuthToken();
  let res: Response;
  try {
    res = await fetch(apiUrl(path), {
      method: body ? 'POST' : 'GET',
      headers: {
        ...(body ? { 'Content-Type': 'application/json' } : {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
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
  storeSession(data.token, data.user);
  return data.user;
}

/** First-run setup: required only while no admin account exists yet
 *  (fresh install without installer seeding). Any failure means the
 *  normal sign-in screen -- setup never blocks an existing console. */
export async function fetchSetupStatus(): Promise<{ setupRequired: boolean; passwordMinLength: number }> {
  try {
    const res = await fetch(apiUrl('/api/auth/setup-status'));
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
  storeSession(data.token, data.user);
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

export async function register(email: string, password: string, name?: string): Promise<OperatorUser> {
  const data = await authRequest('/api/auth/register', { email, password, name });
  storeSession(data.token, data.user);
  return data.user;
}

/** Accept a client invite: creates the invited login and signs in. */
export async function acceptInvite(token: string, password: string, name?: string): Promise<OperatorUser> {
  const data = await authRequest('/api/client/invites/accept', { token, password, name });
  storeSession(data.token, data.user);
  return data.user;
}

/** Validate the stored session against the server; null when signed out. */
export async function fetchCurrentUser(): Promise<OperatorUser | null> {
  if (!getAuthToken()) return null;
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
    const res = await fetch(apiUrl('/api/auth/oidc/status'));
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
  storeSession(data.token, data.user);
  return data.user;
}

export async function fetchSamlStatus(): Promise<{ configured: boolean; providerName: string | null }> {
  try {
    const res = await fetch(apiUrl('/api/auth/saml/status'));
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
    storeSession(data.token, data.user);
    return data.user;
  }
}

/** LDAP/LDAPS directory sign-in: whether configured, and its label. */
export async function fetchLdapStatus(): Promise<{ configured: boolean; providerName: string | null }> {
  try {
    const res = await fetch(apiUrl('/api/auth/ldap/status'));
    if (!res.ok) return { configured: false, providerName: null };
    return await res.json();
  } catch {
    return { configured: false, providerName: null };
  }
}

/** Sign in with directory (LDAP/LDAPS/AD) credentials. */
export async function loginLdap(username: string, password: string): Promise<OperatorUser> {
  const data = await authRequest('/api/auth/ldap/login', { username, password });
  storeSession(data.token, data.user);
  return data.user;
}
