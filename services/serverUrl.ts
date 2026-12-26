// Phase 45: console server URL for the Android/iOS shells.
//
// The web console and the installable mobile web app (PWA) are served
// by the Horus server itself, so every API call is same-origin
// relative (/api/...) and this module resolves to '' -- behaviour is
// unchanged there. The native shells (mobile/) bundle that same
// mobile web build inside the app, where there is no Horus origin:
// the operator enters their console address once on the connect
// screen (services/nativeBridge.ts), it is stored under
// SERVER_URL_KEY, and apiUrl() prefixes API paths with it.
export const SERVER_URL_KEY = 'horus-server-url';

/** Validate + normalize an operator-entered console address.
 *  Returns the origin (scheme://host[:port]) or null. Only http(s),
 *  no credentials, no path/query -- the console lives at the root. */
export function normalizeServerUrl(raw: unknown): string | null {
  const text = String(raw || '').trim();
  if (!text || text.length > 300) return null;
  let url: URL;
  try { url = new URL(text); } catch { return null; }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  if (url.username || url.password) return null;
  if (url.pathname !== '/' && url.pathname !== '') return null;
  if (url.search || url.hash) return null;
  return url.origin;
}

export function storedServerUrl(): string {
  try {
    return normalizeServerUrl(localStorage.getItem(SERVER_URL_KEY)) || '';
  } catch { return ''; }
}

export function saveServerUrl(raw: unknown): string | null {
  const normalized = normalizeServerUrl(raw);
  if (!normalized) return null;
  try { localStorage.setItem(SERVER_URL_KEY, normalized); } catch { /* private mode */ }
  return normalized;
}

/** Prefix a same-origin API path with the stored console origin.
 *  Web/PWA (nothing stored): returns the path unchanged. */
export function apiUrl(path: string): string {
  if (!path.startsWith('/api/') && path !== '/api') return path;
  const base = storedServerUrl();
  return base ? `${base}${path}` : path;
}
