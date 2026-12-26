// Console branding (organization name, login subtitle, custom logo,
// accent, hide-powered-by).
//
// Persistence: the server stores branding in its persisted system
// config and serves it from GET /api/branding (public, so the login
// screen can render it before sign-in) and PUT /api/branding
// (operator-authenticated). If that endpoint is unavailable (older
// server), we fall back to the previous browser-local draft and say so
// in the UI -- branding is never claimed server-applied when it is not.
import { useSyncExternalStore } from 'react';
import { authFetch } from './api';
import { apiUrl } from './serverUrl';

export interface Branding {
  orgName: string;
  logoPreset: string;
  customLogoUrl: string;
  primaryColor: string;
  loginSubtitle: string;
  hidePoweredBy: boolean;
}

export const DEFAULT_BRANDING: Branding = {
  orgName: '',
  logoPreset: 'horus-corporate',
  customLogoUrl: '',
  primaryColor: 'indigo',
  loginSubtitle: '',
  hidePoweredBy: false,
};

const DRAFT_KEY = 'eoh_branding_draft';
const listeners = new Set<() => void>();

let current: Branding = readDraft();
let serverBacked = false;
let loadStarted = false;

function readDraft(): Branding {
  try {
    return { ...DEFAULT_BRANDING, ...JSON.parse(localStorage.getItem(DRAFT_KEY) || '{}') };
  } catch {
    return { ...DEFAULT_BRANDING };
  }
}

function emit() {
  listeners.forEach((fn) => fn());
}

function subscribe(fn: () => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function getBranding(): Branding {
  return current;
}

/** True once branding was loaded from / saved to the server. */
export function isBrandingServerBacked(): boolean {
  return serverBacked;
}

/** Load server branding once (login screen + sidebar). Draft stays as fallback. */
export function loadBranding(): void {
  if (loadStarted) return;
  loadStarted = true;
  fetch(apiUrl('/api/branding'))
    .then(async (res) => {
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (data && typeof data === 'object' && data.branding) {
        current = { ...DEFAULT_BRANDING, ...data.branding };
        serverBacked = true;
        emit();
      }
    })
    .catch(() => {
      // Older server without the endpoint: keep the local draft.
      serverBacked = false;
    });
}

export function useBranding(): Branding {
  loadBranding();
  return useSyncExternalStore(subscribe, getBranding, getBranding);
}

/**
 * Save branding. Resolves 'server' when persisted server-side (applied
 * to login/sidebar for everyone), 'local' when only this browser's
 * draft could be stored.
 */
export async function saveBranding(branding: Branding): Promise<'server' | 'local'> {
  current = { ...branding };
  try {
    localStorage.setItem(DRAFT_KEY, JSON.stringify(branding));
  } catch {
    // Draft storage is best-effort; the server copy is authoritative.
  }
  emit();
  try {
    const res = await authFetch('/api/branding', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', 'x-eoh-silent': '1' },
      body: JSON.stringify(branding),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json().catch(() => ({}));
    if (data?.branding) current = { ...DEFAULT_BRANDING, ...data.branding };
    serverBacked = true;
    emit();
    return 'server';
  } catch {
    serverBacked = false;
    emit();
    return 'local';
  }
}

/** Accent hex for the branding primaryColor presets (login/sidebar only). */
export const BRANDING_ACCENTS: Record<string, string> = {
  indigo: '#4f46e5',
  amber: '#f59e0b',
  emerald: '#10b981',
  crimson: '#dc2626',
};
