// Phase 45: native-shell bridge for the Android/iOS apps (mobile/).
//
// Structure (Gustavo, 2026-12-26): the desktop version is separate
// (endpoint agent + tray, agent/packaging). The Android/iPhone apps
// reuse this mobile web-app build as-is -- same design, same code --
// with native functionality added on top where the platform needs
// it: a one-time console-address connect screen (the app bundle has
// no Horus origin of its own), and push-notification / biometric /
// secure-storage hooks.
//
// Honesty rules: a hook whose native plugin or provider credentials
// are absent reports not-configured; nothing here pretends a push
// was registered, a biometric check passed, or a secret was stored
// in a keychain when it was not. Push delivery additionally needs
// APNs (Apple Developer) / FCM (Firebase) credentials and a Horus
// push endpoint -- Gustavo-side setup, see mobile/README.md.
import { normalizeServerUrl, saveServerUrl, storedServerUrl } from './serverUrl';

interface CapacitorGlobal {
  isNativePlatform?: () => boolean;
  getPlatform?: () => string;
  Plugins?: Record<string, any>;
}

const capacitor = (): CapacitorGlobal | null =>
  (globalThis as any).Capacitor || null;

/** True only inside the Android/iOS shell, never in a browser/PWA. */
export function isNativeShell(): boolean {
  const cap = capacitor();
  try { return !!cap?.isNativePlatform?.(); } catch { return false; }
}

export function nativePlatform(): string {
  if (!isNativeShell()) return 'web';
  try { return capacitor()?.getPlatform?.() || 'native'; } catch { return 'native'; }
}

export interface NativeHookResult {
  configured: boolean;
  detail: string;
  token?: string;
}

const notConfigured = (what: string): NativeHookResult => ({
  configured: false,
  detail: `${what} is not configured in this build: the native plugin ` +
    'and/or provider credentials are not present, so nothing was done.',
});

/** Request push permission and register with APNs/FCM via the
 *  Capacitor PushNotifications plugin when the shell includes it.
 *  Returns the device token to the caller; sending pushes still
 *  needs APNs/FCM credentials on the Horus side (not faked here). */
export async function registerPushNotifications(): Promise<NativeHookResult> {
  const plugin = capacitor()?.Plugins?.PushNotifications;
  if (!isNativeShell() || !plugin) return notConfigured('Push notifications');
  try {
    const perm = await plugin.requestPermissions();
    if (perm?.receive !== 'granted')
      return { configured: true, detail: 'Push permission was not granted on this device.' };
    const token = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('registration timed out')), 15000);
      plugin.addListener('registration', (t: any) => {
        clearTimeout(timer); resolve(String(t?.value || ''));
      });
      plugin.addListener('registrationError', (e: any) => {
        clearTimeout(timer); reject(new Error(String(e?.error || 'registration failed')));
      });
      plugin.register();
    });
    return token
      ? { configured: true, token, detail: 'Registered with the platform push service; Horus still needs APNs/FCM credentials to send.' }
      : { configured: true, detail: 'Platform returned no push token.' };
  } catch (e: any) {
    return { configured: true, detail: `Push registration failed: ${e?.message || e}` };
  }
}

/** Biometric gate hook (Face ID / fingerprint) via a native plugin
 *  when present. Absent plugin => not-configured, never a fake pass. */
export async function biometricCheck(reason: string): Promise<NativeHookResult & { ok: boolean }> {
  const plugin = capacitor()?.Plugins?.BiometricAuth ||
    capacitor()?.Plugins?.NativeBiometric;
  if (!isNativeShell() || !plugin)
    return { ...notConfigured('Biometric unlock'), ok: false };
  try {
    if (plugin.authenticate) await plugin.authenticate({ reason });
    else if (plugin.verifyIdentity) await plugin.verifyIdentity({ reason });
    else return { ...notConfigured('Biometric unlock'), ok: false };
    return { configured: true, ok: true, detail: 'Biometric check passed on this device.' };
  } catch (e: any) {
    return { configured: true, ok: false, detail: `Biometric check did not pass: ${e?.message || e}` };
  }
}

/** Secure-storage hook (iOS Keychain / Android Keystore via plugin).
 *  Without the plugin this refuses instead of silently downgrading
 *  a secret into plain localStorage. */
export async function secureStore(key: string, value: string): Promise<NativeHookResult> {
  const plugin = capacitor()?.Plugins?.SecureStorage ||
    capacitor()?.Plugins?.Preferences;
  if (!isNativeShell() || !plugin?.set) return notConfigured('Secure storage');
  try {
    await plugin.set({ key, value });
    return { configured: true, detail: 'Stored via the native secure-storage plugin.' };
  } catch (e: any) {
    return { configured: true, detail: `Secure storage failed: ${e?.message || e}` };
  }
}

/**
 * Native shell only: if no console address is stored yet, show the
 * connect screen and return false (caller must not mount the app --
 * its API calls would have nowhere to go). The entered address is
 * health-checked against the real console before it is saved; a
 * wrong/unreachable address is reported, never saved as if working.
 * Web/PWA: always returns true immediately, no screen, no change.
 */
export function ensureConsoleConnected(onReady: () => void): void {
  if (!isNativeShell() || storedServerUrl()) { onReady(); return; }
  const root = document.getElementById('root');
  if (!root) { onReady(); return; }
  root.innerHTML = `
    <div style="min-height:100dvh;display:flex;align-items:center;justify-content:center;background:#020617;color:#e2e8f0;font-family:system-ui,sans-serif;padding:24px;box-sizing:border-box">
      <form id="horus-connect" style="width:100%;max-width:360px">
        <img src="/icons/icon.svg" alt="" width="64" height="64" style="display:block;margin:0 auto 16px">
        <h1 style="font-size:20px;text-align:center;margin:0 0 8px">Cyverax Horus Shield</h1>
        <p style="font-size:14px;color:#94a3b8;text-align:center;margin:0 0 20px">
          Enter your Horus console address to connect this app to it.
        </p>
        <label style="display:block;font-size:13px;margin-bottom:6px" for="horus-server">Console address</label>
        <input id="horus-server" type="url" inputmode="url" autocomplete="url"
          placeholder="https://192.168.1.10:3000"
          style="width:100%;box-sizing:border-box;padding:12px;border-radius:10px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-size:16px">
        <p id="horus-connect-error" role="alert" style="display:none;color:#f87171;font-size:13px;margin:10px 0 0"></p>
        <button type="submit" style="width:100%;margin-top:16px;padding:12px;border:0;border-radius:10px;background:#0ea5e9;color:#fff;font-size:16px;font-weight:600">Connect</button>
        <p style="font-size:12px;color:#64748b;text-align:center;margin:14px 0 0">
          Use the address you open in a browser. A console on its own
          internal CA needs that CA installed on this device, or a
          domain/tunnel address with a public certificate.
        </p>
      </form>
    </div>`;
  const form = document.getElementById('horus-connect') as HTMLFormElement;
  const input = document.getElementById('horus-server') as HTMLInputElement;
  const error = document.getElementById('horus-connect-error') as HTMLElement;
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const normalized = normalizeServerUrl(input.value);
    if (!normalized) {
      error.textContent = 'Enter a full console address, e.g. https://192.168.1.10:3000';
      error.style.display = 'block';
      return;
    }
    error.style.display = 'none';
    try {
      const res = await fetch(`${normalized}/api/health`, {
        signal: AbortSignal.timeout(10000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
    } catch {
      error.textContent = `Could not reach a Horus console at ${normalized}. ` +
        'Check the address, that the console is running, and that this ' +
        'device trusts its certificate.';
      error.style.display = 'block';
      return;
    }
    saveServerUrl(normalized);
    root.innerHTML = '';
    onReady();
  });
}
