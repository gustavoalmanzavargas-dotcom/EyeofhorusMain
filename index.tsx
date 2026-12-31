import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './index.css';
import { ensureConsoleConnected, isNativeShell } from './services/nativeBridge';

const rootElement = document.getElementById('root');
if (!rootElement) {
  throw new Error("Could not find root element to mount to");
}

// Phase 45: inside the Android/iOS shell the same mobile web build
// first asks for the operator's console address (once, health-checked)
// because the app bundle has no Horus origin. Web/PWA mounts directly.
ensureConsoleConnected(() => {
  const root = ReactDOM.createRoot(rootElement);
  root.render(
    <React.StrictMode>
      <App />
    </React.StrictMode>
  );
});

// PWA service worker (phase 25): production + secure contexts only
// (HTTPS console, localhost, or a Cloudflare Tunnel hostname --
// plain-HTTP LAN installs simply skip it). The worker never caches
// /api/*; see public/sw.js.
if (import.meta.env.PROD && !isNativeShell() && 'serviceWorker' in navigator &&
    window.isSecureContext) {
  window.addEventListener('load', () => {
    // Phase 63 cache-bust: ask for a fresh worker on every load and
    // reload once when a new worker takes control, so an upgraded
    // console never keeps showing the previous version's screens.
    let reloaded = false;
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (reloaded) return; reloaded = true; window.location.reload();
    });
    navigator.serviceWorker.register('/sw.js', { updateViaCache: 'none' })
      .then((reg) => reg.update()).catch(() => undefined);
  });
}