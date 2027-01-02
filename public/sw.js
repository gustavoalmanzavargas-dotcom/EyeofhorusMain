// Cyverax Horus Shield service worker (phase 25, PWA installability).
//
// Deliberately conservative for a security console:
//  - /api/* is NEVER cached or intercepted (live data, sessions).
//  - Navigations and app assets are network-first, so an upgraded
//    console is picked up immediately; the cache is only an
//    offline fallback for the shell itself.
//  - Only static shell assets (icons, manifest, favicon, hashed
//    JS/CSS bundles) are cached, in a versioned cache that is
//    cleaned up on activation.
const CACHE = 'eyeofhorus-shell-v2-bc-logo-0.69.0';
const PRECACHE = [
  '/manifest.webmanifest',
  '/eyeofhorus-logo.png',
  '/favicon.svg',
  '/favicon.ico',
  '/icons/icon.svg',
  '/icons/maskable.svg',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/maskable-512.png',
  '/icons/apple-touch-icon.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE)
      .then((cache) => cache.addAll(PRECACHE))
      .then(() => self.skipWaiting())
      .catch(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((key) => key !== CACHE).map((key) => caches.delete(key)),
      ))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin)
    return;
  if (url.pathname.startsWith('/api/')) return; // live data: network only

  const isShellAsset =
    PRECACHE.includes(url.pathname) ||
    url.pathname.startsWith('/assets/') ||
    url.pathname.startsWith('/icons/');

  if (isShellAsset) {
    // Cache-first for immutable shell assets, refreshed in background.
    event.respondWith(
      caches.match(event.request).then((cached) => {
        const network = fetch(event.request)
          .then((response) => {
            if (response.ok) {
              const copy = response.clone();
              caches.open(CACHE).then((cache) => cache.put(event.request, copy));
            }
            return response;
          })
          .catch(() => cached);
        return cached || network;
      }),
    );
    return;
  }

  // Navigations / everything else: network-first, shell fallback
  // only when the console is genuinely unreachable.
  event.respondWith(
    fetch(event.request)
      .then((response) => {
        if (event.request.mode === 'navigate' && response.ok) {
          const copy = response.clone();
          caches.open(CACHE).then((cache) => cache.put('/', copy));
        }
        return response;
      })
      .catch(async () => {
        if (event.request.mode === 'navigate') {
          const shell = await caches.match('/');
          if (shell) return shell;
        }
        throw new Error('offline');
      }),
  );
});
