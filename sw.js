/**
 * Vela PayLens Offline-First Service Worker.
 * Cache-first for all local app assets; explicitly bypasses api.polar.sh and external origins.
 */

const CACHE_NAME = 'vela-paylens-v1.0.0';

const CORE_ASSETS = [
  './',
  './index.html',
  './styles.css',
  './app.js',
  './privacy.html',
  './icon.svg',
  './manifest.webmanifest',
  './lib/panMask.js',
  './lib/emvco.js',
  './lib/iso8583.js',
  './lib/iso20022.js',
  './lib/hmac.js',
  './lib/diff.js',
  './lib/batch.js',
  './lib/qrSvg.js',
  './lib/license.js',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(CORE_ASSETS)),
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((key) => key !== CACHE_NAME)
          .map((key) => caches.delete(key)),
      ),
    ),
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') {
    return;
  }

  let url;
  try {
    url = new URL(request.url);
  } catch {
    return;
  }

  // Explicitly bypass Polar.sh API and any cross-origin requests so license validation
  // always goes directly to network when online and falls back cleanly offline.
  if (url.hostname === 'api.polar.sh' || url.origin !== self.location.origin) {
    return;
  }

  event.respondWith(
    caches.match(request).then((cachedResponse) => {
      if (cachedResponse) {
        return cachedResponse;
      }

      return fetch(request).then((networkResponse) => {
        if (
          networkResponse &&
          networkResponse.status === 200 &&
          networkResponse.type === 'basic'
        ) {
          const clone = networkResponse.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(request, clone));
        }
        return networkResponse;
      });
    }),
  );
});
