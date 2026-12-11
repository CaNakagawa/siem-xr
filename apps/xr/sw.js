// Service worker: makes SIEM XR installable as an app (Quest Browser, Chrome, Edge) and shows
// a help page when the gateway cannot be reached.
//
// It caches only the offline page, its stylesheet, and the icons. Alerts, the API, and the app
// code are never cached, so a lost or shared headset keeps no alert data, and every start loads
// the current version from the gateway.

const CACHE = 'siemxr-shell-v3';
const SHELL = ['/offline.html', '/src/style.css', '/icons/icon-192.png'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((key) => key !== CACHE).map((key) => caches.delete(key))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin || url.pathname.startsWith('/api/')) return;
  if (request.mode === 'navigate') {
    // Always go to the gateway; fall back to the help page only when it is unreachable.
    event.respondWith(fetch(request).catch(() => caches.match('/offline.html')));
    return;
  }
  if (SHELL.includes(url.pathname)) {
    event.respondWith(fetch(request).catch(() => caches.match(url.pathname)));
  }
});
