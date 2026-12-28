/* DomainGate Authenticator Service Worker — W3C Web Push & Offline App Shell */
const CACHE_NAME = 'domaingate-pwa-v2.8.0';
const SHELL_ASSETS = [
  '/app/',
  '/app/index.html',
  '/app/styles.css',
  '/app/crypto.js',
  '/app/store.js',
  '/app/app.js',
  '/app/vendor/jsqr.js',
  '/app/manifest.webmanifest',
  '/app/icons/icon-192.png',
  '/app/icons/icon-512.png',
  '/app/icons/apple-touch-icon.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL_ASSETS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET') return;
  if (url.pathname.startsWith('/v1/') || url.pathname === '/app/config.json' || url.pathname === '/health') {
    return;
  }
  if (!url.pathname.startsWith('/app')) return;

  // Network-first for HTML/JS/CSS so upgrades take effect promptly, falling back to cache offline
  event.respondWith(
    fetch(event.request)
      .then((resp) => {
        if (resp && resp.ok && resp.type === 'basic') {
          const clone = resp.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone)).catch(() => {});
        }
        return resp;
      })
      .catch(() => caches.match(event.request).then((hit) => hit || caches.match('/app/index.html')))
  );
});

// Zero-knowledge Web Push wake handler: payload carries ONLY opaque { type: "dg_wake", challengeId, expiresAtUtc }.
// Never includes username, workstation name, or source IP on the lock screen.
self.addEventListener('push', (event) => {
  let challengeId = '';
  try {
    const data = event.data ? event.data.json() : null;
    if (data && typeof data.type === 'string' && data.type.toLowerCase() === 'dg_wake') {
      challengeId = String(data.challengeId || '').replace(/-/g, '').trim().toLowerCase();
    }
  } catch {
    // Fallback generic notification if payload is empty/opaque
  }

  const tag = challengeId ? `dg-${challengeId}` : 'dg-signin-request';
  event.waitUntil(
    self.registration.showNotification('Sign-in request', {
      body: 'Tap to review and approve.',
      icon: '/app/icons/icon-192.png',
      badge: '/app/icons/icon-192.png',
      tag,
      renotify: true,
      requireInteraction: true,
      data: { challengeId }
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const challengeId = (event.notification.data && event.notification.data.challengeId) || '';
  const targetUrl = challengeId
    ? `/app/?challenge=${encodeURIComponent(challengeId)}`
    : '/app/';

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if (client.url.includes('/app/')) {
          client.postMessage({ type: 'DG_OPEN_CHALLENGE', challengeId });
          if ('focus' in client) return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    })
  );
});

self.addEventListener('message', (event) => {
  const msg = event.data;
  if (msg && msg.type === 'DG_CLEAR_NOTIFICATION' && msg.challengeId) {
    const norm = String(msg.challengeId).replace(/-/g, '').trim().toLowerCase();
    self.registration.getNotifications({ tag: `dg-${norm}` })
      .then((list) => list.forEach((n) => n.close()))
      .catch(() => {});
  }
});
