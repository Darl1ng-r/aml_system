/**
 * AML Sentinel — PII-Safe Offline Service Worker (/sw.js)
 * =======================================================
 * Compliance-first caching boundary:
 *  - NEVER caches /api/*, /auth/*, /rfi/*, /metrics, /health, WebSockets, or authenticated HTML pages
 *    (zero PII or regulatory records are ever written to Cache Storage on disk).
 *  - Caches ONLY immutable static UI bundles (/static/dist/*, /static/fonts/*, /static/lucide.min.js)
 *    and the /offline fallback page so the shell loads instantaneously and degrades gracefully offline.
 */

const STATIC_CACHE = 'aml-sentinel-static-v1';
const OFFLINE_URL = '/offline';

const PRECACHE_URLS = [
    OFFLINE_URL,
    '/static/fonts/fonts.css',
    '/static/lucide.min.js',
];

const NEVER_CACHE_PREFIXES = [
    '/api/',
    '/auth/',
    '/rfi/',
    '/metrics',
    '/health',
    '/ws',
];

const IMMUTABLE_STATIC_PREFIXES = [
    '/static/dist/',
    '/static/fonts/',
    '/static/images/',
];

self.addEventListener('install', (event) => {
    event.waitUntil(
        caches.open(STATIC_CACHE)
            .then((cache) => cache.addAll(PRECACHE_URLS).catch(() => {}))
            .then(() => self.skipWaiting())
    );
});

self.addEventListener('activate', (event) => {
    event.waitUntil(
        caches.keys()
            .then((keys) => Promise.all(
                keys.filter((k) => k !== STATIC_CACHE).map((k) => caches.delete(k))
            ))
            .then(() => self.clients.claim())
    );
});

self.addEventListener('fetch', (event) => {
    const req = event.request;
    if (!req || req.method !== 'GET') return;

    const url = new URL(req.url);
    if (url.origin !== self.location.origin) return;

    // Strictly bypass all API, auth, health, metrics, and token-gated endpoints (zero PII caching)
    if (NEVER_CACHE_PREFIXES.some((prefix) => url.pathname.startsWith(prefix))) {
        return;
    }

    // Authenticated HTML navigations: strictly network-only, falling back to /offline only on network failure
    if (req.mode === 'navigate') {
        event.respondWith(
            fetch(req).catch(() => caches.match(OFFLINE_URL).then((res) => res || new Response(
                '<!DOCTYPE html><html lang="en"><body><h1>Offline</h1><p>Reconnect to resume AML Sentinel.</p></body></html>',
                { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } }
            )))
        );
        return;
    }

    // Cache-first for immutable hashed static assets & self-hosted fonts
    const isStaticAsset = IMMUTABLE_STATIC_PREFIXES.some((prefix) => url.pathname.startsWith(prefix))
        || url.pathname === '/static/lucide.min.js';

    if (isStaticAsset) {
        event.respondWith(
            caches.match(req).then((cached) => {
                if (cached) return cached;
                return fetch(req).then((networkRes) => {
                    if (networkRes && networkRes.ok && networkRes.type === 'basic') {
                        const clone = networkRes.clone();
                        caches.open(STATIC_CACHE).then((cache) => cache.put(req, clone)).catch(() => {});
                    }
                    return networkRes;
                });
            })
        );
    }
});
