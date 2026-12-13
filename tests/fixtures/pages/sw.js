const FIXTURE_API_KEY = 'AKIATESTKEYFORUNITTEST'; // value-tier canary
// Fixture service worker for the SW probe integration test: claims
// control of the page that registers it (skipWaiting + clients.claim,
// no reload needed) and carries the canary above — first line so the
// preview-capped value preview carries it.  Pass-through fetch: no listener.
self.addEventListener('install', () => {
    self.skipWaiting();
});
self.addEventListener('activate', (event) => {
    event.waitUntil(self.clients.claim());
});