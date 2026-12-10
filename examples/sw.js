const FIXTURE_API_KEY = 'AKIADEMO4SWCANARY001'; // gitleaks:allow — wess example value-tier canary (fake)
// The SW probe fetches and scans worker scripts value-only, so this
// AKIA-shaped constant becomes a storage_secret finding at sw:<this-url>
// (the canary sits on line 1 so the <= 80-char value preview carries it).
// The worker serves no requests and caches nothing.
//
// Claim control of the page without a reload: the probe then reports the
// page as SW-controlled (sw:controller) in addition to the registration.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));