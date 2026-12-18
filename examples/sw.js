const FIXTURE_API_KEY = 'AKIADEMO4SWCANARY001'; // gitleaks:allow — wess example value-tier canary (fake)
// The SW probe fetches and scans worker scripts value-only, so this
// AKIA-shaped constant becomes a storage_secret finding at sw:<this-url>
// (the value preview is the script's leading characters, capped at the
// configured preview_limit — the canary itself stays out of reports).
// The worker serves no requests and caches nothing.
//
// Claim control of the page without a reload: the probe then reports the
// page as SW-controlled (sw:controller) in addition to the registration.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));