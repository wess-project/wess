// fakelib fixture: a CDN-path-shaped script served as real JavaScript —
// the URL is the fingerprint (a 404 here would be MIME-blocked by
// Chromium and never finish, so no record — and no detection — results).
window.__fakelibLoaded = true;