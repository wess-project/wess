// In-browser Service Worker + Push probe: enumerates the calling frame's
// origin's service worker registrations (navigator.serviceWorker.getRegistrations()),
// flags pages the origin's worker controls (navigator.serviceWorker.controller),
// fetches each registration's scripts (active/waiting/installing, deduped)
// and matches their source value-only, and reports the push subscriptions
// hanging off the registrations (registration.pushManager.getSubscription()):
// the endpoint — a bearer-like URL carrying the subscription token — and
// whether a VAPID applicationServerKey was supplied. Only enumerated facts
// and matched findings cross the IPC boundary (values appear as <= 80-char
// previews), mirroring the walker's privacy invariant. The probe is
// read-only: it never registers, unregisters, updates or subscribes.
//
// The matcher body (secret_matcher.js) is spliced in at the sole marker in
// the function body below by wess/core/scanner/storage/assets.py:
// build_sw_probe_script(), so this probe and the JS object-graph walker
// always share one matching engine.
//
// The asset is a single async arrow function taking
// { maxRegistrations, maxScriptBytes, scanServiceWorker, scanPush, patterns, scoring }
// and returning { findings, stats, truncated }:
//
//   - findings: raw finding dicts (the walker's wire shape). Probe-native
//     types: 'service_worker' (a registration enumerated at 'sw:<scope>',
//     or the page controlled at 'sw:controller') and 'push_subscription'
//     (an endpoint present at 'push:endpoint'); worker-script hits are
//     matcher findings (secret_key/secret_value, which the Python runner
//     remaps to storage_secret) at 'sw:<script-url>'.
//   - stats: { registrations, scripts } / { registrations, subscriptions }
//     — how many records each half inspected. Counts only; values never
//     cross.
//   - truncated: { registrations: bool } — whether the origin held more
//     registrations than maxRegistrations; the rest are skipped, not
//     silently dropped.
//
// The two scan flags gate the halves independently so deselecting one
// surface never leaks the other's data across the IPC boundary:
// scanServiceWorker runs the registration/script/controller half,
// scanPush the subscription half. Both enumerate the registrations —
// pushManager hangs off the registration — but each half only reads what
// it reports. Service Workers are a secure-context API: on plain http://
// targets (other than localhost) `serviceWorker` is undefined and the
// probe contributes nothing.

async ({ maxRegistrations, maxScriptBytes, scanServiceWorker, scanPush, patterns, scoring }) => {
    // --- inlined from core/scanner/secret_matcher.js ---
    __MATCHER_BODY__;
    const matcher = buildMatcher(patterns);
    const { matchRecord, entropy, analyzeJwt } = matcher;

    const findings = [];
    const stats = {};
    const truncated = {};

    // Attach one matcher finding list at a location: the matcher leaves
    // location empty (the walker fills it) and stamps its js_walk source;
    // the storage audit rewrites both.
    function pushAt(list, location) {
        for (const f of list) {
            f.location = location;
            f.source = 'storage';
            findings.push(f);
        }
    }

    // Read at most maxBytes of a response body through its stream, then
    // cancel: an oversized worker bundle is never fully buffered. Returns
    // the excerpt decoded as UTF-8, or null when the body is missing,
    // unreadable, or not valid UTF-8 text (an excerpt cut mid-character).
    async function readBodyExcerpt(res, maxBytes) {
        if (!res.body) return null;
        let reader;
        try {
            reader = res.body.getReader();
        } catch {
            return null;
        }
        const chunks = [];
        let total = 0;
        try {
            for (;;) {
                const step = await reader.read();
                if (step.done) break;
                chunks.push(step.value);
                total += step.value.length;
                if (total > maxBytes) break;
            }
        } catch {
            return null;
        } finally {
            try {
                await reader.cancel();
            } catch {
                // The stream already errored or closed.
            }
        }
        const excerpt = new Uint8Array(Math.min(total, maxBytes));
        let pos = 0;
        for (const chunk of chunks) {
            const n = Math.min(chunk.length, maxBytes - pos);
            excerpt.set(chunk.subarray(0, n), pos);
            pos += n;
            if (pos >= maxBytes) break;
        }
        try {
            return new TextDecoder('utf-8', { fatal: true }).decode(excerpt);
        } catch {
            return null;
        }
    }

    if (
        typeof navigator === 'undefined' ||
        !navigator.serviceWorker ||
        typeof navigator.serviceWorker.getRegistrations !== 'function'
    ) {
        return { findings: findings, stats: stats, truncated: truncated };
    }
    let registrations;
    try {
        registrations = await navigator.serviceWorker.getRegistrations();
    } catch {
        return { findings: findings, stats: stats, truncated: truncated };
    }
    // Registrations first, before any fetch: the list is capped before a
    // single worker script is fetched, so an origin with a huge number of
    // registrations is never blind-fetched.
    const limit = Math.min(registrations.length, maxRegistrations);
    stats.registrations = limit;
    if (registrations.length > maxRegistrations) truncated.registrations = true;

    const canFetch = typeof fetch === 'function';
    let scripts = 0;
    let subscriptions = 0;
    for (let i = 0; i < limit; i++) {
        const reg = registrations[i];
        if (!reg) continue;
        const scope = String(reg.scope || '');
        // The scripts a registration exposes: active first (the worker
        // controlling the page), then waiting, then installing — a
        // registration mid-update exposes more than one, deduped by URL.
        const scriptURLs = [];
        for (const state of ['active', 'waiting', 'installing']) {
            const sw = reg[state];
            if (sw && typeof sw.scriptURL === 'string' && sw.scriptURL && !scriptURLs.includes(sw.scriptURL)) {
                scriptURLs.push(sw.scriptURL);
            }
        }
        if (scanServiceWorker) {
            findings.push({
                finding_type: 'service_worker',
                severity: scoring.service_worker.severity,
                confidence: scoring.service_worker.confidence,
                location: 'sw:' + scope,
                detail: `Service worker registration enumerated (scope ${scope})`,
                value_preview: (scriptURLs[0] || '').slice(0, 80),
                matched_pattern: 'registration',
                source: 'storage',
            });
            for (const scriptURL of scriptURLs) {
                if (!canFetch) break;
                let res;
                try {
                    res = await fetch(scriptURL);
                } catch {
                    continue;
                }
                if (!res || !res.ok) continue;
                const text = await readBodyExcerpt(res, maxScriptBytes);
                if (text === null) continue;
                scripts++;
                // Value-only match: the empty key can never fire the key
                // tier, and the opaque entropy tier stays quiet on code
                // prose — not token-shaped.
                pushAt(matchRecord('', text, 'string', entropy(text)), 'sw:' + scriptURL);
                pushAt(analyzeJwt(text), 'sw:' + scriptURL);
            }
        }
        if (scanPush) {
            const pm = reg.pushManager;
            if (pm && typeof pm.getSubscription === 'function') {
                let sub;
                try {
                    sub = await pm.getSubscription();
                } catch {
                    sub = null;
                }
                if (sub) {
                    subscriptions++;
                    const vapid = !!(sub.options && sub.options.applicationServerKey);
                    const vapidNote = vapid ? 'applicationServerKey present' : 'applicationServerKey absent';
                    findings.push({
                        finding_type: 'push_subscription',
                        severity: scoring.push_subscription.severity,
                        confidence: scoring.push_subscription.confidence,
                        location: 'push:endpoint',
                        detail: `Push subscription endpoint exposed (scope ${scope}); ${vapidNote}`,
                        value_preview: String(sub.endpoint || '').slice(0, 80),
                        matched_pattern: 'endpoint',
                        source: 'storage',
                    });
                }
            }
        }
    }
    if (scanServiceWorker) {
        stats.scripts = scripts;
        // Control is its own fact: a registration in the list does not
        // necessarily control this page (scopes differ), and control is
        // what puts the worker's fetch handler on every request the page
        // makes — the audit flags SW-controlled pages explicitly.
        const controller = navigator.serviceWorker.controller;
        if (controller) {
            findings.push({
                finding_type: 'service_worker',
                severity: scoring.service_worker.severity,
                confidence: scoring.service_worker.confidence,
                location: 'sw:controller',
                detail: 'Page controlled by a service worker',
                value_preview: String(controller.scriptURL || '').slice(0, 80),
                matched_pattern: 'controller',
                source: 'storage',
            });
        }
    }
    if (scanPush) stats.subscriptions = subscriptions;

    return { findings: findings, stats: stats, truncated: truncated };
};
