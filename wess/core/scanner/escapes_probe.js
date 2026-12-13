// In-browser escape probe (the plan's "where stored data escapes" scope):
// reads the per-frame recordings the document-start instrumentation
// (escapes_init.js, installed before navigation) accumulated from document
// start — sendBeacon calls (endpoint URL + payload descriptor),
// BroadcastChannel messages, wildcard-'*' postMessage calls, and the
// storage-event listener count — and matches them with the spliced JS
// matcher:
//
//   - beacon URLs: every query parameter as a key/value record (signed /
//     presigned endpoints, ?api_key=…); query values never enter a
//     location — parameter names do (the cache probe's rule);
//   - beacon payloads: string-ish text, FormData form entries (name as
//     key, value as value), and Blob/File slices read under a byte cap (a
//     Blob has no synchronous read, so the instrumentation records the
//     reference and this probe reads a slice);
//   - BroadcastChannel messages: the channel name as key, the message as
//     value — plus one observation per channel used and one per
//     storage-event listener (the cross-tab propagation itself);
//   - wildcard postMessage content: value-only records, plus one aggregate
//     observation for the wildcard usage.
//
// Only matched findings and the deterministic observations cross the IPC
// boundary (values appear as <= 80-char previews), mirroring the walker's
// privacy invariant.  The probe is read-only in the strictest sense: the
// recordings are the page's own past calls — it never sends, posts,
// listens, or changes anything.
//
// The matcher body (secret_matcher.js) is spliced in at the sole marker in
// the function body below by wess/core/scanner/storage/assets.py:
// build_escapes_probe_script(), so this probe and the JS object-graph
// walker always share one matching engine.
//
// The asset is a single async arrow function taking
// { maxBlobBytes, scanBeacon, scanCrossTab, scanPostMessage, patterns, scoring } and
// returning { findings, stats, truncated }:
//
//   - findings: raw finding dicts (the walker's wire shape).  Escape
//     types: 'beacon_exposure', 'cross_tab_leak' and 'wildcard_postmessage'
//     (probe-native — the runner passes them through); a JWT decoded in an
//     escape keeps its own 'token_analysis' type — the JWT semantics
//     outrank the channel it rode.  Locations are
//     'beacon:<origin><path>[?<param>]' / '.../payload' /
//     '.../payload/<field>', 'broadcast:<channel>', 'storage-event:listener'
//     and 'postmessage:*'.
//   - stats: { beacons } / { channels, messages, storageListeners } /
//     { postMessages } — how many records each half inspected.  Counts
//     only; values never cross.
//   - truncated: the recording's own flags — over-cap activity was
//     recorded as truncated, never silently dropped.
//
// The three scan flags gate the halves independently so deselecting one
// surface never leaks another's recordings across the IPC boundary.
// Without the instrumentation (escapes_init.js not installed — no escape
// surface enabled) the recording is absent and the probe contributes
// nothing.

async ({ maxBlobBytes, scanBeacon, scanCrossTab, scanPostMessage, patterns, scoring }) => {
    // --- inlined from core/scanner/secret_matcher.js ---
    __MATCHER_BODY__;
    const matcher = buildMatcher(patterns);
    const { matchRecord, entropy, analyzeJwt } = matcher;

    const findings = [];
    const stats = {};
    const truncated = {};

    // The recordings the instrumentation accumulated in this frame.
    const recording = typeof window !== 'undefined' && window.__wessEscapes ? window.__wessEscapes : null;
    if (!recording) {
        return { findings: findings, stats: stats, truncated: truncated };
    }
    if (recording.truncated) {
        for (const [kind, flag] of Object.entries(recording.truncated)) {
            if (flag) truncated[kind] = true;
        }
    }

    // One observation finding: a deterministic fact about what the page
    // did (a channel used, a listener attached, wildcard messages sent) —
    // no value crosses; the detail carries the context.
    function observe(type, location, detail, matchedPattern) {
        findings.push({
            finding_type: type,
            severity: scoring[type].severity,
            confidence: scoring[type].confidence,
            location: location,
            detail: detail,
            value_preview: '',
            matched_pattern: matchedPattern,
            source: 'storage',
        });
    }

    // Attach one matcher finding list at a location under the escape
    // surface's own type: the matcher's walker-shaped types
    // (secret_key/secret_value) are rewritten, while token_analysis and
    // secret_placeholder keep their own type — the semantics outrank the
    // channel it rode.
    function pushEscape(list, location, escapeType) {
        for (const f of list) {
            const keepsType = f.finding_type === 'token_analysis' || f.finding_type === 'secret_placeholder';
            if (!keepsType) f.finding_type = escapeType;
            f.location = location;
            f.source = 'storage';
            findings.push(f);
        }
    }

    // The frame's base URL for resolving relative beacon endpoints; a
    // missing location (opaque context) leaves only absolute URLs
    // resolvable.
    const baseHref =
        typeof location !== 'undefined' && location && typeof location.href === 'string' ? location.href : undefined;

    if (scanBeacon && Array.isArray(recording.beacons)) {
        let beacons = 0;
        for (const b of recording.beacons) {
            if (!b || typeof b.url !== 'string') continue;
            let url;
            try {
                url = new URL(b.url, baseHref);
            } catch {
                continue;
            }
            // sendBeacon only carries http(s) payloads; anything else
            // never went out.
            if (url.protocol !== 'http:' && url.protocol !== 'https:') continue;
            beacons++;
            // Location base: scheme://host/path. The query string is
            // exactly where signed/presigned tokens hide, so query values
            // never enter a location — parameter names do.
            const base = 'beacon:' + url.origin + url.pathname;
            url.searchParams.forEach((value, name) => {
                pushEscape(matchRecord(name, value, 'string', entropy(value)), base + '?' + name, 'beacon_exposure');
                pushEscape(analyzeJwt(value), base + '?' + name, 'beacon_exposure');
            });
            if (typeof b.text === 'string' && b.text !== '') {
                pushEscape(matchRecord('', b.text, 'string', entropy(b.text)), base + '/payload', 'beacon_exposure');
                pushEscape(analyzeJwt(b.text), base + '/payload', 'beacon_exposure');
            }
            if (Array.isArray(b.entries)) {
                for (const entry of b.entries) {
                    const name = String(entry[0] || '');
                    // A File field records its name only (null value):
                    // the key tier can still fire on the field name.
                    const value = typeof entry[1] === 'string' ? entry[1] : '';
                    pushEscape(
                        matchRecord(name, value, 'string', entropy(value)),
                        base + '/payload/' + name,
                        'beacon_exposure'
                    );
                    pushEscape(analyzeJwt(value), base + '/payload/' + name, 'beacon_exposure');
                }
            }
            if (b.blob && typeof b.blob.slice === 'function') {
                try {
                    const buf = await b.blob.slice(0, maxBlobBytes).arrayBuffer();
                    const text = new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(buf));
                    pushEscape(matchRecord('', text, 'string', entropy(text)), base + '/payload', 'beacon_exposure');
                    pushEscape(analyzeJwt(text), base + '/payload', 'beacon_exposure');
                } catch {
                    // Unreadable blob (detached, or binary that is not
                    // valid UTF-8): the URL findings still stand.
                }
            }
        }
        stats.beacons = beacons;
    }

    if (scanCrossTab && Array.isArray(recording.channels)) {
        // Messages grouped by channel, in first-post order: one
        // observation per channel, then its messages' matches.
        const order = [];
        const byName = new Map();
        let messages = 0;
        for (const m of recording.channels) {
            if (!m) continue;
            messages++;
            const name = typeof m.name === 'string' ? m.name : '';
            if (!byName.has(name)) {
                byName.set(name, []);
                order.push(name);
            }
            byName.get(name).push(m);
        }
        for (const name of order) {
            const msgs = byName.get(name);
            observe(
                'cross_tab_leak',
                'broadcast:' + name,
                `${msgs.length} message(s) broadcast on BroadcastChannel '${name}' — delivered to every same-origin tab`,
                'channel'
            );
            for (const m of msgs) {
                const text = typeof m.text === 'string' ? m.text : '';
                if (text === '') continue;
                pushEscape(matchRecord(name, text, 'string', entropy(text)), 'broadcast:' + name, 'cross_tab_leak');
                pushEscape(analyzeJwt(text), 'broadcast:' + name, 'cross_tab_leak');
            }
        }
        stats.channels = order.length;
        stats.messages = messages;
        if (typeof recording.storageListeners === 'number' && recording.storageListeners > 0) {
            stats.storageListeners = recording.storageListeners;
            observe(
                'cross_tab_leak',
                'storage-event:listener',
                'Page listens for cross-tab storage events — every storage write, including any secret this audit finds, is broadcast to all same-origin tabs',
                'storage_listener'
            );
        }
    }

    if (scanPostMessage && Array.isArray(recording.postMessages)) {
        const count = recording.postMessages.length;
        if (count > 0) {
            const atLeast = truncated.postMessages ? 'at least ' : '';
            stats.postMessages = count;
            observe(
                'wildcard_postmessage',
                'postmessage:*',
                `Page sent ${atLeast}${count} message(s) with wildcard '*' target origin — any origin holding a reference to this window receives them`,
                'wildcard'
            );
            for (const m of recording.postMessages) {
                const text = typeof m.text === 'string' ? m.text : '';
                if (text === '') continue;
                pushEscape(matchRecord('', text, 'string', entropy(text)), 'postmessage:*', 'wildcard_postmessage');
                pushEscape(analyzeJwt(text), 'postmessage:*', 'wildcard_postmessage');
            }
        }
    }

    return { findings: findings, stats: stats, truncated: truncated };
};
