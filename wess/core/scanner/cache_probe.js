// In-browser Cache API probe: enumerates every cache in the calling frame's
// own context — keys first, never a blind matchAll — and runs the secret
// matcher over cached request URLs (path against the suspicious-path list,
// every query parameter as a key/value record), cached response headers
// (Set-Cookie split into its name=value pair), and a Content-Type-gated
// body excerpt under a byte cap. Only matched findings cross the IPC
// boundary (values appear as <= 80-char previews), mirroring the walker's
// privacy invariant. The probe is read-only: it never writes, puts, deletes
// or clears anything.
//
// The matcher body (secret_matcher.js) is spliced in at the sole marker in
// the function body below by wess/core/scanner/storage/assets.py:
// build_cache_probe_script(), so this probe and the JS object-graph
// walker always share one matching engine.
//
// The asset is a single async arrow function taking
// { maxEntriesPerCache, maxBodyBytes, suspiciousPaths, patterns, scoring } and
// returning { findings, stats, truncated }:
//
//   - findings: raw finding dicts (the walker's wire shape). The matcher
//     emits its walker-shaped types (secret_key/secret_value), which the
//     Python runner remaps to storage_secret; the suspicious-path check
//     emits vuln_path directly, a probe-native type the runner passes
//     through. Locations are 'cache:<cache>/<url-without-query>', suffixed
//     '?<param>' for query-parameter matches, '/response-headers/<Name>'
//     for header matches, '/set-cookie/<name>' for cookie pairs, and
//     '/body' for body excerpts. Query values never enter a location —
//     they are exactly where signed/presigned tokens hide.
//   - stats: { '<cache>': n } — how many entries each cache yielded.
//     Counts only; values never cross.
//   - truncated: { '<cache>': bool } — whether the cache held more entries
//     than maxEntriesPerCache; the rest are skipped, not silently dropped.
//
// Enumerate before reading: caches.keys() lists the caches before any of
// them is opened, and cache.keys() lists the entries before any response
// is matched or any body is read, so a huge cache is never blind-scanned
// (the memory/DoS risk a matchAll() would carry). Cache API has no
// read-only open: a cache deleted between keys() and open() is recreated
// empty by the engine and contributes no entries. The Cache API is a
// secure-context API: on plain http:// targets (other than localhost)
// `caches` is undefined and the probe contributes nothing.

async ({ maxEntriesPerCache, maxBodyBytes, suspiciousPaths, patterns, scoring }) => {
    // --- inlined from core/scanner/secret_matcher.js ---
    __MATCHER_BODY__;
    const matcher = buildMatcher(patterns);
    const { matchRecord, entropy, analyzeJwt } = matcher;

    const findings = [];
    const stats = {};
    const truncated = {};

    // Compile the configured suspicious-path patterns for in-browser
    // matching, with the matcher's own inline (?i) convention. A pattern
    // JS cannot compile is skipped, never fatal: the Python side validates
    // these patterns for its own engine (the network layer compiles them
    // with re), so a JS-incompatible one is a config edge, not a crash.
    function compilePattern(pattern) {
        let src = pattern;
        let flags = 'u';
        if (src.startsWith('(?i)')) {
            src = src.slice(4);
            flags += 'i';
        }
        try {
            return { re: new RegExp(src, flags), source: pattern };
        } catch {
            return null;
        }
    }
    const pathPatterns = (Array.isArray(suspiciousPaths) ? suspiciousPaths : []).map(compilePattern).filter(Boolean);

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

    // The leading name=value pair of one Set-Cookie value: the ';'-separated
    // attributes after it are hygiene noise the cookie surface already
    // audits, so only the pair is matched here.
    function cookiePair(value) {
        const first = value.split(';')[0].trim();
        const eq = first.indexOf('=');
        if (eq <= 0) return null;
        return [first.slice(0, eq), first.slice(eq + 1)];
    }

    // Bodies are read only for text-ish types: binary and compressed
    // payloads are skipped (the Content-Type gate), and a missing
    // Content-Type is skipped too — an unknown type is not worth buffering.
    function isReadableBody(contentType, contentEncoding) {
        if (contentEncoding && contentEncoding.toLowerCase() !== 'identity') return false;
        if (!contentType) return false;
        const t = contentType.toLowerCase();
        return (
            t.startsWith('text/') ||
            t.includes('json') ||
            t.includes('xml') ||
            t.includes('html') ||
            t.includes('javascript') ||
            t.includes('ecmascript') ||
            t.includes('csv') ||
            t.includes('yaml')
        );
    }

    // Read at most maxBytes of the response body through its stream, then
    // cancel: an oversized body is never fully buffered. Returns the
    // excerpt decoded as UTF-8, or null when the body is missing,
    // unreadable, or not valid UTF-8 text (binary that slipped past the
    // gate, or an excerpt cut mid-character).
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

    // One cached entry: URL (suspicious path, then query parameters), then
    // the response (headers, then the gated body excerpt). Every step is
    // wrapped: a broken entry contributes what it can, never the scan.
    async function inspectEntry(cache, cacheName, request) {
        let url;
        try {
            url = new URL(request.url);
        } catch {
            return;
        }
        // Location base: scheme://host/path. The query string is exactly
        // where signed/presigned tokens hide, so query values never enter
        // a location — parameter names do (the same information class as
        // an IndexedDB record key), values only as matcher previews.
        const base = 'cache:' + cacheName + '/' + url.origin + url.pathname;

        // Suspicious-path check on the path portion, with the same
        // normalization the network layer applies (scheme+host stripped,
        // leading slash kept, query and fragment never tested). One
        // finding per entry, first matching pattern wins.
        for (const pat of pathPatterns) {
            if (pat.re.test(url.pathname)) {
                findings.push({
                    finding_type: 'vuln_path',
                    severity: scoring.vuln_path.severity,
                    confidence: scoring.vuln_path.confidence,
                    location: base,
                    detail: `Cached request URL matched suspicious path pattern ${pat.source}`,
                    value_preview: url.pathname.slice(0, 80),
                    matched_pattern: pat.source,
                    source: 'storage',
                });
                break;
            }
        }

        // Query parameters as key/value records: '?api_key=...' fires the
        // key tier on the parameter name and the value tiers (known
        // formats, both entropy tiers) on the value's normalized views.
        url.searchParams.forEach((value, name) => {
            pushAt(matchRecord(name, value, 'string', entropy(value)), base + '?' + name);
            pushAt(analyzeJwt(value), base + '?' + name);
        });

        let res;
        try {
            res = await cache.match(request);
        } catch {
            return;
        }
        if (!res) return;

        // Response headers: name as key, value as value. 'authorization',
        // 'x-api-key' and friends fire the key tier on the name; a
        // high-entropy header value under a credential-like name fires the
        // entropy tier (the replay/leak surface). Set-Cookie is skipped in
        // the forEach pass — browsers withhold it there, and the pair
        // split below is the truthful read (getSetCookie when the engine
        // offers it).
        try {
            res.headers.forEach((value, name) => {
                if (name.toLowerCase() === 'set-cookie') return;
                pushAt(matchRecord(name, value, 'string', entropy(value)), base + '/response-headers/' + name);
                pushAt(analyzeJwt(value), base + '/response-headers/' + name);
            });
            const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
            for (const raw of setCookies) {
                const pair = cookiePair(raw);
                if (pair) {
                    pushAt(matchRecord(pair[0], pair[1], 'string', entropy(pair[1])), base + '/set-cookie/' + pair[0]);
                    pushAt(analyzeJwt(pair[1]), base + '/set-cookie/' + pair[0]);
                }
            }
        } catch {
            // Headers unreadable: the URL findings still stand.
        }

        // Body: Content-Type-gated excerpt under the byte cap, matched as a
        // value-only record (the empty key can never fire the key tier, and
        // the opaque entropy tier stays quiet on prose — not token-shaped).
        if (!isReadableBody(res.headers.get('content-type'), res.headers.get('content-encoding'))) return;
        const text = await readBodyExcerpt(res, maxBodyBytes);
        if (text === null) return;
        pushAt(matchRecord('', text, 'string', entropy(text)), base + '/body');
        pushAt(analyzeJwt(text), base + '/body');
    }

    if (typeof caches === 'undefined' || typeof caches.keys !== 'function') {
        return { findings: findings, stats: stats, truncated: truncated };
    }
    let names;
    try {
        names = await caches.keys();
    } catch {
        return { findings: findings, stats: stats, truncated: truncated };
    }
    for (const name of names) {
        if (!name) continue;
        const cacheName = String(name);
        let cache;
        try {
            // keys() confirmed the cache exists; open() on a cache deleted
            // in the race recreates it empty (no read-only open exists),
            // and an empty cache contributes no entries.
            cache = await caches.open(cacheName);
        } catch {
            continue;
        }
        let keys;
        try {
            // Keys-first enumeration: the entry list is capped before a
            // single response is matched, so a huge cache is never
            // blind-scanned.
            keys = await cache.keys();
        } catch {
            continue;
        }
        const limit = Math.min(keys.length, maxEntriesPerCache);
        stats[cacheName] = limit;
        if (keys.length > maxEntriesPerCache) truncated[cacheName] = true;
        for (let i = 0; i < limit; i++) {
            await inspectEntry(cache, cacheName, keys[i]);
        }
    }

    return { findings: findings, stats: stats, truncated: truncated };
};
