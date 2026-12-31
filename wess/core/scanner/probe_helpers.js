// The shared probe helpers: the privacy-critical reading, stamping, and
// envelope code every value-bearing in-browser probe needs.  Like the
// matcher, this is a plain module ending in its export line;
// wess/core/scanner/probe_assets.py strips that line and inlines the
// declarations the probe source references at each probe's
// __PROBE_HELPERS__ marker — inside the probe's arrow-function scope — so
// one fix (a byte cap, a preview truncation, a cancel-on-overflow) reaches
// every probe at once instead of living in three-to-seven near-identical
// copies.  The node-side suites assemble the
// same artifact through tests/node/load_asset.js, the JS twin of the
// contract.
//
// The helpers are self-contained (no free variables): each takes what it
// needs as parameters, the way buildMatcher does.  Probes that carry the
// marker splice this in; probes that match nothing (posture, quota, the
// escape instrumentation) neither carry the marker nor splice the helpers.
//
//   - compilePattern(pattern): compile one case-insensitive path pattern
//     (a leading "(?i)" is stripped, now a no-op); null when JS cannot
//     compile it.
//   - envelope(findings, stats, truncated): the { findings, stats,
//     truncated } wire shape every value-bearing probe returns.
//   - pushAt(findings, list, location): attach one matcher finding list at
//     a location.
//   - readBlobSlice(blob, maxBytes): read a Blob/File slice under a byte
//     cap as fatal-UTF-8 text.
//   - readBodyExcerpt(res, maxBytes): stream-read a response body under a
//     byte cap as fatal-UTF-8 text.

// Compile the configured suspicious-path patterns for in-browser
// matching.  Patterns are case-insensitive by default, mirroring the
// Python side's re.IGNORECASE; a leading "(?i)" is still stripped for
// backward compatibility (a no-op now).  A pattern JS cannot compile is
// skipped, never fatal: the Python side validates these patterns for its
// own engine, so a JS-incompatible one is a config edge, not a crash.
function compilePattern(pattern) {
    let src = pattern;
    const flags = 'iu';
    if (src.startsWith('(?i)')) {
        src = src.slice(4);
    }
    try {
        return { re: new RegExp(src, flags), source: pattern };
    } catch {
        return null;
    }
}

// The { findings, stats, truncated } envelope: the wire shape the Python
// runner and the node suites parse out of every frame probe.
function envelope(findings, stats, truncated) {
    return { findings: findings, stats: stats, truncated: truncated };
}

// Attach one matcher finding list at a location: the matcher leaves
// location empty (the walker fills it) and stamps its js_walk source;
// the storage audit rewrites both.
function pushAt(findings, list, location) {
    for (const f of list) {
        f.location = location;
        f.source = 'storage';
        findings.push(f);
    }
}

// Slice a Blob/File under the byte cap before reading it — a huge payload
// is never fully buffered — and decode the slice as fatal UTF-8. Returns
// the text, or null when the blob is unreadable (detached) or not valid
// UTF-8 (binary that slipped past the gate, or a slice cut mid-character).
async function readBlobSlice(blob, maxBytes) {
    try {
        const buf = await blob.slice(0, maxBytes).arrayBuffer();
        return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(buf));
    } catch {
        return null;
    }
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

module.exports = { compilePattern, envelope, pushAt, readBlobSlice, readBodyExcerpt };
