// In-browser secret matching.
//
// Standalone, Node-testable module. The exported buildMatcher(config)
// returns { matchRecord, entropy, analyzeJwt }. The Python bridge (core/walker.py)
// reads this file and inlines its body into the page.evaluate call.
//
// Finding objects returned by matchRecord (analyzeJwt emits the same shape
// with the token_analysis type):
//   {
//     finding_type: "secret_key" | "secret_value" | "token_analysis" | "secret_placeholder",
//     severity: "info" | "medium" | "high",
//     confidence: number,
//     location: "",            // filled in by the walker
//     detail: string,
//     value_preview: string,   // truncated to <= previewLimit chars
//     matched_pattern: string, // pattern source, "entropy", "entropy_opaque", or a placeholder pattern
//     source: "js_walk",
//   }
//
// Normalization: encoded values are decoded before matching, so value
// patterns and both entropy tiers also run over percent-decoded, JSON
// string/leaf, and base64 views of the raw value.  Key patterns and
// exclusions test the raw key/value only.  A view matching placeholderPatterns is demoted to a
// secret_placeholder finding (info, 0.3) and never feeds the value or entropy tiers.

// Hard caps on the decode-before-match normalization — engine constants,
// not config knobs: enough to unwrap nested encodings, bounded so a
// pathological value cannot blow up the walk.  JWT dotted segments are
// deliberately not decoded here; token analysis owns JWTs.
const MAX_VIEWS = 12;
const MAX_DECODE_ROUNDS = 3;
const MAX_JSON_LEAVES = 64;
const JSON_LEAF_DEPTH = 3;

// Token shape for the opaque entropy tier: alphanumerics plus the base64
// alphabet and ``_+=-``.  Prose, URLs, and user agents carry spaces or
// punctuation, so they stay out of the tier.
const TOKEN_SHAPE = /^[A-Za-z0-9_+/=-]+$/;

function buildMatcher(config) {
    // Every pattern value comes from wess/config/engine/secrets.yaml (secrets:)
    // and the Python bridge (core/walker.py) always supplies all ten, so
    // nothing is defaulted here: a second copy of those numbers would be free
    // to drift from the shipped config.
    const {
        keyPatterns,
        valuePatterns,
        placeholderPatterns,
        exclusions,
        entropyThreshold,
        entropyMinLength,
        entropyStrongMargin,
        gatedConfidence,
        opaqueConfidence,
        previewLimit,
    } = config ?? {};
    const missing = Object.entries({
        keyPatterns,
        valuePatterns,
        placeholderPatterns,
        exclusions,
        entropyThreshold,
        entropyMinLength,
        entropyStrongMargin,
        gatedConfidence,
        opaqueConfidence,
        previewLimit,
    })
        .filter(([, value]) => value === undefined)
        .map(([name]) => name);
    if (missing.length > 0) {
        throw new TypeError(`buildMatcher: config is missing ${missing.join(', ')}`);
    }

    // Compile patterns once. Each pattern string may carry an inline (?i)
    // flag (Python-style); we translate it to a JS RegExp flag.
    function compile(pattern) {
        let flags = 'u';
        if (pattern.startsWith('(?i)')) {
            pattern = pattern.slice(4);
            flags += 'i';
        }
        try {
            return { re: new RegExp(pattern, flags), source: pattern };
        } catch (e) {
            // Invalid pattern: skip it rather than crash the whole walk.
            // (Config-load validation should have caught this; this is
            //  defense-in-depth.)
            console.error('[wess] Skipping invalid pattern:', pattern, e.message);
            return null;
        }
    }

    const keyRe = keyPatterns.map(compile).filter(Boolean);
    const valueRe = valuePatterns.map(compile).filter(Boolean);
    const exclusionRe = exclusions.map(compile).filter(Boolean);
    const placeholderRe = placeholderPatterns.map(compile).filter(Boolean);

    function entropy(s) {
        if (s.length < entropyMinLength) return 0;
        const freq = {};
        for (const c of s) freq[c] = (freq[c] || 0) + 1;
        let e = 0;
        for (const c in freq) {
            const p = freq[c] / s.length;
            e -= p * Math.log2(p);
        }
        return e;
    }

    // Entropy confidence buckets: at or above threshold + margin the tier
    // carries its ceiling confidence, below it the floor.  The margin and
    // the [floor, ceiling] pairs come from the secrets config.  Gated (key
    // matches a key pattern) buckets sit at or above the opaque (any key)
    // ones at equal H; the severity-dominant ordering keeps cross-tier
    // ranking intact regardless.  Two coarse buckets keep the numbers
    // ordinal — the detail already prints H, so the score reads as a
    // function of the evidence.  Mirrors ``_entropy_confidence`` in
    // secret_match.py.
    function entropyConfidence(e, gated) {
        const [floor, ceiling] = gated ? gatedConfidence : opaqueConfidence;
        return e >= entropyThreshold + entropyStrongMargin ? ceiling : floor;
    }

    // --- normalization -------------------------------------------------

    // Percent-decode one view, or null.  Mirrors the JS throw semantics:
    // any malformed escape invalidates the whole string.  '+' is not a
    // space here (form encoding is a different beast); decodeURIComponent
    // agrees.
    function percentDecode(view) {
        if (!view.includes('%')) return null;
        try {
            const decoded = decodeURIComponent(view);
            return decoded !== view ? decoded : null;
        } catch {
            return null;
        }
    }

    // Bounded leaf walk over a parsed JSON object/array: strings only, at
    // most MAX_JSON_LEAVES of them, at most JSON_LEAF_DEPTH levels below
    // the root.  Object.keys order is the same order the Python mirror
    // walks (dict insertion order).
    function collectJsonLeaves(node) {
        const leaves = [];
        function walk(value, depth) {
            if (leaves.length >= MAX_JSON_LEAVES || depth > JSON_LEAF_DEPTH) return;
            if (typeof value === 'string') {
                leaves.push(value);
                return;
            }
            if (Array.isArray(value)) {
                for (const item of value) walk(item, depth + 1);
                return;
            }
            if (value !== null && typeof value === 'object') {
                for (const key of Object.keys(value)) walk(value[key], depth + 1);
            }
        }
        walk(node, 0);
        return leaves;
    }

    // JSON views of one string: a quoted JSON string parses to a single
    // view; an object/array contributes its leaves.  Numbers, booleans,
    // and null parse to nothing.  NaN/Infinity literals are not JSON; the
    // Python mirror rejects them to match JSON.parse's throw.
    function jsonViews(view) {
        const first = view.charAt(0);
        if (first !== '{' && first !== '[' && first !== '"') return [];
        let parsed;
        try {
            parsed = JSON.parse(view);
        } catch {
            return [];
        }
        if (typeof parsed === 'string') return [parsed];
        if (parsed !== null && typeof parsed === 'object') return collectJsonLeaves(parsed);
        return [];
    }

    // Control characters (other than tab/CR/LF) and DEL mean the decoded
    // bytes were not really text — a base64 blob of binary data, most
    // often.  Such views are dropped.
    function isTextual(text) {
        for (let i = 0; i < text.length; i++) {
            const code = text.charCodeAt(i);
            if ((code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) || code === 0x7f) return false;
        }
        return true;
    }

    // Base64 view of one string, standard or URL-safe alphabet, optional
    // padding, or null.  Shape-gated and length-checked before decoding;
    // the core is re-padded to a multiple of 4, so "QUJD" and "QUJD=="
    // decode alike.  Decoded bytes must be valid UTF-8 and text-like.
    function base64Decode(view) {
        let match = view.match(/^([A-Za-z0-9+/]+)={0,2}$/);
        let core = match ? match[1] : null;
        if (core === null) {
            match = view.match(/^([A-Za-z0-9_-]+)={0,2}$/);
            if (match) core = match[1].replace(/-/g, '+').replace(/_/g, '/');
        }
        // A core that is 1 mod 4 in length can never be canonical base64.
        if (core === null || core.length < 4 || core.length % 4 === 1) return null;
        const bin = core + '='.repeat((4 - (core.length % 4)) % 4);
        let text;
        try {
            const bytes = Uint8Array.from(atob(bin), (c) => c.charCodeAt(0));
            text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        } catch {
            return null;
        }
        return isTextual(text) ? text : null;
    }

    // Decoded views of one value, in a deterministic order: percent,
    // JSON, then base64.  Identity decodes are skipped by the caller's
    // seen-set.
    function decodeViews(view) {
        const out = [];
        const percent = percentDecode(view);
        if (percent !== null) out.push(percent);
        out.push(...jsonViews(view));
        const b64 = base64Decode(view);
        if (b64 !== null) out.push(b64);
        return out;
    }

    // All views of a value: the raw value first, then its decoded forms,
    // breadth-first, deduplicated, capped at MAX_VIEWS within
    // MAX_DECODE_ROUNDS rounds.
    function normalizedViews(value) {
        const views = [value];
        const seen = new Set([value]);
        let frontier = [value];
        for (let round = 0; round < MAX_DECODE_ROUNDS && frontier.length > 0; round++) {
            const next = [];
            for (const view of frontier) {
                for (const decoded of decodeViews(view)) {
                    if (seen.has(decoded)) continue;
                    seen.add(decoded);
                    views.push(decoded);
                    next.push(decoded);
                    if (views.length >= MAX_VIEWS) return views;
                }
            }
            frontier = next;
        }
        return views;
    }

    // --- matching ------------------------------------------------------

    // Match a single record; returns an array of finding objects (may be empty).
    function matchRecord(key, value, type, ent) {
        const findings = [];

        // Exclusion check first, on the raw key and value: exclusions win.
        for (const ex of exclusionRe) {
            if (ex.re.test(key) || ex.re.test(value)) return [];
        }

        // Key-name match (raw key only).
        for (const pat of keyRe) {
            if (pat.re.test(key)) {
                findings.push({
                    finding_type: 'secret_key',
                    severity: 'medium',
                    confidence: 0.5,
                    location: '',
                    detail: `Key '${key}' matches secret pattern`,
                    value_preview: value.slice(0, previewLimit),
                    matched_pattern: pat.source,
                    source: 'js_walk',
                });
            }
        }

        // Placeholder guard: a view that exactly matches a vendor-documented
        // dummy (placeholderPatterns) is demoted to an info-level finding and
        // never feeds the value or entropy tiers — the string stays visible
        // for review instead of firing at full confidence.
        const views = normalizedViews(value);
        const realViews = [];
        for (const view of views) {
            const placeholder = placeholderRe.find((p) => p.re.test(view));
            if (placeholder) {
                findings.push({
                    finding_type: 'secret_placeholder',
                    severity: 'info',
                    confidence: 0.3,
                    location: '',
                    detail: 'Value matches a known placeholder pattern — verify it is not a real credential',
                    value_preview: view.slice(0, previewLimit),
                    matched_pattern: placeholder.source,
                    source: 'js_walk',
                });
                continue;
            }
            realViews.push(view);
        }

        // Value-format match (known secret shapes: AWS keys, PATs, RSA
        // blocks).  Each pattern fires at most once per record, on the
        // first view that matches — raw first, then decoded forms.
        for (const pat of valueRe) {
            for (const view of realViews) {
                if (pat.re.test(view)) {
                    findings.push({
                        finding_type: 'secret_value',
                        severity: 'high',
                        confidence: 0.9,
                        location: '',
                        detail: 'Value matches known secret format',
                        value_preview: view.slice(0, previewLimit),
                        matched_pattern: pat.source,
                        source: 'js_walk',
                    });
                    break;
                }
            }
        }

        // Entropy tiers, string values only.  A high-entropy value under a
        // credential-like key is the strong signal (high).  The same entropy
        // under any other key is an opaque token — session ids, refresh
        // tokens — reported at medium, but only when the value is
        // token-shaped, so URLs, user agents, and prose stay quiet.  Each
        // tier's confidence scales with the measured entropy in two coarse
        // buckets (entropyConfidence).  At most one entropy finding per
        // record.
        if (type === 'string') {
            const keyIsSecret = keyRe.some((p) => p.re.test(key));
            for (let i = 0; i < realViews.length; i++) {
                const view = realViews[i];
                // The caller's entropy shortcut covers the raw value's view:
                // if that view was placeholder-demoted, realViews[0] is a
                // decoded view and the shortcut would read the wrong entropy.
                const e = i === 0 && realViews[0] === views[0] ? ent : entropy(view);
                if (e < entropyThreshold) continue;
                if (keyIsSecret) {
                    findings.push({
                        finding_type: 'secret_value',
                        severity: 'high',
                        confidence: entropyConfidence(e, true),
                        location: '',
                        detail: `High-entropy value (H=${e.toFixed(2)}) under key '${key}'`,
                        value_preview: view.slice(0, previewLimit),
                        matched_pattern: 'entropy',
                        source: 'js_walk',
                    });
                    break;
                }
                if (TOKEN_SHAPE.test(view)) {
                    findings.push({
                        finding_type: 'secret_value',
                        severity: 'medium',
                        confidence: entropyConfidence(e, false),
                        location: '',
                        detail: `Opaque high-entropy value (H=${e.toFixed(2)}) under key '${key}'`,
                        value_preview: view.slice(0, previewLimit),
                        matched_pattern: 'entropy_opaque',
                        source: 'js_walk',
                    });
                    break;
                }
                // Not token-shaped and the key is not credential-like:
                // keep looking — a decoded view may be token-shaped.
            }
        }

        return findings;
    }

    // --- token analysis -------------------------------------------------
    //
    // JWT shape: three dot-separated base64url segments — the signature
    // segment allowed empty, which is exactly how an alg=none token ends.
    // A regex scan finds JWT-shaped substrings embedded in larger text (a
    // "Bearer <token>" header value, a body excerpt, a script's source), so
    // one analyzer serves whole values and embedded tokens alike.  The gate
    // against random dotted text: the first segment must base64url-decode
    // to a JSON object carrying an "alg" key — every real JWT header has
    // one — and the second to a JSON object too.  Both segments decode
    // through the same base64Decode as the normalization pass (URL-safe
    // alphabet, padding repair, fatal UTF-8); the scan is capped per input.
    //
    // Signals, in the plan's order: alg=none (header.alg lowercased ===
    // 'none' — a signature-verification bypass; high, 0.9), an expired exp
    // (a NumericDate number in the past; medium, 0.7), and sensitive claims
    // (top-level payload names matching the key patterns; medium, 0.7).  A
    // well-formed token with none of the signals is not a finding.  The
    // token itself is the value preview (<= previewLimit chars), the same policy as
    // every other tier.  Exclusions win first, on the raw value, like
    // matchRecord.  The Python mirror is SecretMatcher.analyze_jwt in
    // core/scanner/secret_match.py.
    const JWT_SHAPE = /[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g;
    const MAX_JWT_CANDIDATES = 32;

    function analyzeJwt(value) {
        const findings = [];
        for (const ex of exclusionRe) {
            if (ex.re.test(value)) return findings;
        }
        const nowSeconds = Date.now() / 1000;
        const seen = new Set();
        let scanned = 0;
        for (const match of String(value).matchAll(JWT_SHAPE)) {
            if (scanned >= MAX_JWT_CANDIDATES) break;
            scanned += 1;
            const token = match[0];
            if (seen.has(token)) continue;
            seen.add(token);
            const parts = token.split('.');
            const headerText = base64Decode(parts[0]);
            const payloadText = headerText === null ? null : base64Decode(parts[1]);
            if (headerText === null || payloadText === null) continue;
            let header;
            let payload;

            try {
                header = JSON.parse(headerText);
                payload = JSON.parse(payloadText);
            } catch {
                continue;
            }
            if (header === null || typeof header !== 'object' || Array.isArray(header)) continue;
            if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) continue;
            if (!('alg' in header)) continue;
            const algNone = String(header.alg).trim().toLowerCase() === 'none';
            const expired = typeof payload.exp === 'number' && payload.exp < nowSeconds;
            const sensitive = Object.keys(payload).filter((name) => keyRe.some((pat) => pat.re.test(name)));
            if (!algNone && !expired && sensitive.length === 0) continue;
            const signals = [];
            if (algNone) signals.push('alg=none');
            if (expired) signals.push(`expired (exp=${payload.exp})`);
            if (sensitive.length > 0) signals.push(`sensitive claims (${sensitive.join(', ')})`);
            findings.push({
                finding_type: 'token_analysis',
                severity: algNone ? 'high' : 'medium',
                confidence: algNone ? 0.9 : 0.7,
                location: '',
                detail: 'Decoded JWT: ' + signals.join('; '),
                value_preview: token.slice(0, previewLimit),
                matched_pattern: algNone ? 'jwt_alg_none' : expired ? 'jwt_expired' : 'jwt_sensitive_claims',
                source: 'js_walk',
            });
        }
        return findings;
    }

    return { matchRecord, entropy, analyzeJwt };
}

module.exports = { buildMatcher };
