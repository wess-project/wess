// In-browser secret matching.
//
// Standalone, Node-testable module. The exported buildMatcher(config)
// returns { matchRecord, entropy }. The Python bridge (core/walker.py)
// reads this file and inlines its body into the page.evaluate call.
//
// Finding objects returned by matchRecord:
//   {
//     finding_type: "secret_key" | "secret_value",
//     severity: "medium" | "high",
//     confidence: number,
//     location: "",            // filled in by the walker
//     detail: string,
//     value_preview: string,   // truncated to <= 80 chars
//     matched_pattern: string,
//     source: "js_walk",
//   }

function buildMatcher(config) {
    // Every pattern value comes from wess/config/default.yaml (secrets:) and
    // the Python bridge (core/walker.py) always supplies all five, so nothing
    // is defaulted here: a second copy of those numbers would be free to
    // drift from the shipped config.
    const { keyPatterns, valuePatterns, exclusions, entropyThreshold, entropyMinLength } = config ?? {};
    const missing = Object.entries({ keyPatterns, valuePatterns, exclusions, entropyThreshold, entropyMinLength })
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

    // Match a single record; returns an array of finding objects (may be empty).
    function matchRecord(key, value, type, ent) {
        const findings = [];
        const preview = value.slice(0, 80);

        // Exclusion check: skip if key or value matches an exclusion pattern.
        for (const ex of exclusionRe) {
            if (ex.re.test(key) || ex.re.test(value)) return [];
        }

        // Key-name match.
        for (const pat of keyRe) {
            if (pat.re.test(key)) {
                findings.push({
                    finding_type: 'secret_key',
                    severity: 'medium',
                    confidence: 0.5,
                    location: '',
                    detail: `Key '${key}' matches secret pattern`,
                    value_preview: preview,
                    matched_pattern: pat.source,
                    source: 'js_walk',
                });
            }
        }

        // Value-format match (known secret shapes: AWS keys, PATs, RSA blocks).
        for (const pat of valueRe) {
            if (pat.re.test(value)) {
                findings.push({
                    finding_type: 'secret_value',
                    severity: 'high',
                    confidence: 0.9,
                    location: '',
                    detail: 'Value matches known secret format',
                    value_preview: preview,
                    matched_pattern: pat.source,
                    source: 'js_walk',
                });
            }
        }

        // High-entropy value under a secret-like key.
        if (type === 'string' && ent >= entropyThreshold && keyRe.some((p) => p.re.test(key))) {
            findings.push({
                finding_type: 'secret_value',
                severity: 'high',
                confidence: 0.7,
                location: '',
                detail: `High-entropy value (H=${ent.toFixed(2)}) under key '${key}'`,
                value_preview: preview,
                matched_pattern: 'entropy',
                source: 'js_walk',
            });
        }

        return findings;
    }

    return { matchRecord, entropy };
}

module.exports = { buildMatcher };
