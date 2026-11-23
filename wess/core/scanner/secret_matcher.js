// In-browser secret matching.
//
// v0.0 placeholder: the full matcher (regex + entropy, Node-testable)
// lands in v0.1. This stub exists so the module layout matches PLAN.md
// and the Node test harness can be exercised now.

function buildMatcher(config) {
    const { entropyMinLength = 16 } = config || {};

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

    // v0.1 will add key/value pattern matching here.
    function matchRecord(_key, _value, _type, _ent) {
        return [];
    }

    return { matchRecord, entropy };
}

module.exports = { buildMatcher };
