// In-browser Web Storage probe: snapshots localStorage and sessionStorage in
// the calling frame's own execution context and runs the secret matcher over
// every key name and value. Only matched findings cross the IPC boundary
// (values appear as <= 80-char previews), mirroring the walker's privacy
// invariant. The probe is read-only: it never writes, clears or deletes
// anything.
//
// The matcher body (secret_matcher.js) is spliced in at the sole marker in
// the function body below by wess/core/scanner/storage/assets.py:
// build_storage_probe_script(), so the storage probe and the JS object-graph
// walker always share one matching engine.
//
// The asset is a single arrow function taking { maxKeysPerStore, patterns }
// and returning { findings, stats, truncated }:
//
//   - findings: raw finding dicts (the walker's wire shape) with location
//     set to '<store>:<key>', e.g. 'localStorage:auth_token'.
//   - stats: { localStorage: n, sessionStorage: m } — how many keys
//     were scanned in each store. Counts only; values never cross.
//   - truncated: { localStorage: bool, sessionStorage: bool } — whether the
//     store held more keys than maxKeysPerStore; the rest are skipped, not
//     silently dropped.
//
// Storage access throws on blocked cookies and opaque origins; every access
// is wrapped, so such frames simply contribute no findings.

({ maxKeysPerStore, patterns }) => {
    // --- inlined from core/scanner/secret_matcher.js ---
    __MATCHER_BODY__;
    const matcher = buildMatcher(patterns);
    const { matchRecord, entropy, analyzeJwt } = matcher;

    const findings = [];
    const stats = { localStorage: 0, sessionStorage: 0 };
    const truncated = { localStorage: false, sessionStorage: false };

    function probeStore(label, getStore) {
        let store;
        try {
            // Reading the store itself can throw (blocked third-party
            // storage, opaque origins); the frame has no readable storage.
            store = getStore();
            if (!store) return;
            let len;
            try {
                len = store.length;
            } catch {
                return;
            }
            if (len > maxKeysPerStore) {
                truncated[label] = true;
                len = maxKeysPerStore;
            }
            for (let i = 0; i < len; i++) {
                let key;
                try {
                    key = store.key(i);
                } catch {
                    continue;
                }
                if (key === null || key === undefined) continue;
                let value;
                try {
                    value = store.getItem(key);
                } catch {
                    continue;
                }
                if (value === null) continue;
                stats[label] += 1;
                // The same tiers as the walker: key patterns on the key,
                // value patterns + both entropy tiers over the value's
                // normalized views.
                for (const f of matchRecord(key, value, 'string', entropy(value))) {
                    f.location = label + ':' + key;
                    f.source = 'storage';
                    findings.push(f);
                }
                for (const f of analyzeJwt(value)) {
                    f.location = label + ':' + key;
                    f.source = 'storage';
                    findings.push(f);
                }
            }
        } catch {
            // getItem/key can throw on a mutating store; skip the frame.
        }
    }

    probeStore('localStorage', () => window.localStorage);
    probeStore('sessionStorage', () => window.sessionStorage);

    return { findings: findings, stats: stats, truncated: truncated };
};
