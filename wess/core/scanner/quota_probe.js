// In-browser quota/persistence inventory probe: reads navigator.storage.
// estimate() (usage-vs-quota) and navigator.storage.persisted() (the
// persistent-bucket state) once per origin. Only deterministic API state
// crosses the IPC boundary: a usage ratio at or above the configured
// threshold, and a granted persistence — each a storage_quota info finding.
// The probe never calls persist(), requests a permission, or clears
// anything: read-only by construction.
//
// The asset is a single async arrow function taking { usage_threshold, scoring }
// (no matcher splice: inventory findings match no secrets, so the probe
// script is read straight from this file) and returns { findings, stats,
// persisted }:
//
//   - findings: storage_quota dicts at 'quota:usage' / 'quota:persistence',
//     carrying the full Finding shape (the Python adapter injects only the
//     risk text).
//   - stats: { estimates: n, persisted: n } — how many APIs each half read.
//   - persisted: the persisted() boolean (false when the API is absent or
//     rejects), feeding the Python-side severity elevation of secrets in
//     persistent storage.
//
// estimate() and persisted() are individually guarded: an absent API or a
// rejected call is skipped, never fatal. estimate() returns padded numbers
// (the engine pads cross-origin data into usage), so the usage finding is
// informational, never a precise measurement.

async (opts) => {
    const findings = [];
    const stats = { estimates: 0, persisted: 0 };
    const threshold = opts && typeof opts.usage_threshold === 'number' ? opts.usage_threshold : 1;
    let persisted = false;

    // --- usage vs quota --------------------------------------------------
    if (typeof navigator !== 'undefined' && navigator.storage && typeof navigator.storage.estimate === 'function') {
        let est;
        try {
            est = await navigator.storage.estimate();
        } catch {
            est = null;
        }
        if (est && typeof est.usage === 'number' && typeof est.quota === 'number' && est.quota > 0) {
            stats.estimates += 1;
            const ratio = est.usage / est.quota;
            if (ratio >= threshold) {
                findings.push({
                    finding_type: 'storage_quota',
                    severity: opts.scoring.storage_quota.severity,
                    confidence: opts.scoring.storage_quota.confidence,
                    location: 'quota:usage',
                    detail: `Storage usage ${est.usage} of ${est.quota} bytes (${(ratio * 100).toFixed(1)}%) is at or above the configured threshold of ${(threshold * 100).toFixed(1)}%; usage is a padded estimate`,
                    value_preview: `usage=${est.usage} quota=${est.quota}`,
                    matched_pattern: 'usage_threshold',
                    source: 'storage',
                });
            }
        }
    }

    // --- persistent bucket -------------------------------------------------
    if (typeof navigator !== 'undefined' && navigator.storage && typeof navigator.storage.persisted === 'function') {
        try {
            persisted = (await navigator.storage.persisted()) === true;
            stats.persisted += 1;
        } catch {
            persisted = false;
        }
        if (persisted) {
            findings.push({
                finding_type: 'storage_quota',
                severity: opts.scoring.storage_quota.severity,
                confidence: opts.scoring.storage_quota.confidence,
                location: 'quota:persistence',
                detail: 'Origin storage is persistent: it survives eviction and browser restarts, so secrets in quota-managed storage (Web Storage, IndexedDB, Cache API, OPFS) are long-lived',
                value_preview: 'persisted=true',
                matched_pattern: 'persistence',
                source: 'storage',
            });
        }
    }

    return { findings: findings, stats: stats, persisted: persisted };
};
