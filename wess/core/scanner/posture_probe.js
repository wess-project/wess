// In-browser permission & feature-policy posture probe: queries
// navigator.permissions.query() for the security-relevant permission names
// supplied through options, reads the document's feature policy
// (document.featurePolicy, falling back to document.permissionsPolicy), and
// records the security-context state. Only deterministic API state crosses
// the IPC boundary: a granted permission, a blocked feature, or an insecure
// context — each a slim { location, detail } observation. The probe never
// requests, revokes, or changes any permission.
//
// The asset is a single async arrow function taking an options argument
// (no matcher splice: posture findings match no secrets, so the probe
// script is read straight from this file) and returns { findings, stats }:
//
//   - findings: slim { location, detail } dicts at 'permission:<name>',
//     'feature-policy:<feature>', or 'security-context'.
//   - stats: { permissions: n, features: m } — how many names each half
//     queried. Counts only; nothing else is serialized.
//
// navigator.permissions may be absent (older engines) or reject an unknown
// name; each query is individually guarded, so an unsupported name is
// skipped, never fatal. window.isSecureContext === false is reported, not
// assumed: the Cache API, OPFS, Service Worker, and Push surfaces are
// secure-context APIs and contribute nothing on plain http:// targets — the
// finding names that reason instead of leaving a silent gap.

async (options) => {
    const findings = [];
    const stats = { permissions: 0, features: 0 };

    // --- permissions query -------------------------------------------
    // The permission names are injected by the caller (options.permissions,
    // from the engine config); arbitrary names need no code change here.
    const PERMISSION_NAMES = options.permissions;
    if (
        typeof navigator !== 'undefined' &&
        navigator.permissions &&
        typeof navigator.permissions.query === 'function'
    ) {
        for (const name of PERMISSION_NAMES) {
            let state;
            try {
                state = (await navigator.permissions.query({ name: name })).state;
            } catch {
                // Unknown name in this engine: skip, never fatal.
                continue;
            }
            stats.permissions += 1;
            if (state === 'granted') {
                findings.push({
                    location: 'permission:' + name,
                    detail: `Permission '${name}' is granted to this origin`,
                });
            }
        }
    }

    // --- feature policy ----------------------------------------------
    //
    // Report the features the policy BLOCKS: deliberate restrictions are
    // posture observations; default-allowed is the uninteresting norm.
    // Feature names are injected by the caller (options.features, engine config).
    const FEATURES = options.features;
    const policy = typeof document !== 'undefined' ? (document.featurePolicy ?? document.permissionsPolicy) : undefined;
    if (policy && typeof policy.allowsFeature === 'function') {
        for (const feature of FEATURES) {
            let allowed;
            try {
                allowed = policy.allowsFeature(feature);
            } catch {
                continue;
            }
            stats.features += 1;
            if (!allowed) {
                findings.push({
                    location: 'feature-policy:' + feature,
                    detail: `Feature '${feature}' is blocked by the document's feature policy`,
                });
            }
        }
    }

    // --- security context --------------------------------------------
    if (typeof window !== 'undefined' && window.isSecureContext === false) {
        findings.push({
            location: 'security-context',
            detail: 'Page is not a secure context: Cache API, OPFS, Service Worker and Push probes contribute nothing here',
        });
    }

    return { findings: findings, stats: stats };
};
