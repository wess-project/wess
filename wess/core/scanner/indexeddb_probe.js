// In-browser IndexedDB probe: enumerates every database and object store in
// the calling frame's own context and runs the secret matcher over record
// keys, record values, Blob/File payloads (under a byte cap) and stored
// CryptoKey objects. Only matched findings cross the IPC boundary (values
// appear as <= 80-char previews), mirroring the walker's privacy invariant.
// The probe is read-only: it never writes, puts, deletes or clears anything.
//
// The matcher body (secret_matcher.js) is spliced in at the sole marker in
// the function body below by wess/core/scanner/storage/assets.py:
// build_indexeddb_probe_script(), so this probe and the JS object-graph
// walker always share one matching engine.
//
// The asset is a single async arrow function taking
// { maxRecordsPerStore, maxBlobBytes, maxDepth, patterns, scoring } and returning
// { findings, stats, truncated }:
//
//   - findings: raw finding dicts (the walker's wire shape) with location
//     set to 'indexeddb:<db>/<store>/<key>' (plus '/<property>' for
//     property-level matches).
//   - stats: { '<db>/<store>': n } — how many records each store yielded.
//     Counts only; values never cross.
//   - truncated: { '<db>/<store>': bool } — whether the store held more
//     records than maxRecordsPerStore; the rest are skipped, not silently
//     dropped.
//
// Read-only discipline: a database is only opened after databases()
// confirms it exists, and an upgrade transaction that fires anyway (the
// database was deleted between the call and the open) is aborted, so the
// probe never creates a database. Every storage access is wrapped, so a
// frame with blocked or broken IndexedDB simply contributes no findings.

async ({ maxRecordsPerStore, maxBlobBytes, maxDepth, patterns, scoring }) => {
    // --- inlined from core/scanner/secret_matcher.js ---
    __MATCHER_BODY__;
    const matcher = buildMatcher(patterns);
    const { matchRecord, entropy, analyzeJwt } = matcher;

    const findings = [];
    const stats = {};
    const truncated = {};

    function isCryptoKey(val) {
        return typeof CryptoKey !== 'undefined' && val instanceof CryptoKey;
    }

    function isBlobLike(val) {
        return typeof Blob !== 'undefined' && val instanceof Blob;
    }

    // Match one value at `label`: strings/numbers go through the matcher's
    // normalizing tiers, Blob/File payloads are read under the byte cap,
    // CryptoKeys are reported by presence (key material is never previewed),
    // and plain objects/arrays recurse to maxDepth.
    async function scanValue(label, key, val, depth) {
        if (val === null || val === undefined) return;
        if (isCryptoKey(val)) {
            findings.push({
                finding_type: 'storage_secret',
                severity: scoring.storage_secret.severity,
                confidence: scoring.storage_secret.confidence,
                location: label,
                detail: `CryptoKey object stored at ${label} (extractable: ${val.extractable ? 'true' : 'false'})`,
                value_preview: '<CryptoKey>',
                matched_pattern: 'crypto_key',
                source: 'storage',
            });
            return;
        }
        const t = typeof val;
        if (t === 'string' || t === 'number') {
            const s = String(val);
            for (const f of matchRecord(key, s, 'string', entropy(s))) {
                f.location = label;
                f.source = 'storage';
                findings.push(f);
            }
            for (const f of analyzeJwt(s)) {
                f.location = label;
                f.source = 'storage';
                findings.push(f);
            }
            return;
        }
        if (isBlobLike(val)) {
            // Slice before reading: a huge payload is never fully buffered.
            let text;
            try {
                text = await val.slice(0, maxBlobBytes).text();
            } catch {
                return;
            }
            for (const f of matchRecord(key, text, 'string', entropy(text))) {
                f.location = label;
                f.source = 'storage';
                findings.push(f);
            }
            for (const f of analyzeJwt(text)) {
                f.location = label;
                f.source = 'storage';
                findings.push(f);
            }
            return;
        }
        if (t === 'object' && depth < maxDepth) {
            for (const prop of Object.keys(val)) {
                await scanValue(label + '/' + prop, prop, val[prop], depth + 1);
            }
        }
    }

    async function listDatabases() {
        // databases() is the existence check that keeps the probe read-only;
        // engines without it (or with it blocked) contribute no findings.
        if (typeof indexedDB === 'undefined' || typeof indexedDB.databases !== 'function') {
            return [];
        }
        try {
            return await indexedDB.databases();
        } catch {
            return [];
        }
    }

    function openDatabase(name) {
        return new Promise((resolve, reject) => {
            let settled = false;
            const req = indexedDB.open(name);
            req.onupgradeneeded = () => {
                if (settled) return;
                settled = true;
                // The database did not exist (it was deleted between
                // databases() and this open): abort the upgrade so the probe
                // never creates it, then skip the database.
                try {
                    req.transaction.abort();
                } catch {
                    // Already aborted or completed; nothing to roll back.
                }
                reject(new Error(`upgrade needed for ${name}; aborted read-only`));
            };
            req.onsuccess = () => {
                if (settled) return;
                settled = true;
                resolve(req.result);
            };
            req.onerror = () => {
                if (settled) return;
                settled = true;
                reject(req.error || new Error(`open failed for ${name}`));
            };
        });
    }

    function walkStore(store, dbName, storeName) {
        const label = dbName + '/' + storeName;
        return new Promise((resolve) => {
            const records = [];
            let done = false;
            const req = store.openCursor();
            req.onsuccess = () => {
                if (done) return;
                const cursor = req.result;
                if (!cursor) {
                    done = true;
                    resolve({ label: label, records: records, truncated: false });
                    return;
                }
                if (records.length >= maxRecordsPerStore) {
                    done = true;
                    resolve({ label: label, records: records, truncated: true });
                    return;
                }
                records.push({ key: cursor.key, value: cursor.value });
                cursor.continue();
            };
            req.onerror = () => {
                if (done) return;
                done = true;
                resolve({ label: label, records: records, truncated: false, error: true });
            };
        });
    }

    async function matchRecordAt(dbName, storeName, rec) {
        const keyStr = String(rec.key);
        const recLabel = 'indexeddb:' + dbName + '/' + storeName + '/' + keyStr;
        // The record key is matched as both key and value: a record keyed by
        // a credential name or a secret-shaped key is a signal in itself.
        for (const f of matchRecord(keyStr, keyStr, 'string', entropy(keyStr))) {
            f.location = recLabel;
            f.source = 'storage';
            findings.push(f);
        }
        const val = rec.value;
        if (val !== null && typeof val === 'object' && !isBlobLike(val) && !isCryptoKey(val)) {
            // Object record: walk own enumerable properties (bounded depth).
            for (const prop of Object.keys(val)) {
                await scanValue(recLabel + '/' + prop, prop, val[prop], 1);
            }
            return;
        }
        // Scalar / Blob / CryptoKey record value: matched at the record location.
        await scanValue(recLabel, keyStr, val, 0);
    }

    const databases = await listDatabases();
    for (const dbInfo of databases) {
        if (!dbInfo || !dbInfo.name) continue;
        const dbName = String(dbInfo.name);
        let db;
        try {
            db = await openDatabase(dbName);
        } catch {
            // Deleted/raced or broken: skip, never create.
            continue;
        }
        try {
            const names = db.objectStoreNames;
            for (let i = 0; i < names.length; i++) {
                const storeName = String(names[i]);
                const label = dbName + '/' + storeName;
                let result;
                try {
                    const tx = db.transaction([storeName], 'readonly');
                    result = await walkStore(tx.objectStore(storeName), dbName, storeName);
                } catch {
                    continue;
                }
                stats[label] = result.records.length;
                if (result.truncated) truncated[label] = true;
                for (const rec of result.records) {
                    await matchRecordAt(dbName, storeName, rec);
                }
            }
        } finally {
            try {
                db.close();
            } catch {
                // Already closed; nothing to release.
            }
        }
    }

    return { findings: findings, stats: stats, truncated: truncated };
};
