// Unit tests for core/scanner/indexeddb_probe.js (run with: node tests/node/indexeddb_probe.test.js)
'use strict';

const assert = require('node:assert');
const { loadProbe } = require('./load_asset');

// The probe asset is a single async arrow function: loadProbe evaluates it
// the way the Python runner hands it to frame.evaluate().
const rawProbe = loadProbe('indexeddb_probe.js');
// Mirrors the shipped finding_scoring entries this probe stamps from.
const scoring = {
    storage_secret: { severity: 'medium', confidence: 0.5 },
};
const probe = (opts) => rawProbe({ scoring, ...opts });

// Mirrors the shipped engine secrets config (wess/config/engine/secrets.yaml),
// with an exclusion added to exercise the exclusion path and placeholder
// rules emptied so the example-value fixtures keep firing the value tier.
const patterns = {
    keyPatterns: ['(?i)(password|passwd|pwd|api[_-]?key|secret|token|auth)'],
    valuePatterns: [
        '-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH) )?PRIVATE KEY-----',
        '(?i)aws_access_key_id\\s*[:=]\\s*[\'"]?[A-Z0-9]{20}',
        '(?i)aws_secret_access_key\\s*[:=]\\s*[\'"]?[A-Za-z0-9/+=]{40}',
        'sk-[A-Za-z0-9]{32,}',
        'sk-ant-[A-Za-z0-9_-]{80,}',
        '(?:sk|rk)_live_[A-Za-z0-9]{24,}',
        'gh[pousr]_[A-Za-z0-9]{36}',
        'github_pat_[0-9A-Za-z_]{82}',
        'AKIA[A-Z0-9]{16}',
        'AIza[0-9A-Za-z_-]{35}',
        'glpat-[0-9A-Za-z_-]{20}',
        'xox[abopres]-[0-9A-Za-z-]{10,}',
    ],
    placeholderPatterns: [],
    exclusions: ['placeholder'],
    entropyThreshold: 4.0,
    entropyMinLength: 16,
    entropyStrongMargin: 1.5,
    gatedConfidence: [0.6, 0.8],
    opaqueConfidence: [0.4, 0.6],
    previewLimit: 20,
};

const DECODED_SECRET = 'sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz'; // gitleaks:allow

// JWT fixtures mirror the opfs suite's: base64url segments, alg=none.
const b64url = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const JWT_ALG_NONE = b64url({ alg: 'none' }) + '.' + b64url({ sub: '1234567890' }) + '.';
const JWT_EXPIRED = b64url({ alg: 'HS256' }) + '.' + b64url({ exp: 1000000000, sub: 'user' }) + '.sig';
const JWT_SENSITIVE = b64url({ alg: 'HS256' }) + '.' + b64url({ api_key: 'v' }) + '.sig';
// 48 distinct alphanumerics: Shannon H ≈ 5.585, past threshold + strong
// margin (4.0 + 1.5), so the gated entropy tier reports its ceiling.
const H48 = 'A1B2C3D4E5F6G7H8I9J0KLMNOPQRSTUVWXYZabcdefghijkl';

// Fake IndexedDB: databases() lists the databases, open() resolves with a
// fake database whose transaction()/objectStore() yield a fake store whose
// openCursor() walks a fixed record queue. Every IDB callback fires via
// setTimeout(0), mirroring the real event loop.
function fakeIndexedDB(dbs) {
    return {
        databases: async () => Object.keys(dbs).map((name) => ({ name: name, version: 1 })),
        open(name) {
            const req = { result: null, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
            const db = dbs[name];
            setTimeout(() => {
                if (!db) {
                    // Deleted between databases() and the open: the real
                    // engine fires onupgradeneeded (oldVersion 0) here.
                    req.transaction = { abort() {} };
                    if (req.onupgradeneeded) req.onupgradeneeded();
                    return;
                }
                req.result = {
                    objectStoreNames: Object.keys(db),
                    transaction() {
                        return {
                            objectStore(storeName) {
                                return fakeStore(db[storeName] || []);
                            },
                        };
                    },
                    close() {},
                };
                if (req.onsuccess) req.onsuccess();
            }, 0);
            return req;
        },
    };
}

function fakeStore(records) {
    let i = 0;
    return {
        openCursor() {
            const req = { result: null, onsuccess: null, onerror: null };
            const step = () => {
                setTimeout(() => {
                    if (i >= records.length) {
                        req.result = null;
                    } else {
                        const rec = records[i];
                        req.result = {
                            key: rec.key,
                            value: rec.value,
                            continue() {
                                i += 1;
                                step();
                            },
                        };
                    }
                    if (req.onsuccess) req.onsuccess();
                }, 0);
            };
            step();
            return req;
        },
    };
}

function fakeCryptoKey() {
    // node exposes CryptoKey globally; an instance built off its prototype
    // satisfies the probe's instanceof check without real key material.
    // The prototype's getters read internal slots, so shadow them with own
    // data properties.
    const key = Object.create(CryptoKey.prototype);
    Object.defineProperty(key, 'extractable', { value: true, enumerable: true });
    Object.defineProperty(key, 'algorithm', { value: { name: 'HMAC' }, enumerable: true });
    return key;
}

function setIndexedDB(dbs) {
    globalThis.indexedDB = fakeIndexedDB(dbs);
}

let passed = 0;
let failed = 0;

async function test(name, fn) {
    try {
        await fn();
        passed++;
        console.log('  ok -', name);
    } catch (e) {
        failed++;
        console.error('  FAIL -', name);
        console.error('    ', e.message);
    }
}

async function main() {
    await test('secret under credential key in an object record: key + value tiers', async () => {
        setIndexedDB({
            appdb: { sessions: [{ key: 'u1', value: { token: 'AKIAIOSFODNN7EXAMPLE', theme: 'dark' } }] },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const valueHit = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/sessions/u1/token' && f.finding_type === 'secret_value'
        );
        assert.ok(valueHit, 'expected the value tier to fire on the AKIA value');
        assert.strictEqual(valueHit.severity, 'high');
        assert.strictEqual(valueHit.source, 'storage');
        const keyHit = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/sessions/u1/token' && f.finding_type === 'secret_key'
        );
        assert.ok(keyHit, 'expected the key tier to fire on the credential key');
        assert.strictEqual(keyHit.severity, 'medium');
    });

    await test('scalar record value: matched at the record location', async () => {
        setIndexedDB({ appdb: { tokens: [{ key: 'raw', value: DECODED_SECRET }] } });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hit = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/tokens/raw' && f.matched_pattern === 'sk-[A-Za-z0-9]{32,}'
        );
        assert.ok(hit, 'expected the sk- pattern to match the scalar record value');
        assert.strictEqual(hit.severity, 'high');
    });

    await test('JSON string record value: the matcher walks its leaves', async () => {
        // To the walker a stored JSON string is one string leaf, but the
        // matcher's jsonViews parses it and collects the inner leaves —
        // the secret hides one level inside the value.
        setIndexedDB({
            appdb: { prefs: [{ key: 'u1', value: '{"theme":"dark","note":"' + DECODED_SECRET + '"}' }] },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hit = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/prefs/u1' && f.matched_pattern === 'sk-[A-Za-z0-9]{32,}'
        );
        assert.ok(hit, 'expected the value tier to fire on a leaf of the JSON string value');
        assert.strictEqual(hit.severity, 'high');
    });

    await test('credential-shaped record key: key tier fires', async () => {
        setIndexedDB({ appdb: { sessions: [{ key: 'api_key', value: 'clean' }] } });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hit = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/sessions/api_key' && f.finding_type === 'secret_key'
        );
        assert.ok(hit, 'expected the key tier to fire on the credential-shaped record key');
    });

    await test('Blob payload under the byte cap is read and matched', async () => {
        const blob = new Blob(['prefix ' + DECODED_SECRET + ' suffix']);
        setIndexedDB({ appdb: { blobs: [{ key: 'b1', value: { file: blob } }] } });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hit = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/blobs/b1/file' && f.matched_pattern === 'sk-[A-Za-z0-9]{32,}'
        );
        assert.ok(hit, 'expected the blob payload to be matched under the cap');
    });

    await test('Blob payload beyond the byte cap is not read', async () => {
        const blob = new Blob(['A'.repeat(100) + DECODED_SECRET]);
        setIndexedDB({ appdb: { blobs: [{ key: 'b1', value: { file: blob } }] } });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 50, maxDepth: 2, patterns });
        assert.deepStrictEqual(
            result.findings.filter((f) => f.location === 'indexeddb:appdb/blobs/b1/file'),
            []
        );
    });

    await test('CryptoKey record: presence finding, no key material previewed', async () => {
        setIndexedDB({ appdb: { keys: [{ key: 'k1', value: fakeCryptoKey() }] } });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hit = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/keys/k1' && f.matched_pattern === 'crypto_key'
        );
        assert.ok(hit, 'expected a presence finding for the stored CryptoKey');
        assert.strictEqual(hit.severity, 'medium');
        assert.strictEqual(hit.confidence, 0.5);
        assert.strictEqual(hit.value_preview, '<CryptoKey>');
    });

    await test('store over the record cap is truncated, not silently dropped', async () => {
        const records = [];
        for (let i = 0; i < 300; i++) records.push({ key: 'k' + i, value: 'v' + i });
        setIndexedDB({ appdb: { big: records } });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.strictEqual(result.truncated['appdb/big'], true);
        assert.strictEqual(result.stats['appdb/big'], 256);
    });

    await test('broken store access is skipped, not fatal', async () => {
        // The transaction throws the way a version-mismatched or closed
        // connection would: the store contributes nothing, the probe lives.
        // (The old wrapper form captured req.onsuccess before the probe
        // assigned its own handler, so the throw never fired — a direct
        // fake keeps the contract honest.)
        globalThis.indexedDB = {
            databases: async () => [{ name: 'appdb', version: 1 }],
            open() {
                const req = { result: null, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
                setTimeout(() => {
                    req.result = {
                        objectStoreNames: ['broken'],
                        transaction() {
                            throw new Error('InvalidStateError');
                        },
                        close() {},
                    };
                    if (req.onsuccess) req.onsuccess();
                }, 0);
                return req;
            },
        };
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(result.findings, []);
        assert.strictEqual(result.stats['appdb/broken'], undefined);
    });

    await test('database deleted before the open: upgrade aborted, probe stays read-only', async () => {
        let aborted = false;
        globalThis.indexedDB = {
            databases: async () => [{ name: 'ghostdb', version: 1 }],
            open() {
                const req = { result: null, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
                setTimeout(() => {
                    req.transaction = {
                        abort() {
                            aborted = true;
                        },
                    };
                    if (req.onupgradeneeded) req.onupgradeneeded();
                }, 0);
                return req;
            },
        };
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.strictEqual(aborted, true, 'the upgrade transaction must be aborted');
        assert.deepStrictEqual(result.findings, []);
    });

    await test('engines without databases() contribute no findings', async () => {
        globalThis.indexedDB = {};
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(result.findings, []);
        assert.deepStrictEqual(result.stats, {});
    });

    await test('stats counts records per store', async () => {
        setIndexedDB({
            appdb: {
                sessions: [
                    { key: 'u1', value: { theme: 'dark' } },
                    { key: 'u2', value: { theme: 'light' } },
                ],
                meta: [{ key: 'v', value: 1 }],
            },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.strictEqual(result.stats['appdb/sessions'], 2);
        assert.strictEqual(result.stats['appdb/meta'], 1);
        assert.deepStrictEqual(result.truncated, {});
    });

    await test('open error: the failing database is skipped, the next one is still walked', async () => {
        globalThis.indexedDB = {
            databases: async () => [
                { name: 'badb', version: 1 },
                { name: 'goodb', version: 1 },
            ],
            open(name) {
                const req = { result: null, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
                setTimeout(() => {
                    if (name === 'badb') {
                        // The engine's open-failure path: onerror with the
                        // DOMException on req.error.
                        req.error = new Error('SecurityError');
                        if (req.onerror) req.onerror();
                        return;
                    }
                    req.result = {
                        objectStoreNames: ['tokens'],
                        transaction() {
                            return { objectStore: () => fakeStore([{ key: 'raw', value: DECODED_SECRET }]) };
                        },
                        close() {},
                    };
                    if (req.onsuccess) req.onsuccess();
                }, 0);
                return req;
            },
        };
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hit = result.findings.find(
            (f) => f.location === 'indexeddb:goodb/tokens/raw' && f.matched_pattern === 'sk-[A-Za-z0-9]{32,}'
        );
        assert.ok(hit, 'the healthy database after the failing one must still be walked');
        assert.strictEqual(result.stats['badb/tokens'], undefined);
    });

    await test('cursor error: the store contributes zero records, the probe stays alive', async () => {
        globalThis.indexedDB = {
            databases: async () => [{ name: 'appdb', version: 1 }],
            open() {
                const req = { result: null, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
                setTimeout(() => {
                    req.result = {
                        objectStoreNames: ['broken'],
                        transaction() {
                            return {
                                objectStore() {
                                    return {
                                        openCursor() {
                                            const cursorReq = { result: null, onsuccess: null, onerror: null };
                                            setTimeout(() => {
                                                cursorReq.error = new Error('AbortError');
                                                if (cursorReq.onerror) cursorReq.onerror();
                                            }, 0);
                                            return cursorReq;
                                        },
                                    };
                                },
                            };
                        },
                        close() {},
                    };
                    if (req.onsuccess) req.onsuccess();
                }, 0);
                return req;
            },
        };
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(result.findings, []);
        assert.strictEqual(result.stats['appdb/broken'], 0);
        assert.deepStrictEqual(result.truncated, {});
    });

    await test('percent-encoded views decode; malformed escapes are skipped', async () => {
        setIndexedDB({
            appdb: {
                pct: [
                    { key: 'p1', value: '%41' + DECODED_SECRET },
                    { key: 'p2', value: '%ZZ' + DECODED_SECRET },
                ],
            },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        // '%41' decodes to 'A'; the decoded view still carries the sk- secret.
        const hit = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/pct/p1' && f.matched_pattern === 'sk-[A-Za-z0-9]{32,}'
        );
        assert.ok(hit, 'expected the decoded percent view to carry the secret');
        // The malformed escape invalidates percent-decoding for p2, but the
        // raw value still matches — the point is that the probe stays alive.
        assert.ok(
            result.findings.some((f) => f.location === 'indexeddb:appdb/pct/p2'),
            'expected the raw value to still match past a malformed escape'
        );
    });

    await test('base64 views: clean decodes are kept, control-char decodes dropped', async () => {
        const secretB64 = Buffer.from(DECODED_SECRET).toString('base64');
        const controlB64 = Buffer.from('\u0001\u0002binary').toString('base64');
        setIndexedDB({
            appdb: {
                b64: [
                    { key: 's1', value: secretB64 },
                    { key: 's2', value: controlB64 },
                ],
            },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hit = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/b64/s1' && f.matched_pattern === 'sk-[A-Za-z0-9]{32,}'
        );
        assert.ok(hit, 'expected the decoded base64 view to carry the secret');
        assert.deepStrictEqual(
            result.findings.filter((f) => f.location === 'indexeddb:appdb/b64/s2'),
            []
        );
    });

    await test('JSON record values: quoted strings and arrays contribute leaves', async () => {
        setIndexedDB({
            appdb: {
                json: [
                    { key: 'q1', value: '"' + DECODED_SECRET + '"' },
                    { key: 'q2', value: '["a","' + DECODED_SECRET + '"]' },
                    { key: 'q3', value: '{"theme":' },
                ],
            },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        for (const key of ['q1', 'q2']) {
            const hit = result.findings.find(
                (f) => f.location === 'indexeddb:appdb/json/' + key && f.matched_pattern === 'sk-[A-Za-z0-9]{32,}'
            );
            assert.ok(hit, `expected a leaf of the ${key} value to match`);
        }
        // q3 is invalid JSON: no leaves, no crash.
        assert.deepStrictEqual(
            result.findings.filter((f) => f.location === 'indexeddb:appdb/json/q3'),
            []
        );
    });

    await test('JSON leaf walk is capped: leaf 65 is dropped, depth 4 is dropped', async () => {
        // The leaf secrets are base64-encoded: the raw JSON text then carries
        // no literal secret, so a finding can only come from a collected leaf
        // — the cap and the depth bound become externally observable.
        const secretB64 = Buffer.from(DECODED_SECRET).toString('base64');
        const leaves65 = {};
        for (let i = 0; i < 65; i++) leaves65['k' + i] = 'filler value ' + i;
        leaves65.k64 = secretB64; // the 65th leaf — past MAX_JSON_LEAVES
        const deep = { a: { b: { c: { d: { e: secretB64 } } } } }; // e sits at depth 4
        setIndexedDB({
            appdb: {
                capped: [
                    { key: 'c1', value: JSON.stringify(leaves65) },
                    { key: 'c2', value: JSON.stringify(deep) },
                    { key: 'c3', value: JSON.stringify({ a: { b: { c: secretB64 } } }) },
                ],
            },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const skHits = (loc) =>
            result.findings.filter((f) => f.location === loc && f.matched_pattern === 'sk-[A-Za-z0-9]{32,}');
        // The cap and the depth bound drop the innermost leaves...
        assert.deepStrictEqual(skHits('indexeddb:appdb/capped/c1'), []);
        assert.deepStrictEqual(skHits('indexeddb:appdb/capped/c2'), []);
        // ...while a leaf at the bound still fires.
        assert.ok(skHits('indexeddb:appdb/capped/c3').length === 1, 'a leaf at depth 3 is still collected');
    });

    await test('exclusions win over the value tier and the JWT pass', async () => {
        setIndexedDB({ appdb: { excl: [{ key: 'note', value: 'placeholder ' + JWT_ALG_NONE }] } });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(result.findings, []);
    });

    await test('JWT-shaped value: the analyzer reports alg=none', async () => {
        setIndexedDB({ appdb: { jwt: [{ key: 't1', value: JWT_ALG_NONE }] } });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hit = result.findings.find((f) => f.location === 'indexeddb:appdb/jwt/t1');
        assert.ok(hit, 'expected a JWT finding');
        assert.strictEqual(hit.matched_pattern, 'jwt_alg_none');
        assert.strictEqual(hit.severity, 'high');
        assert.strictEqual(hit.confidence, 0.9);
    });

    await test('a placeholder pattern demotes the value tier to info', async () => {
        const withPlaceholder = { ...patterns, placeholderPatterns: ['REDACTED'] };
        setIndexedDB({ appdb: { ph: [{ key: 'p1', value: 'REDACTED-' + DECODED_SECRET }] } });
        const result = await probe({
            maxRecordsPerStore: 256,
            maxBlobBytes: 8192,
            maxDepth: 2,
            patterns: withPlaceholder,
        });
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.findings[0].finding_type, 'secret_placeholder');
        assert.strictEqual(result.findings[0].severity, 'info');
    });

    await test('an invalid pattern is skipped with a warning; the rest still match', async () => {
        const broken = { ...patterns, keyPatterns: ['[bad(', ...patterns.keyPatterns] };
        const errors = [];
        const originalError = console.error;
        console.error = (...args) => errors.push(args);
        try {
            setIndexedDB({ appdb: { bad: [{ key: 'raw', value: DECODED_SECRET }] } });
            const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns: broken });
            assert.ok(
                result.findings.some((f) => f.matched_pattern === 'sk-[A-Za-z0-9]{32,}'),
                'the valid patterns must still match'
            );
        } finally {
            console.error = originalError;
        }
        assert.ok(errors.length >= 1, 'expected the invalid pattern to be reported');
    });

    await test('a missing pattern config fails loudly', async () => {
        setIndexedDB({ appdb: { x: [] } });
        await assert.rejects(
            probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns: undefined }),
            /config is missing/
        );
    });

    await test('the gated entropy tier fires under a credential key', async () => {
        setIndexedDB({ appdb: { gate: [{ key: 'api_key', value: H48 }] } });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const gated = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/gate/api_key' && f.finding_type === 'secret_value'
        );
        assert.ok(gated, 'expected the gated entropy tier to fire under the credential key');
        assert.strictEqual(gated.confidence, 0.8); // H48 clears threshold + strong margin
        const keyHit = result.findings.find(
            (f) => f.finding_type === 'secret_key' && f.location === 'indexeddb:appdb/gate/api_key'
        );
        assert.ok(keyHit, 'the credential key itself is reported');
    });

    await test('null and undefined record values are skipped', async () => {
        setIndexedDB({
            appdb: {
                nulls: [
                    { key: 'n1', value: null },
                    { key: 'n2', value: undefined },
                ],
            },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(result.findings, []);
        assert.strictEqual(result.stats['appdb/nulls'], 2);
    });

    await test('a direct Blob record goes down the Blob path; a throwing slice is skipped', async () => {
        const broken = new Blob(['payload ' + DECODED_SECRET]);
        broken.slice = () => {
            throw new Error('detached');
        };
        const readable = new Blob(['payload ' + DECODED_SECRET]);
        setIndexedDB({
            appdb: {
                direct: [
                    { key: 'b1', value: broken },
                    { key: 'b2', value: readable },
                ],
            },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(
            result.findings.filter((f) => f.location === 'indexeddb:appdb/direct/b1'),
            []
        );
        const hit = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/direct/b2' && f.matched_pattern === 'sk-[A-Za-z0-9]{32,}'
        );
        assert.ok(hit, 'a readable direct Blob record is matched at the record location');
    });

    await test('a Blob payload carrying a JWT is analyzed; a plain Blob is silent', async () => {
        setIndexedDB({
            appdb: {
                blobs: [
                    { key: 'j1', value: new Blob([JWT_ALG_NONE]) },
                    { key: 'j2', value: new Blob(['hello world']) },
                ],
            },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hit = result.findings.find((f) => f.location === 'indexeddb:appdb/blobs/j1');
        assert.ok(hit, 'expected the JWT inside the Blob payload');
        assert.strictEqual(hit.matched_pattern, 'jwt_alg_none');
        assert.deepStrictEqual(
            result.findings.filter((f) => f.location === 'indexeddb:appdb/blobs/j2'),
            []
        );
    });

    await test('an object at the depth cap is not recursed', async () => {
        setIndexedDB({ appdb: { depth: [{ key: 'd1', value: { a: { b: DECODED_SECRET } } }] } });
        const shallow = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 1, patterns });
        assert.deepStrictEqual(shallow.findings, []);
        const deep = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.ok(
            deep.findings.some((f) => f.location === 'indexeddb:appdb/depth/d1/a/b'),
            'raising the cap reaches the nested secret'
        );
    });

    await test('database entries without a name are skipped; a throwing close is survivable', async () => {
        globalThis.indexedDB = {
            databases: async () => [null, { version: 1 }, { name: 'okdb', version: 1 }],
            open() {
                const req = { result: null, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
                setTimeout(() => {
                    req.result = {
                        objectStoreNames: ['tokens'],
                        transaction() {
                            return { objectStore: () => fakeStore([{ key: 'raw', value: DECODED_SECRET }]) };
                        },
                        close() {
                            throw new Error('already closed');
                        },
                    };
                    if (req.onsuccess) req.onsuccess();
                }, 0);
                return req;
            },
        };
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hit = result.findings.find(
            (f) => f.location === 'indexeddb:okdb/tokens/raw' && f.matched_pattern === 'sk-[A-Za-z0-9]{32,}'
        );
        assert.ok(hit, 'the named database is still walked');
        assert.deepStrictEqual(Object.keys(result.stats), ['okdb/tokens']);
    });

    await test('a missing indexedDB global contributes nothing', async () => {
        delete globalThis.indexedDB;
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(result.findings, []);
        assert.deepStrictEqual(result.stats, {});
    });

    await test('a rejecting databases() contributes nothing', async () => {
        globalThis.indexedDB = { databases: () => Promise.reject(new Error('SecurityError')) };
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(result.findings, []);
        assert.deepStrictEqual(result.stats, {});
    });

    await test('an open failure without req.error still rejects with a named error', async () => {
        globalThis.indexedDB = {
            databases: async () => [{ name: 'errdb', version: 1 }],
            open() {
                const req = { result: null, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
                setTimeout(() => {
                    req.error = null; // the fallback Error path
                    if (req.onerror) req.onerror();
                }, 0);
                return req;
            },
        };
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(result.findings, []);
        assert.deepStrictEqual(result.stats, {});
    });

    await test('late IDB events after the open settled are ignored', async () => {
        globalThis.indexedDB = {
            databases: async () => [{ name: 'appdb', version: 1 }],
            open() {
                const req = { result: null, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
                setTimeout(() => {
                    req.result = {
                        objectStoreNames: ['tokens'],
                        transaction() {
                            return { objectStore: () => fakeStore([{ key: 'raw', value: DECODED_SECRET }]) };
                        },
                        close() {},
                    };
                    if (req.onsuccess) req.onsuccess(); // settles the open...
                    req.error = new Error('late');
                    if (req.onerror) req.onerror(); // ...then errors and upgrades arrive late
                    req.transaction = { abort() {} };
                    if (req.onupgradeneeded) req.onupgradeneeded();
                }, 0);
                return req;
            },
        };
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hit = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/tokens/raw' && f.matched_pattern === 'sk-[A-Za-z0-9]{32,}'
        );
        assert.ok(hit, 'the settled open still yields the database');
    });

    await test('cursor events after truncation are ignored', async () => {
        globalThis.indexedDB = {
            databases: async () => [{ name: 'appdb', version: 1 }],
            open() {
                const req = { result: null, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
                setTimeout(() => {
                    req.result = {
                        objectStoreNames: ['big'],
                        transaction() {
                            return {
                                objectStore() {
                                    // A store that keeps firing after the cursor walk is done.
                                    const cursorReq = { result: null, onsuccess: null, onerror: null };
                                    // (openCursor wraps the request the way the real API does.)
                                    const records = [
                                        { key: 'k0', value: 'v0' },
                                        { key: 'k1', value: 'v1' },
                                    ];
                                    let i = 0;
                                    const step = () => {
                                        setTimeout(() => {
                                            if (i >= records.length) {
                                                cursorReq.result = null;
                                            } else {
                                                cursorReq.result = {
                                                    key: records[i].key,
                                                    value: records[i].value,
                                                    continue() {
                                                        i += 1;
                                                        step();
                                                    },
                                                };
                                            }
                                            if (cursorReq.onsuccess) cursorReq.onsuccess();
                                        }, 0);
                                    };
                                    step();
                                    setTimeout(() => {
                                        if (cursorReq.onsuccess) cursorReq.onsuccess();
                                        if (cursorReq.onerror) cursorReq.onerror();
                                    }, 50);
                                    return { openCursor: () => cursorReq };
                                },
                            };
                        },
                        close() {},
                    };
                    if (req.onsuccess) req.onsuccess();
                }, 0);
                return req;
            },
        };
        const result = await probe({ maxRecordsPerStore: 1, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.strictEqual(result.truncated['appdb/big'], true);
        assert.strictEqual(result.stats['appdb/big'], 1);
    });

    await test('a throwing transaction abort is survivable', async () => {
        globalThis.indexedDB = {
            databases: async () => [{ name: 'ghostdb', version: 1 }],
            open() {
                const req = { result: null, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
                setTimeout(() => {
                    req.transaction = {
                        abort() {
                            throw new Error('already aborted');
                        },
                    };
                    if (req.onupgradeneeded) req.onupgradeneeded();
                }, 0);
                return req;
            },
        };
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(result.findings, []);
    });

    await test('the view expansion is capped at MAX_VIEWS', async () => {
        // A percent-escape chain one link deeper than MAX_VIEWS: the 12-view
        // cap stops the expansion before the chain is exhausted.
        const chain = '%25'.repeat(12) + '41';
        setIndexedDB({
            appdb: {
                chain: [
                    { key: 'c1', value: chain },
                    { key: 'c2', value: DECODED_SECRET },
                ],
            },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(
            result.findings.filter((f) => f.location === 'indexeddb:appdb/chain/c1'),
            []
        );
        const hit = result.findings.find(
            (f) => f.location === 'indexeddb:appdb/chain/c2' && f.matched_pattern === 'sk-[A-Za-z0-9]{32,}'
        );
        assert.ok(hit, 'the control record proves the store was walked');
    });

    await test('JWT signal tiers: expired and sensitive claims report medium', async () => {
        setIndexedDB({
            appdb: {
                sig: [
                    { key: 'e1', value: JWT_EXPIRED },
                    { key: 'c1', value: JWT_SENSITIVE },
                ],
            },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const expired = result.findings.find((f) => f.location === 'indexeddb:appdb/sig/e1');
        assert.ok(expired, 'expected the expired-token finding');
        assert.strictEqual(expired.matched_pattern, 'jwt_expired');
        assert.strictEqual(expired.severity, 'medium');
        assert.strictEqual(expired.confidence, 0.7);
        const sensitive = result.findings.find((f) => f.location === 'indexeddb:appdb/sig/c1');
        assert.ok(sensitive, 'expected the sensitive-claims finding');
        assert.strictEqual(sensitive.matched_pattern, 'jwt_sensitive_claims');
        assert.strictEqual(sensitive.severity, 'medium');
        assert.strictEqual(sensitive.confidence, 0.7);
    });

    await test('malformed JWTs are skipped: undecodable, non-JSON, non-object, no-alg, signal-less', async () => {
        const raw = (text) => Buffer.from(text).toString('base64url');
        setIndexedDB({
            appdb: {
                jwtbad: [
                    // Header is not valid UTF-8 once decoded.
                    { key: 'badbin', value: 'abcdefgh.' + b64url({ sub: 'user' }) + '.sig' },
                    // Header decodes to text that is not JSON.
                    { key: 'badjson', value: raw('not json') + '.' + b64url({ sub: 'user' }) + '.sig' },
                    // Header parses to null.
                    { key: 'hdrnull', value: raw('   null   ') + '.' + b64url({ sub: 'user' }) + '.sig' },
                    // Payload parses to a string.
                    { key: 'paystr', value: b64url({ alg: 'HS256' }) + '.' + raw('"string"') + '.sig' },
                    // Payload is not valid UTF-8 once decoded.
                    { key: 'badpayload', value: b64url({ alg: 'HS256' }) + '.abcdefgh.sig' },
                    // Header carries no alg claim.
                    { key: 'noalg', value: b64url({ typ: 'JWT' }) + '.' + b64url({ sub: 'user' }) + '.sig' },
                    // A valid, signed, signal-less token.
                    { key: 'quiet', value: b64url({ alg: 'HS256' }) + '.' + b64url({ sub: 'user' }) + '.sig' },
                ],
            },
        });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(result.findings, []);
    });

    await test('repeated JWTs are deduped and the scan cap breaks', async () => {
        // 33 occurrences: the first yields the finding, the rest hit the
        // dedup set, and the 33rd trips the MAX_JWT_CANDIDATES break.
        const rep = Array(33).fill(JWT_ALG_NONE).join(' ');
        setIndexedDB({ appdb: { rep: [{ key: 'r1', value: rep }] } });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hits = result.findings.filter((f) => f.location === 'indexeddb:appdb/rep/r1');
        assert.strictEqual(hits.length, 1, 'one finding for 33 identical tokens');
        assert.strictEqual(hits[0].matched_pattern, 'jwt_alg_none');
    });

    await test('a non-extractable CryptoKey reports extractable: false', async () => {
        const key = Object.create(CryptoKey.prototype);
        Object.defineProperty(key, 'extractable', { value: false, enumerable: true });
        setIndexedDB({ appdb: { keys: [{ key: 'k1', value: key }] } });
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        const hit = result.findings.find((f) => f.location === 'indexeddb:appdb/keys/k1');
        assert.ok(hit, 'expected the presence finding');
        assert.ok(hit.detail.endsWith('extractable: false)'), 'the detail reports extractability');
    });

    await test('a late open success after an error is ignored', async () => {
        globalThis.indexedDB = {
            databases: async () => [{ name: 'appdb', version: 1 }],
            open() {
                const req = { result: null, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
                setTimeout(() => {
                    req.error = new Error('SecurityError');
                    if (req.onerror) req.onerror(); // settles the open as a failure...
                    req.result = { objectStoreNames: [], transaction() {}, close() {} };
                    if (req.onsuccess) req.onsuccess(); // ...then a late success arrives
                    if (req.onupgradeneeded) req.onupgradeneeded();
                }, 0);
                return req;
            },
        };
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(result.findings, []);
        assert.deepStrictEqual(result.stats, {});
    });

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
