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
        'ghp_[A-Za-z0-9]{36}',
        'AKIA[A-Z0-9]{16}',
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
        const dbs = { appdb: { broken: [] } };
        setIndexedDB(dbs);
        // Make every transaction throw, the way a version-mismatched or
        // closed connection would.
        const fake = fakeIndexedDB(dbs);
        globalThis.indexedDB = {
            databases: fake.databases,
            open(name) {
                const req = fake.open(name);
                const orig = req.onsuccess;
                req.onsuccess = () => {
                    req.result.transaction = () => {
                        throw new Error('InvalidStateError');
                    };
                    if (orig) orig();
                };
                return req;
            },
        };
        const result = await probe({ maxRecordsPerStore: 256, maxBlobBytes: 8192, maxDepth: 2, patterns });
        assert.deepStrictEqual(result.findings, []);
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

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
