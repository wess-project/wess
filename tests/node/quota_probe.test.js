// Unit tests for core/scanner/quota_probe.js (run with: node tests/node/quota_probe.test.js)
'use strict';

const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const scannerDir = path.join(__dirname, '..', '..', 'wess', 'core', 'scanner');
const probeSrc = fs
    .readFileSync(path.join(scannerDir, 'quota_probe.js'), 'utf8')
    .trim()
    // The asset is a bare arrow function, not a CommonJS module: drop the
    // statement-terminating semicolon before wrapping it as an expression.
    .replace(/;$/, '');
// The probe asset is a single async arrow function: evaluate it the way the
// Python runner hands it to frame.evaluate().
const probe = eval(`(${probeSrc})
//# sourceURL=${path.join(scannerDir, 'quota_probe.js')}`);

// Fake navigator: pass `{}` (or any value without a storage member) for an
// engine without navigator.storage; setStorage() installs the two APIs.
// estimate/persisted are the functions to install — omitting one drops that
// API entirely.
function setNavigator(value) {
    Object.defineProperty(globalThis, 'navigator', { value, configurable: true, writable: true });
}

function setStorage(storage) {
    setNavigator({ storage });
}

// Every probed page: no storage APIs installed.
function resetEnv() {
    setNavigator({});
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
    await test('usage at or above the threshold is reported; below is not', async () => {
        resetEnv();
        setStorage({ estimate: async () => ({ usage: 60, quota: 100 }), persisted: async () => false });
        let result = await probe({ usage_threshold: 0.5 });
        assert.deepStrictEqual(
            result.findings.map((f) => f.location),
            ['quota:usage']
        );
        assert.strictEqual(result.stats.estimates, 1);

        setStorage({ estimate: async () => ({ usage: 40, quota: 100 }), persisted: async () => false });
        result = await probe({ usage_threshold: 0.5 });
        assert.strictEqual(result.findings.length, 0);
    });

    await test('a threshold of 0 reports any usage, even none', async () => {
        resetEnv();
        setStorage({ estimate: async () => ({ usage: 0, quota: 100 }) });
        const result = await probe({ usage_threshold: 0 });
        assert.deepStrictEqual(
            result.findings.map((f) => f.location),
            ['quota:usage']
        );
    });

    await test('a zero or missing quota is skipped', async () => {
        resetEnv();
        setStorage({ estimate: async () => ({ usage: 5, quota: 0 }) });
        let result = await probe({ usage_threshold: 0 });
        assert.strictEqual(result.findings.length, 0);
        assert.strictEqual(result.stats.estimates, 0);

        setStorage({ estimate: async () => ({ usage: 5 }) });
        result = await probe({ usage_threshold: 0 });
        assert.strictEqual(result.findings.length, 0);
        assert.strictEqual(result.stats.estimates, 0);
    });

    await test('a rejecting estimate() is skipped, never fatal', async () => {
        resetEnv();
        setStorage({
            estimate: async () => {
                throw new Error('nope');
            },
            persisted: async () => true,
        });
        const result = await probe({ usage_threshold: 0.5 });
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.findings[0].location, 'quota:persistence');
        assert.strictEqual(result.stats.estimates, 0);
    });

    await test('granted persistence is reported; best-effort is not', async () => {
        resetEnv();
        setStorage({ persisted: async () => true });
        let result = await probe({ usage_threshold: 0.5 });
        assert.deepStrictEqual(
            result.findings.map((f) => f.location),
            ['quota:persistence']
        );
        assert.strictEqual(result.persisted, true);
        assert.strictEqual(result.stats.persisted, 1);

        setStorage({ persisted: async () => false });
        result = await probe({ usage_threshold: 0.5 });
        assert.strictEqual(result.findings.length, 0);
        assert.strictEqual(result.persisted, false);
    });

    await test('a rejecting persisted() is treated as not granted', async () => {
        resetEnv();
        setStorage({
            persisted: async () => {
                throw new Error('nope');
            },
        });
        const result = await probe({ usage_threshold: 0.5 });
        assert.strictEqual(result.findings.length, 0);
        assert.strictEqual(result.persisted, false);
        assert.strictEqual(result.stats.persisted, 0);
    });

    await test('navigator without storage: no findings, persisted false, zero stats', async () => {
        resetEnv();
        const result = await probe({ usage_threshold: 0.5 });
        assert.strictEqual(result.findings.length, 0);
        assert.strictEqual(result.persisted, false);
        assert.deepStrictEqual(result.stats, { estimates: 0, persisted: 0 });
    });

    await test('the threshold comes from the opts payload', async () => {
        resetEnv();
        setStorage({ estimate: async () => ({ usage: 50, quota: 100 }) });
        // A missing or non-numeric threshold defaults to 1: only a fully
        // used quota is reported.
        let result = await probe({});
        assert.strictEqual(result.findings.length, 0);
        result = await probe({ usage_threshold: 'half' });
        assert.strictEqual(result.findings.length, 0);
        result = await probe({ usage_threshold: 0.5 });
        assert.strictEqual(result.findings.length, 1);
    });

    await test('every quota finding carries the full Finding shape', async () => {
        resetEnv();
        setStorage({ estimate: async () => ({ usage: 60, quota: 100 }), persisted: async () => true });
        const result = await probe({ usage_threshold: 0.5 });
        assert.strictEqual(result.findings.length, 2);
        for (const f of result.findings) {
            // Full wire: the Python adapter injects only the risk text, so
            // every other Finding field crosses the IPC boundary from here.
            assert.deepStrictEqual(Object.keys(f).sort(), [
                'confidence',
                'detail',
                'finding_type',
                'location',
                'matched_pattern',
                'severity',
                'source',
                'value_preview',
            ]);
            assert.strictEqual(f.finding_type, 'storage_quota');
            assert.strictEqual(f.severity, 'info');
            assert.strictEqual(f.source, 'storage');
            assert.strictEqual(typeof f.detail, 'string');
            assert.ok(f.detail.length > 0);
            assert.strictEqual(typeof f.value_preview, 'string');
        }
        assert.ok(result.findings[0].detail.includes('60.0%'));
        assert.ok(result.findings[1].detail.includes('persistent'));
    });

    await test('stats count only what the probe actually read', async () => {
        resetEnv();
        setStorage({ estimate: async () => ({ usage: 1, quota: 10 }) });
        const result = await probe({ usage_threshold: 0.5 });
        assert.deepStrictEqual(result.stats, { estimates: 1, persisted: 0 });
    });

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
