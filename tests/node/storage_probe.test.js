// Unit tests for core/scanner/storage_probe.js (run with: node tests/node/storage_probe.test.js)
'use strict';

const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const scannerDir = path.join(__dirname, '..', '..', 'wess', 'core', 'scanner');
const matcherSrc = fs
    .readFileSync(path.join(scannerDir, 'secret_matcher.js'), 'utf8')
    .replace('module.exports = { buildMatcher };', '')
    .trim();
const probeSrc = fs
    .readFileSync(path.join(scannerDir, 'storage_probe.js'), 'utf8')
    .replace('__MATCHER_BODY__', matcherSrc)
    .trim()
    // The asset is a bare arrow function, not a CommonJS module: prettier
    // keeps module-style files in expression-statement form, so drop the
    // statement-terminating semicolon before wrapping it as an expression.
    .replace(/;$/, '');
// The probe asset is a single arrow function, not a CommonJS module: evaluate
// it the way the Python runner hands it to frame.evaluate().
const probe = eval(`(${probeSrc})
//# sourceURL=${path.join(scannerDir, 'storage_probe.js')}`);

// Mirrors the shipped default.yaml secrets section, with an exclusion added
// to exercise the exclusion path and placeholder rules emptied so the
// example-value fixtures keep firing the value tier.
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
};

const HIGH_ENTROPY = 'x9K2mPqR7vL4nB8cD3fG6hJ1sT5wY0zAe';
const DECODED_SECRET = 'sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz'; // gitleaks:allow
// urlsafe base64 of DECODED_SECRET, no padding.
const B64_SECRET = 'c2stWng5UXc3RXI0VHk2VWk4T3AyQXMxRGY1R2gzSms5THo'; // gitleaks:allow

function fakeStore(entries) {
    const keys = Object.keys(entries);
    return {
        get length() {
            return keys.length;
        },
        key(i) {
            return i < keys.length ? keys[i] : null;
        },
        getItem(k) {
            return Object.prototype.hasOwnProperty.call(entries, k) ? entries[k] : null;
        },
    };
}

function setWindow(stores) {
    globalThis.window = stores;
}

let passed = 0;
let failed = 0;

function test(name, fn) {
    try {
        fn();
        passed++;
        console.log('  ok -', name);
    } catch (e) {
        failed++;
        console.error('  FAIL -', name);
        console.error('    ', e.message);
    }
}

test('planted secret under credential key: key + value tiers, store-qualified location', () => {
    setWindow({
        localStorage: fakeStore({ apiKey: 'AKIAIOSFODNN7EXAMPLE', theme: 'dark' }),
        sessionStorage: fakeStore({}),
    });
    const result = probe({ maxKeysPerStore: 256, patterns });
    const keyFinding = result.findings.find((f) => f.finding_type === 'secret_key');
    const valueFinding = result.findings.find((f) => f.finding_type === 'secret_value');
    assert.ok(keyFinding, 'key tier finding missing');
    assert.strictEqual(keyFinding.severity, 'medium');
    assert.strictEqual(keyFinding.confidence, 0.5);
    assert.strictEqual(keyFinding.location, 'localStorage:apiKey');
    assert.strictEqual(keyFinding.source, 'storage');
    assert.ok(valueFinding, 'value tier finding missing');
    assert.strictEqual(valueFinding.severity, 'high');
    assert.strictEqual(valueFinding.confidence, 0.9);
    assert.strictEqual(valueFinding.location, 'localStorage:apiKey');
    assert.strictEqual(valueFinding.value_preview, 'AKIAIOSFODNN7EXAMPLE');
    // Clean value under clean key stays silent.
    assert.ok(!result.findings.some((f) => f.location === 'localStorage:theme'));
});

test('credential key with clean value: key tier only', () => {
    setWindow({ localStorage: fakeStore({ auth_token: 'dark' }), sessionStorage: fakeStore({}) });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.strictEqual(result.findings.length, 1);
    assert.strictEqual(result.findings[0].finding_type, 'secret_key');
    assert.strictEqual(result.findings[0].location, 'localStorage:auth_token');
});

test('base64-wrapped secret in sessionStorage: value tier on decoded view', () => {
    setWindow({ localStorage: fakeStore({}), sessionStorage: fakeStore({ ref: B64_SECRET }) });
    const result = probe({ maxKeysPerStore: 256, patterns });
    const valueFinding = result.findings.find((f) => f.detail === 'Value matches known secret format');
    assert.ok(valueFinding, 'decoded-view value finding missing');
    assert.strictEqual(valueFinding.severity, 'high');
    assert.strictEqual(valueFinding.confidence, 0.9);
    assert.strictEqual(valueFinding.location, 'sessionStorage:ref');
    assert.strictEqual(valueFinding.value_preview, DECODED_SECRET);
    // The raw blob is token-shaped and high-entropy: the opaque tier fires on it.
    const opaque = result.findings.find((f) => f.matched_pattern === 'entropy_opaque');
    assert.ok(opaque, 'opaque finding on raw blob missing');
    assert.strictEqual(opaque.severity, 'medium');
    assert.strictEqual(opaque.confidence, 0.4);
    assert.strictEqual(opaque.location, 'sessionStorage:ref');
});

test('opaque high-entropy under non-credential key: medium/0.4', () => {
    setWindow({ localStorage: fakeStore({ buildId: HIGH_ENTROPY }), sessionStorage: fakeStore({}) });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.strictEqual(result.findings.length, 1);
    assert.strictEqual(result.findings[0].matched_pattern, 'entropy_opaque');
    assert.strictEqual(result.findings[0].severity, 'medium');
    assert.strictEqual(result.findings[0].confidence, 0.4);
    assert.strictEqual(result.findings[0].location, 'localStorage:buildId');
});

test('excluded value produces no findings', () => {
    setWindow({
        localStorage: fakeStore({ demo: 'placeholder-AKIAIOSFODNN7EXAMPLE' }),
        sessionStorage: fakeStore({}),
    });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.deepStrictEqual(result.findings, []);
});

test('store over the cap is truncated, not silently dropped', () => {
    const entries = {};
    for (let i = 0; i < 300; i++) entries['k' + i] = 'v' + i;
    setWindow({ localStorage: fakeStore(entries), sessionStorage: fakeStore({}) });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.strictEqual(result.truncated.localStorage, true);
    assert.strictEqual(result.stats.localStorage, 256);
    assert.deepStrictEqual(result.findings, []);
});

test('storage access that throws is skipped, not fatal', () => {
    setWindow({
        get localStorage() {
            throw new Error('SecurityError: storage blocked');
        },
        sessionStorage: null,
    });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.deepStrictEqual(result.findings, []);
    assert.strictEqual(result.stats.localStorage, 0);
    assert.strictEqual(result.truncated.sessionStorage, false);
});

test('stats counts every scanned key in both stores', () => {
    setWindow({
        localStorage: fakeStore({ a: '1', b: '2' }),
        sessionStorage: fakeStore({ c: '3' }),
    });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.strictEqual(result.stats.localStorage, 2);
    assert.strictEqual(result.stats.sessionStorage, 1);
});

console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
if (failed) process.exitCode = 1;
