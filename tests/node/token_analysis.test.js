// Unit tests for the JWT analyzer in core/scanner/secret_matcher.js (run with: node tests/node/token_analysis.test.js)
'use strict';

const assert = require('node:assert');
const path = require('node:path');

const { buildMatcher } = require(path.join(__dirname, '..', '..', 'wess', 'core', 'scanner', 'secret_matcher.js'));

// Mirrors the shipped engine secrets config (wess/config/engine/secrets.yaml),
// with an exclusion added to exercise the exclusion path and placeholder
// rules emptied.
const patterns = {
    keyPatterns: ['(?i)(password|passwd|pwd|api[_-]?key|secret|token|auth)'],
    valuePatterns: ['AKIA[A-Z0-9]{16}'],
    placeholderPatterns: [],
    exclusions: ['placeholder'],
    entropyThreshold: 4.0,
    entropyMinLength: 16,
    entropyStrongMargin: 1.5,
    gatedConfidence: [0.6, 0.8],
    opaqueConfidence: [0.4, 0.6],
    previewLimit: 20,
};
const matcher = buildMatcher(patterns);
const exclusionMatcher = buildMatcher({ ...patterns, exclusions: ['fixture-exclude'] });

function b64url(obj) {
    return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

const NONE_TOKEN = b64url({ alg: 'none', typ: 'JWT' }) + '.' + b64url({ sub: '1234567890' }) + '.';
const EXPIRED_TOKEN = b64url({ alg: 'HS256', typ: 'JWT' }) + '.' + b64url({ sub: '123', exp: 1600000000 }) + '.c2ln';
const SENSITIVE_TOKEN =
    b64url({ alg: 'HS256', typ: 'JWT' }) + '.' + b64url({ sub: '123', api_key: 'x', password: 'y' }) + '.c2ln';
const CLEAN_TOKEN = b64url({ alg: 'HS256', typ: 'JWT' }) + '.' + b64url({ sub: '123', exp: 4102444800 }) + '.c2ln';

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

test('alg=none token: high severity, 0.9 confidence, jwt_alg_none', () => {
    const findings = matcher.analyzeJwt(NONE_TOKEN);
    assert.strictEqual(findings.length, 1);
    const f = findings[0];
    assert.strictEqual(f.finding_type, 'token_analysis');
    assert.strictEqual(f.severity, 'high');
    assert.strictEqual(f.confidence, 0.9);
    assert.strictEqual(f.matched_pattern, 'jwt_alg_none');
    assert.strictEqual(f.detail, 'Decoded JWT: alg=none');
    assert.strictEqual(f.location, '');
    assert.strictEqual(f.source, 'js_walk');
    assert.strictEqual(f.value_preview, NONE_TOKEN.slice(0, 20));
});

test('expired token: medium severity, 0.7 confidence, exp in the detail', () => {
    const findings = matcher.analyzeJwt(EXPIRED_TOKEN);
    assert.strictEqual(findings.length, 1);
    const f = findings[0];
    assert.strictEqual(f.severity, 'medium');
    assert.strictEqual(f.confidence, 0.7);
    assert.strictEqual(f.matched_pattern, 'jwt_expired');
    assert.strictEqual(f.detail, 'Decoded JWT: expired (exp=1600000000)');
});

test('sensitive claims: medium severity, claim names in the detail', () => {
    const findings = matcher.analyzeJwt(SENSITIVE_TOKEN);
    assert.strictEqual(findings.length, 1);
    const f = findings[0];
    assert.strictEqual(f.severity, 'medium');
    assert.strictEqual(f.confidence, 0.7);
    assert.strictEqual(f.matched_pattern, 'jwt_sensitive_claims');
    assert.strictEqual(f.detail, 'Decoded JWT: sensitive claims (api_key, password)');
});

test('all signals at once: alg=none wins severity, every signal in the detail', () => {
    const token = b64url({ alg: 'none' }) + '.' + b64url({ sub: '1', exp: 1600000000, api_key: 'x' }) + '.';
    const findings = matcher.analyzeJwt(token);
    assert.strictEqual(findings.length, 1);
    const f = findings[0];
    assert.strictEqual(f.severity, 'high');
    assert.strictEqual(f.confidence, 0.9);
    assert.strictEqual(f.matched_pattern, 'jwt_alg_none');
    assert.ok(f.detail.includes('alg=none'));
    assert.ok(f.detail.includes('expired (exp=1600000000)'));
    assert.ok(f.detail.includes('sensitive claims (api_key)'));
});

test('clean token (signed, future exp, no sensitive claims): no finding', () => {
    assert.deepStrictEqual(matcher.analyzeJwt(CLEAN_TOKEN), []);
});

test('string exp is not a number: no expiry signal', () => {
    const token = b64url({ alg: 'HS256' }) + '.' + b64url({ sub: '1', exp: '1600000000' }) + '.c2ln';
    assert.deepStrictEqual(matcher.analyzeJwt(token), []);
});

test('garbage in JWT shape: skipped, not fatal', () => {
    assert.deepStrictEqual(matcher.analyzeJwt('aaaaaaaaAAAAAAAA.bbb.ccc'), []);
});

test('header without alg: skipped', () => {
    const token = b64url({ typ: 'JWT' }) + '.' + b64url({ sub: '1', exp: 1600000000 }) + '.c2ln';
    assert.deepStrictEqual(matcher.analyzeJwt(token), []);
});

test('non-object header or payload: skipped', () => {
    assert.deepStrictEqual(matcher.analyzeJwt(b64url([1, 2]) + '.' + b64url({ sub: '1' }) + '.c2ln'), []);
    assert.deepStrictEqual(matcher.analyzeJwt(b64url({ alg: 'none' }) + '.' + b64url([1, 2]) + '.c2ln'), []);
    assert.deepStrictEqual(matcher.analyzeJwt(b64url({ alg: 'none' }) + '.' + b64url('plain') + '.c2ln'), []);
});

test('token embedded in a Bearer header: found, preview is the token itself', () => {
    const findings = matcher.analyzeJwt('Bearer ' + EXPIRED_TOKEN);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].value_preview, EXPIRED_TOKEN.slice(0, 20));
});

test('the same token twice in one value: reported once', () => {
    assert.strictEqual(matcher.analyzeJwt(NONE_TOKEN + ' ' + NONE_TOKEN).length, 1);
});

test('candidate cap: 40 distinct tokens scan at most 32', () => {
    const many = Array.from(
        { length: 40 },
        (_, i) => b64url({ alg: 'none', i: i }) + '.' + b64url({ sub: String(i) }) + '.'
    );
    assert.strictEqual(matcher.analyzeJwt(many.join(' ')).length, 32);
});

test('exclusion on the raw value wins: no finding', () => {
    assert.deepStrictEqual(exclusionMatcher.analyzeJwt('fixture-exclude ' + NONE_TOKEN), []);
});

test('value preview capped at 20 chars', () => {
    const longToken = b64url({ alg: 'none' }) + '.' + b64url({ sub: 'x'.repeat(120) }) + '.c2ln';
    const findings = matcher.analyzeJwt(longToken);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].value_preview.length, 20);
});

test('buildMatcher still returns matchRecord, entropy and analyzeJwt', () => {
    assert.strictEqual(typeof matcher.matchRecord, 'function');
    assert.strictEqual(typeof matcher.entropy, 'function');
    assert.strictEqual(typeof matcher.analyzeJwt, 'function');
});

console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
if (failed) process.exitCode = 1;
