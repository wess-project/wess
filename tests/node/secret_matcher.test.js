// Unit tests for core/scanner/secret_matcher.js (run with: node tests/node/secret_matcher.test.js)
'use strict';

const assert = require('node:assert');
const path = require('node:path');
const { buildMatcher } = require(path.join(__dirname, '..', '..', 'wess', 'core', 'scanner', 'secret_matcher.js'));

const defaultPatterns = {
    keyPatterns: ['(?i)(password|passwd|pwd|api[_-]?key|secret|token|auth)'],
    valuePatterns: [
        '-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH) )?PRIVATE KEY-----',
        '(?i)aws_access_key_id\\s*[:=]\\s*[\'"]?[A-Z0-9]{20}',
        '(?i)aws_secret_access_key\\s*[:=]\\s*[\'"]?[A-Za-z0-9/+=]{40}',
        'sk-[A-Za-z0-9]{32,}',
        'ghp_[A-Za-z0-9]{36}',
        'AKIA[A-Z0-9]{16}',
    ],
    exclusions: [],
    entropyThreshold: 4.0,
    entropyMinLength: 16,
};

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

test('key pattern match produces secret_key finding', () => {
    const m = buildMatcher(defaultPatterns);
    const findings = m.matchRecord('apiKey', 'somevalue', 'string', 0);
    const keyFindings = findings.filter((f) => f.finding_type === 'secret_key');
    assert.strictEqual(keyFindings.length, 1);
    assert.strictEqual(keyFindings[0].severity, 'medium');
    assert.strictEqual(keyFindings[0].confidence, 0.5);
    assert.strictEqual(keyFindings[0].source, 'js_walk');
});

test('value pattern match produces secret_value finding', () => {
    const m = buildMatcher(defaultPatterns);
    const findings = m.matchRecord('foo', 'AKIAIOSFODNN7EXAMPLE', 'string', 0);
    const valueFindings = findings.filter((f) => f.finding_type === 'secret_value' && f.matched_pattern !== 'entropy');
    assert.strictEqual(valueFindings.length, 1);
    assert.strictEqual(valueFindings[0].severity, 'high');
    assert.strictEqual(valueFindings[0].confidence, 0.9);
});

test('entropy match fires for high-entropy value under secret key', () => {
    const m = buildMatcher(defaultPatterns);
    // 20-char high-entropy string under a key matching the key pattern
    const value = 'aB3xK9mP2qR7vL4nB8cD';
    const ent = m.entropy(value);
    assert.ok(ent >= 4.0, `expected entropy >= 4.0, got ${ent}`);
    const findings = m.matchRecord('password', value, 'string', ent);
    const entFindings = findings.filter((f) => f.matched_pattern === 'entropy');
    assert.strictEqual(entFindings.length, 1);
    assert.strictEqual(entFindings[0].confidence, 0.7);
});

test('entropy does NOT fire for high-entropy value under non-secret key', () => {
    const m = buildMatcher(defaultPatterns);
    const value = 'x9K2mPqR7vL4nB8cD3fG6hJ1sT5wY0zAe';
    const ent = m.entropy(value);
    assert.ok(ent >= 4.0, `expected entropy >= 4.0, got ${ent}`);
    const findings = m.matchRecord('buildId', value, 'string', ent);
    assert.strictEqual(findings.length, 0);
});

test('exclusion pattern suppresses findings', () => {
    const cfg = { ...defaultPatterns, exclusions: ['placeholder'] };
    const m = buildMatcher(cfg);
    const findings = m.matchRecord('apiKey', 'not-a-real-secret-just-a-placeholder', 'string', 0);
    assert.strictEqual(findings.length, 0);
});

test('(?i) prefix is translated to case-insensitive flag', () => {
    const m = buildMatcher({
        keyPatterns: ['(?i)PASSWORD'],
        valuePatterns: [],
        exclusions: [],
        entropyThreshold: 4.0,
        entropyMinLength: 16,
    });
    const findings = m.matchRecord('password', 'x', 'string', 0);
    assert.ok(findings.some((f) => f.finding_type === 'secret_key'));
});

test('invalid pattern is skipped without crashing', () => {
    const m = buildMatcher({
        keyPatterns: ['(unclosed'],
        valuePatterns: [],
        exclusions: [],
        entropyThreshold: 4.0,
        entropyMinLength: 16,
    });
    // Should not throw; no key findings
    const findings = m.matchRecord('password', 'x', 'string', 0);
    assert.strictEqual(findings.length, 0);
});

test('value_preview is truncated to 80 chars', () => {
    const m = buildMatcher(defaultPatterns);
    const longValue = 'AKIAIOSFODNN7EXAMPLE' + 'x'.repeat(100);
    const findings = m.matchRecord('foo', longValue, 'string', 0);
    const valueFindings = findings.filter((f) => f.finding_type === 'secret_value');
    assert.ok(valueFindings.length >= 1);
    for (const f of valueFindings) {
        assert.ok(f.value_preview.length <= 80);
    }
});

test('entropy returns 0 for strings below min length', () => {
    const m = buildMatcher(defaultPatterns);
    assert.strictEqual(m.entropy('short'), 0);
});

test('entropy computes Shannon entropy correctly', () => {
    const m = buildMatcher(defaultPatterns);
    // "aabb" has Shannon entropy 1.0 but is below min length -> 0
    assert.strictEqual(m.entropy('aabb'), 0);
    // 16-char string with 8 distinct chars each appearing 2 times: H = 3.0
    const s = 'aabbccddeeffgghh';
    const e = m.entropy(s);
    assert.ok(Math.abs(e - 3.0) < 0.001, `expected ~3.0, got ${e}`);
    // 16 chars, 4 distinct chars each 4 times: H = 2.0
    const s2 = 'aaaabbbbccccdddd';
    const e2 = m.entropy(s2);
    assert.ok(Math.abs(e2 - 2.0) < 0.001, `expected ~2.0, got ${e2}`);
    // 16 distinct chars: H = log2(16) = 4.0
    const s3 = 'abcdefghijklmnop';
    const e3 = m.entropy(s3);
    assert.ok(Math.abs(e3 - 4.0) < 0.001, `expected ~4.0, got ${e3}`);
    // 16 identical chars: H = 0
    assert.strictEqual(m.entropy('a'.repeat(16)), 0);
});

test('buildMatcher requires every config field', () => {
    assert.throws(() => buildMatcher(undefined), TypeError);
    const missing = Object.fromEntries(Object.entries(defaultPatterns).filter(([key]) => key !== 'entropyThreshold'));
    assert.throws(() => buildMatcher(missing), /entropyThreshold/);
});

console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
if (failed) process.exitCode = 1;
