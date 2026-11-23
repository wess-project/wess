/**
 * Node tests for the in-browser secret matcher (v0.0 placeholder).
 *
 * Run with: node tests/node/secret_matcher.test.js
 * The full regex+entropy matching behavior is tested in v0.1; here we
 * verify the module shape and the entropy helper that the walker will use.
 */
'use strict';

const assert = require('node:assert');
const path = require('node:path');

const { buildMatcher } = require(path.join(__dirname, '..', '..', 'wess', 'core', 'scanner', 'secret_matcher.js'));

let passed = 0;
function test(name, fn) {
    try {
        fn();
        passed++;
        console.log(`  ok - ${name}`);
    } catch (e) {
        console.error(`  FAIL - ${name}`);
        console.error(e.message);
        process.exitCode = 1;
    }
}

test('buildMatcher returns an object with matchRecord and entropy', () => {
    const m = buildMatcher({ keyPatterns: [], valuePatterns: [], exclusions: [] });
    assert.strictEqual(typeof m.matchRecord, 'function');
    assert.strictEqual(typeof m.entropy, 'function');
});

test('matchRecord is a no-op in v0.0 (returns empty array)', () => {
    const m = buildMatcher({
        keyPatterns: ['(?i)password'],
        valuePatterns: ['AKIA[A-Z0-9]{16}'],
        exclusions: [],
    });
    assert.deepStrictEqual(m.matchRecord('password', 'AKIAIOSFODNN7EXAMPLE', 'string', 4.5), []);
});

test('entropy is 0 below entropyMinLength', () => {
    const m = buildMatcher({ entropyMinLength: 16 });
    assert.strictEqual(m.entropy('short'), 0);
    assert.strictEqual(m.entropy('exactly15chars!'), 0);
});

test('entropy of a single repeated char is 0', () => {
    const m = buildMatcher({ entropyMinLength: 16 });
    assert.strictEqual(m.entropy('aaaaaaaaaaaaaaaa'), 0);
});

test('entropy of a uniform 4-symbol alphabet is 2.0', () => {
    const m = buildMatcher({ entropyMinLength: 16 });
    // 16 chars, each of 4 distinct symbols appears 4 times -> H = log2(4) = 2
    assert.strictEqual(m.entropy('abcdabcdabcdabcd'), 2);
});

test('entropy respects custom entropyMinLength', () => {
    const m = buildMatcher({ entropyMinLength: 4 });
    assert.ok(m.entropy('abcd') > 0);
});

test('buildMatcher tolerates undefined config', () => {
    const m = buildMatcher(undefined);
    assert.strictEqual(typeof m.matchRecord, 'function');
    assert.strictEqual(m.entropy('x'), 0); // default min length 16
});

console.log(`\n${passed} test(s) passed`);
