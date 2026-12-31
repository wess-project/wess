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
        'sk-ant-[A-Za-z0-9_-]{80,}',
        '(?:sk|rk)_live_[A-Za-z0-9]{24,}',
        'gh[pousr]_[A-Za-z0-9]{36}',
        'github_pat_[0-9A-Za-z_]{82}',
        'AKIA[A-Z0-9]{16}',
        'AIza[0-9A-Za-z_-]{35}',
        'glpat-[0-9A-Za-z_-]{20}',
        'xox[abopres]-[0-9A-Za-z-]{10,}',
    ],
    placeholderPatterns: ['^AKIAIOSFODNN7EXAMPLE$', '^wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY$'],
    exclusions: [],
    entropyThreshold: 4.0,
    entropyMinLength: 16,
    entropyStrongMargin: 1.5,
    gatedConfidence: [0.6, 0.8],
    opaqueConfidence: [0.4, 0.6],
    previewLimit: 20,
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
    const findings = m.matchRecord('foo', 'AKIATESTKEYFORUNITTEST', 'string', 0);
    const valueFindings = findings.filter((f) => f.finding_type === 'secret_value' && f.matched_pattern !== 'entropy');
    assert.strictEqual(valueFindings.length, 1);
    assert.strictEqual(valueFindings[0].severity, 'high');
    assert.strictEqual(valueFindings[0].confidence, 0.9);
});

test('placeholder value is demoted and the key tier still fires', () => {
    const m = buildMatcher(defaultPatterns);
    const findings = m.matchRecord('apiKey', 'AKIAIOSFODNN7EXAMPLE', 'string', 0);
    const placeholder = findings.find((f) => f.finding_type === 'secret_placeholder');
    assert.ok(placeholder, 'expected a demoted placeholder finding');
    assert.strictEqual(placeholder.severity, 'info');
    assert.strictEqual(placeholder.confidence, 0.3);
    assert.strictEqual(placeholder.matched_pattern, '^AKIAIOSFODNN7EXAMPLE$');
    assert.ok(!findings.some((f) => f.finding_type === 'secret_value'), 'value tier must not fire on a placeholder');
    assert.ok(
        findings.some((f) => f.finding_type === 'secret_key'),
        'key tier still fires'
    );
});

test('placeholder skips the entropy tiers', () => {
    const m = buildMatcher(defaultPatterns);
    // The 40-char AWS example secret: high entropy (~4.66) under a
    // credential-like key — the gated tier would fire without the guard.
    const value = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
    assert.ok(m.entropy(value) >= 4.0);
    const findings = m.matchRecord('password', value, 'string', m.entropy(value));
    assert.ok(!findings.some((f) => f.matched_pattern === 'entropy'), 'gated tier must skip placeholder views');
    assert.ok(findings.some((f) => f.finding_type === 'secret_placeholder'));
});

test('placeholder patterns are exact: a longer value still fires the value tier', () => {
    const m = buildMatcher(defaultPatterns);
    const findings = m.matchRecord('foo', 'prefix-AKIAIOSFODNN7EXAMPLE', 'string', 0);
    assert.ok(
        findings.some((f) => f.finding_type === 'secret_value' && f.confidence === 0.9),
        'the value tier must fire on a longer value containing the example'
    );
    assert.ok(!findings.some((f) => f.finding_type === 'secret_placeholder'));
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
    assert.strictEqual(entFindings[0].confidence, 0.6);
});

test('high-entropy value under non-secret key produces opaque finding', () => {
    const m = buildMatcher(defaultPatterns);
    const value = 'x9K2mPqR7vL4nB8cD3fG6hJ1sT5wY0zAe';
    const ent = m.entropy(value);
    assert.ok(ent >= 4.0, `expected entropy >= 4.0, got ${ent}`);
    const findings = m.matchRecord('buildId', value, 'string', ent);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].finding_type, 'secret_value');
    assert.strictEqual(findings[0].severity, 'medium');
    assert.strictEqual(findings[0].confidence, 0.4);
    assert.strictEqual(findings[0].matched_pattern, 'entropy_opaque');
    assert.ok(findings[0].detail.includes('Opaque high-entropy value'));
});

test('entropy confidence scales with H: the strong bucket takes the tier ceiling', () => {
    const m = buildMatcher(defaultPatterns);
    // 50 distinct characters: H ≈ 5.64, at or above threshold + the strong margin.
    const strong = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr012345';
    const ent = m.entropy(strong);
    assert.ok(ent >= 4.0 + 1.5, `expected entropy >= 5.5, got ${ent}`);
    const gated = m.matchRecord('password', strong, 'string', ent);
    const gatedHit = gated.find((f) => f.matched_pattern === 'entropy');
    assert.ok(gatedHit, 'expected a gated entropy finding');
    assert.strictEqual(gatedHit.confidence, 0.8);
    const opaque = m.matchRecord('buildId', strong, 'string', ent);
    const opaqueHit = opaque.find((f) => f.matched_pattern === 'entropy_opaque');
    assert.ok(opaqueHit, 'expected an opaque entropy finding');
    assert.strictEqual(opaqueHit.confidence, 0.6);
});

const ENCODED_SECRET = 'sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz'; // gitleaks:allow
const B64_BLOB = Buffer.from(ENCODED_SECRET).toString('base64url');

test('base64-encoded secret found via decoded view', () => {
    const m = buildMatcher(defaultPatterns);
    const findings = m.matchRecord('data', B64_BLOB, 'string', m.entropy(B64_BLOB));
    const valueFindings = findings.filter((f) => f.matched_pattern === 'sk-[A-Za-z0-9]{32,}');
    assert.strictEqual(valueFindings.length, 1);
    assert.strictEqual(valueFindings[0].severity, 'high');
    assert.strictEqual(valueFindings[0].confidence, 0.9);
    assert.strictEqual(valueFindings[0].value_preview, ENCODED_SECRET.slice(0, 20));
    // The raw blob is itself opaque high entropy: a second, medium finding.
    assert.ok(findings.some((f) => f.matched_pattern === 'entropy_opaque'));
});

test('percent-encoded secret found via decoded view', () => {
    const m = buildMatcher(defaultPatterns);
    const findings = m.matchRecord('data', 'sk-Zx9%51w7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz', 'string', 0);
    const valueFindings = findings.filter((f) => f.matched_pattern === 'sk-[A-Za-z0-9]{32,}');
    assert.strictEqual(valueFindings.length, 1);
    assert.strictEqual(valueFindings[0].confidence, 0.9);
});

test('JSON-wrapped secrets found via decoded views', () => {
    const m = buildMatcher(defaultPatterns);
    // A JSON string wrapping a base64 blob (two decode rounds) and a JSON
    // object whose leaf is the blob.
    for (const value of [JSON.stringify(B64_BLOB), JSON.stringify({ k: B64_BLOB })]) {
        const findings = m.matchRecord('data', value, 'string', 0);
        const valueFindings = findings.filter((f) => f.matched_pattern === 'sk-[A-Za-z0-9]{32,}');
        assert.strictEqual(valueFindings.length, 1);
        assert.strictEqual(valueFindings[0].confidence, 0.9);
    }
});

test('JSON array leaves are walked: secrets inside arrays and nested arrays are found', () => {
    const m = buildMatcher(defaultPatterns);
    // A JSON array root and an array nested in an array: the bounded leaf
    // walk descends both, so the blob leaf is reached in each.
    for (const value of [JSON.stringify([B64_BLOB, 'plain']), JSON.stringify([[{ k: B64_BLOB }]])]) {
        const findings = m.matchRecord('data', value, 'string', 0);
        const valueFindings = findings.filter((f) => f.matched_pattern === 'sk-[A-Za-z0-9]{32,}');
        assert.strictEqual(valueFindings.length, 1);
        assert.strictEqual(valueFindings[0].confidence, 0.9);
    }
});

test('duplicate decoded views are walked once: one secret, one finding', () => {
    const m = buildMatcher(defaultPatterns);
    // Two identical leaves: the second decode is already seen, so the walk
    // skips it and the secret is reported exactly once.
    const value = JSON.stringify([ENCODED_SECRET, ENCODED_SECRET]);
    const findings = m.matchRecord('data', value, 'string', 0);
    const valueFindings = findings.filter((f) => f.matched_pattern === 'sk-[A-Za-z0-9]{32,}');
    assert.strictEqual(valueFindings.length, 1);
});

test('the JSON leaf walk is bounded: a secret past the leaf cap is not surfaced', () => {
    const m = buildMatcher(defaultPatterns);
    const skPattern = 'sk-[A-Za-z0-9]{32,}';
    // The blob as the first leaf: reached, decoded in round two, matched.
    const withinCap = JSON.stringify([B64_BLOB, 'plain']);
    assert.strictEqual(
        m.matchRecord('data', withinCap, 'string', 0).filter((f) => f.matched_pattern === skPattern).length,
        1
    );
    // The blob as leaf 71: past the 64-leaf cap the walk never reaches it.
    const pastCap = JSON.stringify([...Array.from({ length: 70 }, (_, i) => 'f' + i), B64_BLOB]);
    const findings = m.matchRecord('data', pastCap, 'string', 0);
    assert.strictEqual(
        findings.filter((f) => f.matched_pattern === skPattern).length,
        0,
        'the capped leaf walk must not surface a secret beyond the cap'
    );
});

test('malformed percent escape is not decoded', () => {
    const m = buildMatcher(defaultPatterns);
    // decodeURIComponent throws all-or-nothing on a bad escape: no view,
    // no findings, no crash.
    const findings = m.matchRecord('data', 'sk-%zzZx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz', 'string', 0);
    assert.strictEqual(findings.length, 0);
});

test('a JWT-shaped candidate that does not decode to JSON is skipped; the well-formed one still fires', () => {
    const m = buildMatcher(defaultPatterns);
    // Both segments base64url-decode to valid text, but the header is not
    // JSON: the candidate is skipped without killing the scan.
    const notJson = 'aGVsbG8gd29ybGQh.eyJzdWIiOiIxIn0.c2ln'; // header decodes to 'hello world!'
    assert.deepStrictEqual(m.analyzeJwt(notJson), []);
    // An alg=none token riding in the same value still fires.
    const algNone = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.';
    const findings = m.analyzeJwt('Bearer ' + notJson + ' and ' + algNone);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].matched_pattern, 'jwt_alg_none');
    assert.strictEqual(findings[0].value_preview, algNone.slice(0, 20));
});

test('a JWT header that is not a JSON object is skipped', () => {
    const m = buildMatcher(defaultPatterns);
    // The header segment decodes to a JSON array: not a JWT header, and the
    // candidate is skipped without a finding.
    const arrHeader = Buffer.from('[1,2,3,4]').toString('base64url') + '.eyJhbGciOiJub25lIn0.';
    assert.deepStrictEqual(m.analyzeJwt(arrHeader), []);
});

test('URL-shaped high-entropy value does not fire opaque tier', () => {
    const m = buildMatcher(defaultPatterns);
    const url = 'https://' + 'aB3xK9mP2qR7'.repeat(3);
    assert.ok(m.entropy(url) >= 4.0);
    assert.strictEqual(m.matchRecord('buildId', url, 'string', m.entropy(url)).length, 0);
});

test('exclusion pattern sees the raw value only', () => {
    const cfg = { ...defaultPatterns, exclusions: ['c2st'] };
    const m = buildMatcher(cfg);
    // The blob's decoded view would match, but the exclusion tests the raw
    // value: suppressed.
    assert.strictEqual(m.matchRecord('data', B64_BLOB, 'string', 0).length, 0);
});

test('pathological values complete without blowing up', () => {
    const m = buildMatcher(defaultPatterns);
    // 10k alphanumerics and deeply nested JSON: capped normalization keeps
    // the walk bounded.
    const big = 'A'.repeat(10000);
    assert.ok(Array.isArray(m.matchRecord('data', big, 'string', m.entropy(big))));
    let deep = 'x';
    for (let i = 0; i < 200; i++) deep = '[' + deep + ']';
    assert.ok(Array.isArray(m.matchRecord('data', deep, 'string', 0)));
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
        placeholderPatterns: [],
        exclusions: [],
        entropyThreshold: 4.0,
        entropyMinLength: 16,
        entropyStrongMargin: 1.5,
        gatedConfidence: [0.6, 0.8],
        opaqueConfidence: [0.4, 0.6],
        previewLimit: 20,
    });
    const findings = m.matchRecord('password', 'x', 'string', 0);
    assert.ok(findings.some((f) => f.finding_type === 'secret_key'));
});

test('invalid pattern is skipped without crashing', () => {
    const m = buildMatcher({
        keyPatterns: ['(unclosed'],
        valuePatterns: [],
        placeholderPatterns: [],
        exclusions: [],
        entropyThreshold: 4.0,
        entropyMinLength: 16,
        entropyStrongMargin: 1.5,
        gatedConfidence: [0.6, 0.8],
        opaqueConfidence: [0.4, 0.6],
        previewLimit: 20,
    });
    // Should not throw; no key findings
    const findings = m.matchRecord('password', 'x', 'string', 0);
    assert.strictEqual(findings.length, 0);
});

test('value_preview is truncated to 20 chars', () => {
    const m = buildMatcher(defaultPatterns);
    const longValue = 'AKIAIOSFODNN7EXAMPLE' + 'x'.repeat(100);
    const findings = m.matchRecord('foo', longValue, 'string', 0);
    const valueFindings = findings.filter((f) => f.finding_type === 'secret_value');
    assert.ok(valueFindings.length >= 1);
    for (const f of valueFindings) {
        assert.ok(f.value_preview.length <= 20);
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
    const missingPlaceholders = Object.fromEntries(
        Object.entries(defaultPatterns).filter(([key]) => key !== 'placeholderPatterns')
    );
    assert.throws(() => buildMatcher(missingPlaceholders), /placeholderPatterns/);
    const missingPreview = Object.fromEntries(
        Object.entries(defaultPatterns).filter(([key]) => key !== 'previewLimit')
    );
    assert.throws(() => buildMatcher(missingPreview), /previewLimit/);
});

console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
if (failed) process.exitCode = 1;
