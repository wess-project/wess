// Unit tests for core/scanner/storage_probe.js (run with: node tests/node/storage_probe.test.js)
'use strict';

const assert = require('node:assert');
const { loadProbe } = require('./load_asset');

// The probe asset is a single arrow function, not a CommonJS module:
// loadProbe evaluates it the way the Python runner hands it to
// frame.evaluate().
const probe = loadProbe('storage_probe.js');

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

const HIGH_ENTROPY = 'x9K2mPqR7vL4nB8cD3fG6hJ1sT5wY0zAe';
const DECODED_SECRET = 'sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz'; // gitleaks:allow
// urlsafe base64 of DECODED_SECRET, no padding.
const B64_SECRET = 'c2stWng5UXc3RXI0VHk2VWk4T3AyQXMxRGY1R2gzSms5THo'; // gitleaks:allow
// 48 distinct alphanumerics: H ≈ 5.58, above the 4.0 + 1.5 strong margin.
const H48 = 'A1B2C3D4E5F6G7H8I9J0KLMNOPQRSTUVWXYZabcdefghijkl';
// JWT fixtures are built at runtime so no long high-entropy base64
// literal trips the gitleaks scan.
const b64url = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const JWT_ALG_NONE = b64url({ alg: 'none' }) + '.' + b64url({ sub: '1234567890' }) + '.';
const JWT_EXPIRED = b64url({ alg: 'HS256' }) + '.' + b64url({ exp: 1000000000, sub: 'user' }) + '.sig';
const JWT_SENSITIVE = b64url({ alg: 'HS256' }) + '.' + b64url({ api_key: 'v' }) + '.sig';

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
    assert.strictEqual(valueFinding.value_preview, DECODED_SECRET.slice(0, 20));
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

test('high-entropy under credential keys fires the gated tier, ceiling above the margin', () => {
    setWindow({
        localStorage: fakeStore({ apiKey: HIGH_ENTROPY, authToken: H48, blob: H48 }),
        sessionStorage: fakeStore({}),
    });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.deepStrictEqual(
        result.findings.map((f) => [f.location, f.finding_type, f.confidence]),
        [
            ['localStorage:apiKey', 'secret_key', 0.5],
            ['localStorage:apiKey', 'secret_value', 0.6],
            ['localStorage:authToken', 'secret_key', 0.5],
            ['localStorage:authToken', 'secret_value', 0.8],
            ['localStorage:blob', 'secret_value', 0.6],
        ]
    );
    assert.strictEqual(result.findings[1].matched_pattern, 'entropy');
    assert.strictEqual(result.findings[3].matched_pattern, 'entropy');
    assert.strictEqual(result.findings[4].matched_pattern, 'entropy_opaque');
    assert.strictEqual(result.findings[4].severity, 'medium');
});

test('placeholder patterns demote values instead of firing the value tier', () => {
    const withPlaceholders = { ...patterns, placeholderPatterns: ['AKIAIOSFODNN7EXAMPLE'] };
    setWindow({ localStorage: fakeStore({ creds: 'AKIAIOSFODNN7EXAMPLE' }), sessionStorage: fakeStore({}) });
    const demoted = probe({ maxKeysPerStore: 256, patterns: withPlaceholders });
    assert.strictEqual(demoted.findings.length, 1);
    assert.strictEqual(demoted.findings[0].finding_type, 'secret_placeholder');
    assert.strictEqual(demoted.findings[0].severity, 'info');
    assert.strictEqual(demoted.findings[0].confidence, 0.3);

    // A placeholder-demoted raw value still entropy-scans its decoded views.
    const pctPlaceholder = { ...patterns, placeholderPatterns: ['^%41'] };
    setWindow({ localStorage: fakeStore({ blob: '%41' + HIGH_ENTROPY }), sessionStorage: fakeStore({}) });
    const decoded = probe({ maxKeysPerStore: 256, patterns: pctPlaceholder });
    assert.deepStrictEqual(
        decoded.findings.map((f) => [f.finding_type, f.matched_pattern]),
        [
            ['secret_placeholder', '^%41'],
            ['secret_value', 'entropy_opaque'],
        ]
    );
});

test('JSON values contribute their decoded leaves', () => {
    const many = {};
    for (let i = 0; i < 64; i++) many['k' + i] = 'safe value ' + i;
    many.last = B64_SECRET; // 65th leaf: beyond the cap, never collected
    setWindow({
        localStorage: fakeStore({
            note: '{"note":"AKIAIOSFODNN7EXAMPLE","n":42}',
            quoted: '"AKIAIOSFODNN7EXAMPLE"',
            arr: '["AKIAIOSFODNN7EXAMPLE"]',
            broken: '{"broken":',
            capped: JSON.stringify(many),
        }),
        sessionStorage: fakeStore({}),
    });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.deepStrictEqual(
        result.findings.map((f) => f.location),
        ['localStorage:note', 'localStorage:quoted', 'localStorage:arr']
    );
});

test('percent-encoded values decode; malformed escapes decode to nothing', () => {
    setWindow({
        localStorage: fakeStore({ pct: '%41AKIAIOSFODNN7EXAMPLE', bad: '%ZZ' }),
        sessionStorage: fakeStore({}),
    });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.deepStrictEqual(
        result.findings.map((f) => f.location),
        ['localStorage:pct']
    );
});

test('base64 views decoding to control characters are dropped', () => {
    setWindow({
        localStorage: fakeStore({ soh: 'QQFC', del: 'QX8=', tab: 'QQlC', cr: 'QQ1C', lf: 'QQpC' }),
        sessionStorage: fakeStore({}),
    });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.deepStrictEqual(result.findings, []);
});

test('decoded JWTs fire alg=none, expiry and sensitive-claim signals', () => {
    setWindow({
        localStorage: fakeStore({ noneJwt: JWT_ALG_NONE, expJwt: JWT_EXPIRED, claimJwt: JWT_SENSITIVE }),
        sessionStorage: fakeStore({}),
    });
    const result = probe({ maxKeysPerStore: 256, patterns });
    const byKey = Object.fromEntries(result.findings.map((f) => [f.location, f]));
    assert.strictEqual(result.findings.length, 3);
    assert.strictEqual(byKey['localStorage:noneJwt'].matched_pattern, 'jwt_alg_none');
    assert.strictEqual(byKey['localStorage:noneJwt'].severity, 'high');
    assert.strictEqual(byKey['localStorage:noneJwt'].confidence, 0.9);
    assert.strictEqual(byKey['localStorage:expJwt'].matched_pattern, 'jwt_expired');
    assert.strictEqual(byKey['localStorage:expJwt'].severity, 'medium');
    assert.strictEqual(byKey['localStorage:expJwt'].confidence, 0.7);
    assert.strictEqual(byKey['localStorage:claimJwt'].matched_pattern, 'jwt_sensitive_claims');
    assert.strictEqual(byKey['localStorage:claimJwt'].severity, 'medium');
});

test('malformed, header-less and signal-less JWTs are skipped', () => {
    setWindow({
        localStorage: fakeStore({
            // Header is not valid UTF-8 once decoded.
            badbin: 'abcdefgh.' + b64url({ sub: 'user' }) + '.sig',
            badjson: Buffer.from('not json').toString('base64url') + '.' + b64url({ sub: 'user' }) + '.sig',
            noalg: b64url({ typ: 'JWT' }) + '.' + b64url({ sub: 'user' }) + '.sig',
            quiet: b64url({ alg: 'HS256' }) + '.' + b64url({ sub: 'user' }) + '.sig',
        }),
        sessionStorage: fakeStore({}),
    });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.deepStrictEqual(result.findings, []);
});

test('JWT headers and payloads that are not objects are skipped', () => {
    // JSON scalars and arrays parse, but fail the object-shape gate; the
    // decoded text must stay 8+ chars to match the JWT shape at all.
    const raw = (text) => Buffer.from(text).toString('base64url');
    const hdr = b64url({ alg: 'HS256' });
    setWindow({
        localStorage: fakeStore({
            hdrNull: raw('   null   ') + '.' + hdr + '.sig',
            hdrStr: raw('"string"') + '.' + hdr + '.sig',
            hdrArr: raw('[123456]') + '.' + hdr + '.sig',
            payNull: hdr + '.' + raw('   null   ') + '.sig',
            payStr: hdr + '.' + raw('"string"') + '.sig',
            payArr: hdr + '.' + raw('[123456]') + '.sig',
        }),
        sessionStorage: fakeStore({}),
    });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.deepStrictEqual(result.findings, []);
});

test('a repeated token is analyzed once and the candidate scan is capped', () => {
    setWindow({
        localStorage: fakeStore({ rep: Array(33).fill(JWT_ALG_NONE).join(' ') }),
        sessionStorage: fakeStore({}),
    });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.strictEqual(result.findings.length, 1);
    assert.strictEqual(result.findings[0].matched_pattern, 'jwt_alg_none');
    assert.strictEqual(result.findings[0].location, 'localStorage:rep');
});

test('store quirks are skipped per entry, and a throwing length skips the store', () => {
    // key() throws mid-iteration, two keys come back null/undefined,
    // getItem() throws on one key and returns null on another: each is
    // skipped, the rest scan.
    const quirky = {
        length: 7,
        key(i) {
            if (i === 1) throw new Error('quota exceeded');
            return ['a', 'b', null, undefined, 'e', 'f', 'g'][i];
        },
        getItem(k) {
            if (k === 'e') throw new Error('store mutated');
            return { a: 'AKIAIOSFODNN7EXAMPLE', f: 'y', g: null }[k];
        },
    };
    setWindow({ localStorage: quirky, sessionStorage: fakeStore({}) });
    const result = probe({ maxKeysPerStore: 256, patterns });
    assert.strictEqual(result.stats.localStorage, 2); // a and f only; g is null
    assert.deepStrictEqual(
        result.findings.map((f) => f.location),
        ['localStorage:a']
    );

    // A store whose length itself throws contributes nothing.
    setWindow({
        localStorage: {
            get length() {
                throw new Error('blocked');
            },
        },
        sessionStorage: fakeStore({}),
    });
    const blocked = probe({ maxKeysPerStore: 256, patterns });
    assert.strictEqual(blocked.stats.localStorage, 0);
    assert.strictEqual(blocked.truncated.localStorage, false);
    assert.deepStrictEqual(blocked.findings, []);
});

test('an invalid pattern is skipped with a warning, the probe continues', () => {
    const badPatterns = { ...patterns, keyPatterns: ['[bad(', ...patterns.keyPatterns] };
    const errors = [];
    const origError = console.error;
    console.error = (...args) => errors.push(args);
    try {
        setWindow({ localStorage: fakeStore({ creds: 'AKIAIOSFODNN7EXAMPLE' }), sessionStorage: fakeStore({}) });
        const result = probe({ maxKeysPerStore: 256, patterns: badPatterns });
        assert.deepStrictEqual(
            result.findings.map((f) => f.location),
            ['localStorage:creds']
        );
    } finally {
        console.error = origError;
    }
    assert.strictEqual(errors.length, 1);
    assert.match(String(errors[0][0]), /Skipping invalid pattern/);
});

test('an incomplete pattern config fails loudly', () => {
    setWindow({});
    assert.throws(() => probe({ maxKeysPerStore: 256, patterns: undefined }), /config is missing/);
});

console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
if (failed) process.exitCode = 1;
