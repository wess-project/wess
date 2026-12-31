// Unit tests for core/scanner/cache_probe.js (run with: node tests/node/cache_probe.test.js)
'use strict';

const assert = require('node:assert');
const { loadProbe } = require('./load_asset');

// The probe asset is a single async arrow function: loadProbe evaluates it
// the way the Python runner hands it to frame.evaluate().
const rawProbe = loadProbe('cache_probe.js');
// Mirrors the shipped finding_scoring entries this probe stamps from.
const scoring = {
    vuln_path: { severity: 'medium', confidence: 0.7 },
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
// 48 chars, mixed case + digits + symbols: well over the 4.0 threshold.
const HIGH_ENTROPY = 'x9K2mPqR7vL4nB8cD3fG6hJ1sT5wY0zAeQ1rS8tU4vW7xY2z';
// 48 distinct alphanumerics: Shannon H ≈ 5.585, past threshold + strong
// margin (4.0 + 1.5), so the opaque tier reports its ceiling confidence.
const H48 = 'A1B2C3D4E5F6G7H8I9J0KLMNOPQRSTUVWXYZabcdefghijkl';
// JWT fixtures mirror the indexeddb/sw suites': base64url segments.
const b64url = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const b64raw = (text) => Buffer.from(text).toString('base64url');
const JWT_ALG_NONE = b64url({ alg: 'none' }) + '.' + b64url({ sub: '1234567890' }) + '.';
const JWT_EXPIRED = b64url({ alg: 'HS256' }) + '.' + b64url({ exp: 1000000000, sub: 'user' }) + '.sig';
const JWT_SENSITIVE = b64url({ alg: 'HS256' }) + '.' + b64url({ api_key: 'v' }) + '.sig';

// A query-parameter value must survive URL parsing: the parser
// percent-decodes once, so the fixture carries the encoded form.
function queryUrl(path, name, value) {
    return ORIGIN + path + '?' + name + '=' + encodeURIComponent(value);
}

// A response stand-in with controllable headers and body, for the failure
// modes a real Response cannot express (bodyless, broken streams).
function fakeRes(opts) {
    const o = opts || {};
    return {
        headers: {
            forEach: o.forEach || (() => {}),
            get: (name) => (name === 'content-type' ? o.contentType || null : null),
            getSetCookie: o.getSetCookie,
        },
        body: o.body === undefined ? null : o.body,
    };
}

// Fake CacheStorage: keys() lists the caches, open() resolves with a fake
// cache whose keys() lists the entry requests and match() looks one up by
// URL. Entries are { url, response }; the response is a real Node Response
// (undici), so headers.getSetCookie(), headers.forEach and the body stream
// behave as the probe expects.
function setCaches(buckets) {
    globalThis.caches = {
        keys: async () => Object.keys(buckets),
        open: async (name) => {
            const entries = buckets[name] || [];
            return {
                keys: async () => entries.map((e) => new Request(e.url)),
                match: async (request) => {
                    const hit = entries.find((e) => e.url === request.url);
                    return hit ? hit.response : undefined;
                },
            };
        },
    };
}

function entry(url, response) {
    return { url: url, response: response };
}

const ORIGIN = 'https://app.example';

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
    await test('query parameter: key tier + value tier, value never in a location', async () => {
        setCaches({
            'wess-fixture': [
                entry(ORIGIN + '/api/data?api_key=AKIAIOSFODNN7EXAMPLE', new Response('{"theme": "dark"}')),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        const base = 'cache:wess-fixture/https://app.example/api/data';
        const keyHit = result.findings.find((f) => f.location === base + '?api_key' && f.finding_type === 'secret_key');
        assert.ok(keyHit, 'expected the key tier to fire on the api_key parameter name');
        assert.strictEqual(keyHit.severity, 'medium');
        assert.strictEqual(keyHit.source, 'storage');
        const valueHit = result.findings.find(
            (f) => f.location === base + '?api_key' && f.finding_type === 'secret_value'
        );
        assert.ok(valueHit, 'expected the value tier to fire on the AKIA value');
        assert.strictEqual(valueHit.severity, 'high');
        // Query values are exactly where presigned tokens hide: a location
        // must never carry '=' or a value.
        for (const f of result.findings) {
            assert.ok(!f.location.includes('='), 'location must not contain a query separator: ' + f.location);
            assert.ok(!f.location.includes('AKIA'), 'location must not contain a query value: ' + f.location);
        }
    });

    await test('high-entropy value under a credential-shaped parameter: entropy tier', async () => {
        setCaches({ 'wess-fixture': [entry(ORIGIN + '/dl?token=' + HIGH_ENTROPY, new Response('clean'))] });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        const hit = result.findings.find(
            (f) => f.location === 'cache:wess-fixture/https://app.example/dl?token' && f.matched_pattern === 'entropy'
        );
        assert.ok(hit, 'expected the entropy tier to fire under the token parameter');
        assert.strictEqual(hit.severity, 'high');
        assert.strictEqual(hit.confidence, 0.6);
    });

    await test('credential header: key tier + entropy at the header location', async () => {
        setCaches({
            'wess-fixture': [
                entry(
                    ORIGIN + '/session',
                    new Response('ok', { headers: { Authorization: 'Bearer ' + HIGH_ENTROPY } })
                ),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        const base = 'cache:wess-fixture/https://app.example/session/response-headers/';
        const keyHit = result.findings.find(
            (f) => f.location === base + 'authorization' && f.finding_type === 'secret_key'
        );
        assert.ok(keyHit, 'expected the key tier to fire on the Authorization header name');
        const entHit = result.findings.find(
            (f) => f.location === base + 'authorization' && f.matched_pattern === 'entropy'
        );
        assert.ok(entHit, 'expected the entropy tier under the credential header name');
        assert.strictEqual(entHit.severity, 'high');
    });

    await test('Set-Cookie header: leading name=value pair matched at the cookie location', async () => {
        setCaches({
            'wess-fixture': [
                entry(
                    ORIGIN + '/login',
                    new Response('ok', {
                        headers: { 'Set-Cookie': 'session=' + DECODED_SECRET + '; Path=/; HttpOnly' },
                    })
                ),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        const hit = result.findings.find(
            (f) => f.location === 'cache:wess-fixture/https://app.example/login/set-cookie/session'
        );
        assert.ok(hit, 'expected the cookie pair to be matched');
        assert.strictEqual(hit.finding_type, 'secret_value');
        assert.strictEqual(hit.severity, 'high');
    });

    await test('text body under the cap is matched at /body', async () => {
        setCaches({
            'wess-fixture': [
                entry(
                    ORIGIN + '/data.json',
                    new Response('{"token": "' + DECODED_SECRET + '"}', {
                        headers: { 'Content-Type': 'application/json' },
                    })
                ),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        const hit = result.findings.find((f) => f.location === 'cache:wess-fixture/https://app.example/data.json/body');
        assert.ok(hit, 'expected the body excerpt to be matched');
        assert.strictEqual(hit.severity, 'high');
    });

    await test('body beyond the cap is not read past the cap', async () => {
        setCaches({
            'wess-fixture': [
                entry(
                    ORIGIN + '/big.json',
                    new Response('A'.repeat(200) + DECODED_SECRET, {
                        headers: { 'Content-Type': 'application/json' },
                    })
                ),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 50,
            suspiciousPaths: [],
            patterns,
        });
        assert.deepStrictEqual(
            result.findings.filter((f) => f.location === 'cache:wess-fixture/https://app.example/big.json/body'),
            []
        );
    });

    await test('binary Content-Type is not read', async () => {
        setCaches({
            'wess-fixture': [
                entry(ORIGIN + '/img.png', new Response(DECODED_SECRET, { headers: { 'Content-Type': 'image/png' } })),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        assert.deepStrictEqual(
            result.findings.filter((f) => f.location === 'cache:wess-fixture/https://app.example/img.png/body'),
            []
        );
    });

    await test('compressed body is not read', async () => {
        setCaches({
            'wess-fixture': [
                entry(
                    ORIGIN + '/z.json',
                    new Response(DECODED_SECRET, {
                        headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' },
                    })
                ),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        assert.deepStrictEqual(
            result.findings.filter((f) => f.location === 'cache:wess-fixture/https://app.example/z.json/body'),
            []
        );
    });

    await test('suspicious cached path: vuln_path finding, first pattern wins', async () => {
        setCaches({ 'wess-fixture': [entry(ORIGIN + '/wp-admin/config', new Response('admin'))] });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: ['/wp-admin', '/admin'],
            patterns,
        });
        const hit = result.findings.find((f) => f.finding_type === 'vuln_path');
        assert.ok(hit, 'expected a vuln_path finding for the suspicious cached URL');
        assert.strictEqual(hit.location, 'cache:wess-fixture/https://app.example/wp-admin/config');
        assert.strictEqual(hit.severity, 'medium');
        assert.strictEqual(hit.confidence, 0.7);
        assert.strictEqual(hit.matched_pattern, '/wp-admin');
        const vulnPaths = result.findings.filter((f) => f.finding_type === 'vuln_path');
        assert.strictEqual(vulnPaths.length, 1, 'one vuln_path finding per entry, first pattern wins');
    });

    await test('a plain path pattern matches case variants by default', async () => {
        setCaches({ 'wess-fixture': [entry(ORIGIN + '/phpMyAdmin/index.php', new Response('x'))] });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: ['/phpmyadmin'],
            patterns,
        });
        const hit = result.findings.find((f) => f.finding_type === 'vuln_path');
        assert.ok(hit, 'expected the camelCase path to match the lowercase pattern');
        assert.strictEqual(hit.matched_pattern, '/phpmyadmin');
    });

    await test('JS-invalid suspicious pattern is skipped, not fatal', async () => {
        setCaches({ 'wess-fixture': [entry(ORIGIN + '/wp-admin', new Response('x'))] });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: ['[invalid(', '/wp-admin'],
            patterns,
        });
        assert.ok(
            result.findings.some((f) => f.finding_type === 'vuln_path'),
            'the valid pattern must still fire'
        );
    });

    await test('missing caches global contributes nothing', async () => {
        delete globalThis.caches;
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        assert.deepStrictEqual(result.findings, []);
        assert.deepStrictEqual(result.stats, {});
        assert.deepStrictEqual(result.truncated, {});
    });

    await test('cache over the entry cap is truncated, not silently dropped', async () => {
        const entries = [];
        for (let i = 0; i < 300; i++) {
            entries.push(entry(ORIGIN + '/e' + i + '?v=' + HIGH_ENTROPY, new Response('clean')));
        }
        setCaches({ big: entries });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        assert.strictEqual(result.truncated['big'], true);
        assert.strictEqual(result.stats['big'], 256);
    });

    await test('matchAll is never called (keys-first enumeration)', async () => {
        let matchAllCalled = false;
        setCaches({ 'wess-fixture': [entry(ORIGIN + '/x', new Response('clean'))] });
        globalThis.caches.matchAll = () => {
            matchAllCalled = true;
            throw new Error('matchAll must not be called');
        };
        await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
        assert.strictEqual(matchAllCalled, false, 'the probe must enumerate keys, never blind-match');
    });

    await test('broken entry: match() throwing still yields the URL findings', async () => {
        const entries = [entry(ORIGIN + '/api?api_key=AKIAIOSFODNN7EXAMPLE', new Response('x'))];
        globalThis.caches = {
            keys: async () => ['wess-fixture'],
            open: async () => ({
                keys: async () => entries.map((e) => new Request(e.url)),
                match: async () => {
                    throw new Error('broken entry');
                },
            }),
        };
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        assert.ok(
            result.findings.some(
                (f) =>
                    f.location === 'cache:wess-fixture/https://app.example/api?api_key' &&
                    f.finding_type === 'secret_key'
            ),
            'the query-parameter findings must survive the broken match'
        );
    });

    await test('stats counts entries per cache', async () => {
        setCaches({
            one: [entry(ORIGIN + '/a', new Response('clean')), entry(ORIGIN + '/b', new Response('clean'))],
            two: [entry(ORIGIN + '/c', new Response('clean'))],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        assert.strictEqual(result.stats['one'], 2);
        assert.strictEqual(result.stats['two'], 1);
        assert.deepStrictEqual(result.truncated, {});
    });

    await test('missing pattern config fails loudly', async () => {
        await assert.rejects(
            () => probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns: undefined }),
            /config is missing/
        );
    });

    await test('invalid matcher pattern is skipped with a warning', async () => {
        const origErr = console.error;
        const errs = [];
        console.error = (...args) => errs.push(args.join(' '));
        let result;
        try {
            setCaches({
                'wess-fixture': [entry(queryUrl('/api', 'api_key', 'AKIAIOSFODNN7EXAMPLE'), new Response('x'))],
            });
            result = await probe({
                maxEntriesPerCache: 256,
                maxBodyBytes: 8192,
                suspiciousPaths: [],
                patterns: { ...patterns, valuePatterns: ['[bad(', ...patterns.valuePatterns] },
            });
        } finally {
            console.error = origErr;
        }
        assert.strictEqual(errs.length, 1, 'one warning for the one invalid pattern');
        assert.ok(errs[0].includes('Skipping invalid pattern'), 'the warning names the pattern');
        assert.ok(
            result.findings.some((f) => f.finding_type === 'secret_value' && f.matched_pattern.includes('AKIA')),
            'the valid patterns still match'
        );
    });

    await test('a non-array suspiciousPaths list contributes no path check', async () => {
        setCaches({ 'wess-fixture': [entry(ORIGIN + '/wp-admin/config', new Response('x'))] });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: undefined,
            patterns,
        });
        assert.strictEqual(result.findings.filter((f) => f.finding_type === 'vuln_path').length, 0);
    });

    await test('a (?i) suspicious pattern compiles case-insensitively', async () => {
        setCaches({ 'wess-fixture': [entry(ORIGIN + '/WP-ADMIN/config', new Response('x'))] });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: ['(?i)/wp-admin'],
            patterns,
        });
        const hit = result.findings.find((f) => f.finding_type === 'vuln_path');
        assert.ok(hit, 'expected the case-insensitive pattern to match');
        assert.strictEqual(hit.matched_pattern, '(?i)/wp-admin');
    });

    await test('opaque entropy tier under a non-credential parameter', async () => {
        // H48 is token-shaped and past the strong margin: the opaque tier
        // fires at its ceiling confidence under a plain parameter name.
        setCaches({ 'wess-fixture': [entry(queryUrl('/dl', 'data', H48), new Response('clean'))] });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        const hit = result.findings.find((f) => f.location === 'cache:wess-fixture/https://app.example/dl?data');
        assert.ok(hit, 'expected the opaque entropy finding');
        assert.strictEqual(hit.matched_pattern, 'entropy_opaque');
        assert.strictEqual(hit.severity, 'medium');
        assert.strictEqual(hit.confidence, 0.6);
    });

    await test('percent-encoded query values decode; malformed escapes fall back to raw', async () => {
        // '%41' decodes to 'A'; the secret rides along in the decoded view.
        // '%ZZ' invalidates percent-decoding; the raw view still matches.
        setCaches({
            'wess-fixture': [
                entry(ORIGIN + '/p?a=' + encodeURIComponent('%41' + DECODED_SECRET), new Response('x')),
                entry(ORIGIN + '/p?b=' + encodeURIComponent('%ZZ' + DECODED_SECRET), new Response('x')),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        const base = 'cache:wess-fixture/https://app.example/p';
        for (const suffix of ['a', 'b']) {
            // The decoded secret is also token-shaped and high-entropy, so
            // the opaque tier rides along; the assertion targets the value
            // tier on the secret itself.
            const hits = result.findings.filter(
                (f) =>
                    f.location === base + '?' + suffix &&
                    f.finding_type === 'secret_value' &&
                    f.matched_pattern.includes('sk-')
            );
            assert.strictEqual(hits.length, 1, 'one value-tier hit for ' + suffix);
        }
    });

    await test('the view expansion is capped at MAX_VIEWS', async () => {
        // A percent-escape chain one link deeper than the view cap: the
        // secret only becomes reachable past the cap.  It is base64-encoded
        // so the mid-chain views (which carry the encoded form) cannot fire
        // the raw tier; the control parameter proves the store is walked.
        const secretB64 = Buffer.from(DECODED_SECRET).toString('base64');
        const chain = '%25'.repeat(12) + '41' + secretB64;
        setCaches({
            'wess-fixture': [
                entry(ORIGIN + '/v?c=' + encodeURIComponent(chain), new Response('x')),
                entry(ORIGIN + '/v?k=' + encodeURIComponent(secretB64), new Response('x')),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        const base = 'cache:wess-fixture/https://app.example/v';
        assert.strictEqual(
            result.findings.filter((f) => f.location === base + '?c').length,
            0,
            'the past-cap chain contributes nothing'
        );
        assert.strictEqual(
            result.findings.filter((f) => f.location === base + '?k' && f.matched_pattern.includes('sk-')).length,
            1,
            'the control parameter proves the entry was walked'
        );
    });

    await test('JSON bodies contribute their string leaves', async () => {
        // The leaf secrets are base64-encoded: the raw body text carries no
        // literal secret, so a finding can only come from a collected leaf.
        const secretB64 = Buffer.from(DECODED_SECRET).toString('base64');
        setCaches({
            'wess-fixture': [
                entry(
                    ORIGIN + '/j1',
                    new Response(JSON.stringify({ a: secretB64 }), {
                        headers: { 'Content-Type': 'application/json' },
                    })
                ),
                entry(
                    ORIGIN + '/j2',
                    new Response(JSON.stringify(['filler', secretB64]), {
                        headers: { 'Content-Type': 'application/json' },
                    })
                ),
                entry(
                    ORIGIN + '/j3',
                    new Response('"' + secretB64 + '"', { headers: { 'Content-Type': 'application/json' } })
                ),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        for (const p of ['j1', 'j2', 'j3']) {
            // The decoded leaf is also token-shaped and high-entropy (the
            // opaque tier rides along); target the value tier on the secret.
            const hits = result.findings.filter(
                (f) =>
                    f.location === 'cache:wess-fixture/https://app.example/' + p + '/body' &&
                    f.matched_pattern.includes('sk-')
            );
            assert.strictEqual(hits.length, 1, 'the leaf of ' + p + ' fires the value tier');
        }
    });

    await test('invalid JSON bodies are skipped; leaf cap and depth bound drop inner secrets', async () => {
        const secretB64 = Buffer.from(DECODED_SECRET).toString('base64');
        const leaves65 = {};
        for (let i = 0; i < 65; i++) leaves65['k' + i] = 'filler value ' + i;
        leaves65.k64 = secretB64; // the 65th leaf — past MAX_JSON_LEAVES
        const deep = { a: { b: { c: { d: { e: secretB64 } } } } }; // e sits at depth 4
        setCaches({
            'wess-fixture': [
                entry(ORIGIN + '/x1', new Response('{"bad', { headers: { 'Content-Type': 'application/json' } })),
                entry(
                    ORIGIN + '/x2',
                    new Response(JSON.stringify(leaves65), { headers: { 'Content-Type': 'application/json' } })
                ),
                entry(
                    ORIGIN + '/x3',
                    new Response(JSON.stringify(deep), { headers: { 'Content-Type': 'application/json' } })
                ),
                entry(
                    ORIGIN + '/x4',
                    new Response(JSON.stringify({ a: { b: { c: secretB64 } } }), {
                        headers: { 'Content-Type': 'application/json' },
                    })
                ),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        const bodyHits = result.findings.filter(
            (f) => f.location.endsWith('/body') && f.matched_pattern.includes('sk-')
        );
        assert.strictEqual(bodyHits.length, 1, 'only the depth-3 control leaf fires');
        assert.strictEqual(bodyHits[0].location, 'cache:wess-fixture/https://app.example/x4/body');
    });

    await test('a base64 body decodes to its secret; binary junk decodes to nothing', async () => {
        // Clean: base64 of `x = "<secret>"` — textual after decode, the
        // value tier fires on the secret leaf.
        setCaches({
            'wess-fixture': [
                entry(
                    ORIGIN + '/b1',
                    new Response(Buffer.from('x = "' + DECODED_SECRET + '"').toString('base64'), {
                        headers: { 'Content-Type': 'text/plain' },
                    })
                ),
                // Junk: valid base64 of control characters — the textual
                // check rejects the decode, and the raw b64 stays quiet.
                entry(
                    ORIGIN + '/b2',
                    new Response(
                        Buffer.concat(Array.from({ length: 12 }, () => Buffer.from([0x01, 0x7f]))).toString('base64'),
                        {
                            headers: { 'Content-Type': 'text/plain' },
                        }
                    )
                ),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        const b1 = result.findings.filter(
            (f) => f.location === 'cache:wess-fixture/https://app.example/b1/body' && f.matched_pattern.includes('sk-')
        );
        assert.strictEqual(b1.length, 1, 'the decoded body carries the secret');
        const b2 = result.findings.filter((f) => f.location === 'cache:wess-fixture/https://app.example/b2/body');
        assert.deepStrictEqual(b2, [], 'the binary junk body contributes nothing');
    });

    await test('exclusion suppresses the matcher and the JWT pass alike', async () => {
        // The cookie value carries the exclusion word AND a JWT: without the
        // exclusion both passes would fire (value tier + token analysis).
        setCaches({
            'wess-fixture': [
                entry(
                    ORIGIN + '/e',
                    new Response('x', {
                        headers: { 'Set-Cookie': 'session=placeholder ' + JWT_ALG_NONE + ' ' + 'AKIAIOSFODNN7EXAMPLE' },
                    })
                ),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        assert.deepStrictEqual(result.findings, []);
    });

    await test('placeholder pattern demotes the value finding', async () => {
        setCaches({
            'wess-fixture': [
                entry(ORIGIN + '/ph?k=' + encodeURIComponent('REDACTED-' + DECODED_SECRET), new Response('x')),
            ],
        });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns: { ...patterns, placeholderPatterns: ['REDACTED'] },
        });
        const ph = result.findings.find((f) => f.finding_type === 'secret_placeholder');
        assert.ok(ph, 'expected the placeholder finding');
        assert.strictEqual(ph.severity, 'info');
        assert.strictEqual(ph.location, 'cache:wess-fixture/https://app.example/ph?k');
        assert.strictEqual(
            result.findings.filter((f) => f.finding_type === 'secret_value').length,
            0,
            'the demoted view never feeds the value tier'
        );
    });

    await test('JWT query values: alg=none, expired, sensitive claims', async () => {
        const cases = [
            ['/jwt1', JWT_ALG_NONE, 'jwt_alg_none', 'high', 0.9],
            ['/jwt2', JWT_EXPIRED, 'jwt_expired', 'medium', 0.7],
            ['/jwt3', JWT_SENSITIVE, 'jwt_sensitive_claims', 'medium', 0.7],
        ];
        for (const [path, token, pattern, severity, confidence] of cases) {
            globalThis.caches = {
                keys: async () => ['wess-fixture'],
                open: async () => ({
                    keys: async () => [new Request(queryUrl(path, 't', token))],
                    match: async () => new Response('x'),
                }),
            };
            const result = await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
            const hit = result.findings.find(
                (f) => f.location === 'cache:wess-fixture/https://app.example' + path + '?t'
            );
            assert.ok(hit, 'expected the ' + pattern + ' finding');
            assert.strictEqual(hit.finding_type, 'token_analysis');
            assert.strictEqual(hit.matched_pattern, pattern);
            assert.strictEqual(hit.severity, severity);
            assert.strictEqual(hit.confidence, confidence);
        }
    });

    await test('malformed JWT query values are skipped', async () => {
        const script = [
            // Header is not valid UTF-8 once decoded.
            'abcdefgh.' + b64url({ sub: 'user' }) + '.sig',
            // Header decodes to text that is not JSON.
            b64raw('not json') + '.' + b64url({ sub: 'user' }) + '.sig',
            // Header parses to null.
            b64raw('   null   ') + '.' + b64url({ sub: 'user' }) + '.sig',
            // Payload parses to a string.
            b64url({ alg: 'HS256' }) + '.' + b64raw('"string"') + '.sig',
            // Payload is not valid UTF-8 once decoded.
            b64url({ alg: 'HS256' }) + '.abcdefgh.sig',
            // Header carries no alg claim.
            b64url({ typ: 'JWT' }) + '.' + b64url({ sub: 'user' }) + '.sig',
            // A valid, signed, signal-less token.
            b64url({ alg: 'HS256' }) + '.' + b64url({ sub: 'user' }) + '.sig',
        ].join(' ');
        setCaches({ 'wess-fixture': [entry(queryUrl('/jwtbad', 't', script), new Response('x'))] });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        assert.deepStrictEqual(result.findings, []);
    });

    await test('repeated JWTs are deduped and the scan cap breaks', async () => {
        // 33 occurrences: the first yields the finding, the rest hit the
        // dedup set, and the 33rd trips the MAX_JWT_CANDIDATES break.
        const rep = Array(33).fill(JWT_ALG_NONE).join(' ');
        setCaches({ 'wess-fixture': [entry(queryUrl('/jwtrep', 't', rep), new Response('x'))] });
        const result = await probe({
            maxEntriesPerCache: 256,
            maxBodyBytes: 8192,
            suspiciousPaths: [],
            patterns,
        });
        const hits = result.findings.filter((f) => f.finding_type === 'token_analysis');
        assert.strictEqual(hits.length, 1, 'one finding for 33 identical tokens');
        assert.strictEqual(hits[0].matched_pattern, 'jwt_alg_none');
    });

    await test('unmatchable entries contribute nothing: cache miss and invalid URL', async () => {
        // A listed entry whose match() finds nothing.
        globalThis.caches = {
            keys: async () => ['wess-fixture'],
            open: async () => ({
                keys: async () => [new Request(ORIGIN + '/miss')],
                match: async () => undefined,
            }),
        };
        let result = await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
        assert.deepStrictEqual(result.findings, []);
        assert.strictEqual(result.stats['wess-fixture'], 1);
        // A key whose url is not a URL at all.
        globalThis.caches = {
            keys: async () => ['wess-fixture'],
            open: async () => ({
                keys: async () => [{ url: 'not a url' }],
                match: async () => new Response('x'),
            }),
        };
        result = await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
        assert.deepStrictEqual(result.findings, [], 'the invalid URL contributes nothing');
        assert.strictEqual(result.stats['wess-fixture'], 1);
    });

    await test('a throwing header pass is survivable: URL findings stand', async () => {
        globalThis.caches = {
            keys: async () => ['wess-fixture'],
            open: async () => ({
                keys: async () => [new Request(queryUrl('/h', 'api_key', 'AKIAIOSFODNN7EXAMPLE'))],
                match: async () =>
                    fakeRes({
                        forEach: () => {
                            throw new Error('headers broke');
                        },
                    }),
            }),
        };
        const result = await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
        assert.ok(
            result.findings.some(
                (f) =>
                    f.location === 'cache:wess-fixture/https://app.example/h?api_key' && f.finding_type === 'secret_key'
            ),
            'the query findings survive the broken header pass'
        );
        assert.strictEqual(result.findings.filter((f) => f.location.includes('/response-headers/')).length, 0);
    });

    await test('headers without getSetCookie contribute the forEach pass only', async () => {
        globalThis.caches = {
            keys: async () => ['wess-fixture'],
            open: async () => ({
                keys: async () => [new Request(ORIGIN + '/nogsc')],
                match: async () =>
                    fakeRes({
                        forEach: (cb) => cb('Bearer ' + HIGH_ENTROPY, 'authorization'),
                    }),
            }),
        };
        const result = await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
        const keyHit = result.findings.find(
            (f) => f.location === 'cache:wess-fixture/https://app.example/nogsc/response-headers/authorization'
        );
        assert.ok(keyHit, 'expected the header pass to run without getSetCookie');
        assert.strictEqual(keyHit.finding_type, 'secret_key');
    });

    await test('Set-Cookie values without a valid pair are skipped', async () => {
        globalThis.caches = {
            keys: async () => ['wess-fixture'],
            open: async () => ({
                keys: async () => [new Request(ORIGIN + '/ck')],
                match: async () =>
                    fakeRes({
                        getSetCookie: () => ['novalue', '=bad', 'session=' + DECODED_SECRET],
                    }),
            }),
        };
        const result = await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
        // The pair's secret also rides the opaque tier; target the value
        // tier and the well-formed pair's location.
        const hits = result.findings.filter((f) => f.matched_pattern.includes('sk-'));
        assert.strictEqual(hits.length, 1, 'only the well-formed pair fires');
        assert.strictEqual(hits[0].location, 'cache:wess-fixture/https://app.example/ck/set-cookie/session');
    });

    await test('caches.keys() failure degrades to empty', async () => {
        globalThis.caches = {
            keys: async () => {
                throw new Error('blocked');
            },
        };
        const result = await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
        assert.deepStrictEqual(result, { findings: [], stats: {}, truncated: {} });
    });

    await test('a falsy cache name is skipped', async () => {
        setCaches({ ok: [entry(ORIGIN + '/a', new Response('clean'))] });
        const inner = globalThis.caches.open;
        globalThis.caches = { keys: async () => ['', 'ok'], open: inner };
        const result = await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
        assert.strictEqual(result.stats['ok'], 1);
        assert.strictEqual(result.stats[''], undefined, 'the empty name never opens');
    });

    await test('open and cache.keys() failures skip the cache', async () => {
        // open() throws for the first cache; the second is walked.
        setCaches({ ok: [entry(ORIGIN + '/a', new Response('clean'))] });
        const inner = globalThis.caches.open;
        globalThis.caches = {
            keys: async () => ['bad', 'ok'],
            open: async (name) => (name === 'bad' ? Promise.reject(new Error('gone')) : inner(name)),
        };
        let result = await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
        assert.strictEqual(result.stats['ok'], 1);
        assert.strictEqual(result.stats['bad'], undefined, 'the broken cache contributes no stats');
        // cache.keys() throws: the cache is skipped entirely.
        globalThis.caches = {
            keys: async () => ['bad'],
            open: async () => ({
                keys: async () => {
                    throw new Error('broken');
                },
            }),
        };
        result = await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
        assert.deepStrictEqual(result.stats, {});
    });

    await test('unreadable bodies are skipped, never fatal', async () => {
        // Four body failure modes a real Response cannot express: no body,
        // getReader throwing, read throwing mid-stream, and cancel throwing
        // after a clean read.  All contribute nothing.
        const brokenReader = {
            getReader: () => {
                throw new Error('no reader');
            },
        };
        const breakingStream = {
            getReader: () => ({
                read: async () => {
                    throw new Error('stream broke');
                },
                cancel: async () => {},
            }),
        };
        const cancellingStream = {
            getReader: () => ({
                read: async () => ({ done: true }),
                cancel: async () => {
                    throw new Error('cancel failed');
                },
            }),
        };
        const bodies = [null, brokenReader, breakingStream, cancellingStream];
        globalThis.caches = {
            keys: async () => ['c'],
            open: async () => ({
                keys: async () => ['a', 'b', 'c', 'd'].map((n) => new Request(ORIGIN + '/' + n)),
                match: async (request) => {
                    const n = request.url.slice(-1);
                    return fakeRes({ contentType: 'text/plain', body: bodies['abcd'.indexOf(n)] });
                },
            }),
        };
        const result = await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
        assert.deepStrictEqual(result.findings, []);
        assert.strictEqual(result.stats['c'], 4);
    });

    await test('a binary body under a text Content-Type is not reportable', async () => {
        // The gate passes (text/plain), but the excerpt is not valid UTF-8:
        // the fatal decode returns null and the body is never matched.
        setCaches({
            'wess-fixture': [
                entry(
                    ORIGIN + '/bin',
                    new Response(new Uint8Array([0xff, 0xfe, 0xfd]), {
                        headers: { 'Content-Type': 'text/plain' },
                    })
                ),
            ],
        });
        const result = await probe({ maxEntriesPerCache: 256, maxBodyBytes: 8192, suspiciousPaths: [], patterns });
        assert.deepStrictEqual(
            result.findings.filter((f) => f.location === 'cache:wess-fixture/https://app.example/bin/body'),
            []
        );
        assert.strictEqual(result.stats['wess-fixture'], 1);
    });

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
