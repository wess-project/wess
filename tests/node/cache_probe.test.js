// Unit tests for core/scanner/cache_probe.js (run with: node tests/node/cache_probe.test.js)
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
    .readFileSync(path.join(scannerDir, 'cache_probe.js'), 'utf8')
    .replace('__MATCHER_BODY__', matcherSrc)
    .trim()
    // The asset is a bare arrow function, not a CommonJS module: prettier
    // keeps module-style files in expression-statement form, so drop the
    // statement-terminating semicolon before wrapping it as an expression.
    .replace(/;$/, '');
// The probe asset is a single async arrow function: evaluate it the way the
// Python runner hands it to frame.evaluate().
const probe = eval(`(${probeSrc})
//# sourceURL=${path.join(scannerDir, 'cache_probe.js')}`);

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

const DECODED_SECRET = 'sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz'; // gitleaks:allow
// 42 chars, mixed case + digits + symbols: well over the 4.0 threshold.
const HIGH_ENTROPY = 'x9K2mPqR7vL4nB8cD3fG6hJ1sT5wY0zAeQ1rS8tU4vW7xY2z';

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

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
