// Unit tests for core/scanner/opfs_probe.js (run with: node tests/node/opfs_probe.test.js)
'use strict';

const assert = require('node:assert');
const { loadProbe } = require('./load_asset');

// The probe asset is a single async arrow function: loadProbe evaluates it
// the way the Python runner hands it to frame.evaluate().
const probe = loadProbe('opfs_probe.js');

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
const AKIA = 'AKIAIOSFODNN7EXAMPLE';
// Derived, not a literal: the base64 form of an sk- secret trips the
// gitleaks entropy rule on its own.
const B64_SECRET = Buffer.from(DECODED_SECRET).toString('base64');
// 48 distinct alphanumerics: H ≈ 5.58, above the 4.0 + 1.5 strong margin.
const H48 = 'A1B2C3D4E5F6G7H8I9J0KLMNOPQRSTUVWXYZabcdefghijkl';
// JWT fixtures are built at runtime so no long high-entropy base64
// literal trips the gitleaks scan.
const b64url = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const JWT_ALG_NONE = b64url({ alg: 'none' }) + '.' + b64url({ sub: '1234567890' }) + '.';
const JWT_EXPIRED = b64url({ alg: 'HS256' }) + '.' + b64url({ exp: 1000000000, sub: 'user' }) + '.sig';
const JWT_SENSITIVE = b64url({ alg: 'HS256' }) + '.' + b64url({ api_key: 'v' }) + '.sig';

// Fake OPFS: the handles mirror the FileSystem API shape the probe uses —
// directory handles expose an async entries() iterator yielding [name,
// handle] pairs; file handles resolve getFile() with a Blob (the probe
// only uses slice/arrayBuffer, so a Blob stands in for the File the real
// API returns).
function fileHandle(data) {
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : new Uint8Array(data);
    return { kind: 'file', getFile: async () => new Blob([bytes]) };
}

function dirHandle(entries) {
    return {
        kind: 'directory',
        entries() {
            return (async function* () {
                for (const name of Object.keys(entries)) {
                    yield [name, entries[name]];
                }
            })();
        },
    };
}

const brokenFileHandle = {
    kind: 'file',
    getFile: async () => {
        throw new Error('handle lost');
    },
};

// Node's global navigator is getter-only, so the fake is installed with
// defineProperty (the native descriptor is configurable).
function setNavigator(value) {
    Object.defineProperty(globalThis, 'navigator', { value: value, configurable: true, writable: true });
}

function setOPFS(rootEntries) {
    setNavigator({ storage: { getDirectory: async () => dirHandle(rootEntries) } });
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
    await test('text file content: value tier at the opfs location', async () => {
        setOPFS({ 'notes.txt': fileHandle('api_key=' + AKIA + '\n') });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        const hit = result.findings.find((f) => f.location === 'opfs:notes.txt' && f.finding_type === 'secret_value');
        assert.ok(hit, 'expected the value tier to fire on the AKIA value in the file content');
        assert.strictEqual(hit.severity, 'high');
        assert.strictEqual(hit.source, 'storage');
        assert.strictEqual(result.stats.files, 1);
        assert.strictEqual(result.stats.directories, 0);
        assert.deepStrictEqual(result.truncated, {});
    });

    await test('nested directories: the walk joins the path into the location', async () => {
        setOPFS({
            config: dirHandle({ 'settings.json': fileHandle('{"token": "' + DECODED_SECRET + '"}') }),
        });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        const hit = result.findings.find(
            (f) => f.location === 'opfs:config/settings.json' && f.finding_type === 'secret_value'
        );
        assert.ok(hit, 'expected the value tier to fire on the sk- value in the nested file');
        assert.strictEqual(result.stats.files, 1);
        assert.strictEqual(result.stats.directories, 1);
    });

    await test('extension gate: binary-typed files are not read', async () => {
        // Pure AKIA text (valid UTF-8, no NUL) behind a binary extension:
        // the extension gate must keep it out of the read path entirely.
        setOPFS({ 'image.bin': fileHandle(AKIA) });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.strictEqual(result.findings.length, 0, 'a .bin file must never be matched');
        assert.strictEqual(result.stats.files, 1, 'the file entry is still counted as visited');
    });

    await test('extension-less files are skipped', async () => {
        setOPFS({ secrets: fileHandle(AKIA) });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.strictEqual(result.findings.length, 0, 'an extension-less file is not text-ish by extension');
    });

    await test('NUL sniff: binary behind a text extension is not matched', async () => {
        setOPFS({ 'fake.txt': fileHandle(new TextEncoder().encode(AKIA + '\x00\x00')) });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.strictEqual(result.findings.length, 0, 'the NUL byte must reject the file');
    });

    await test('invalid UTF-8 is not matched', async () => {
        // 0xff/0xfe are never valid UTF-8; no NUL byte, so the sniff lets
        // the excerpt through to the fatal decode.
        setOPFS({ 'broken.txt': fileHandle([0x41, 0x41, 0xff, 0xfe, 0x42]) });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.strictEqual(result.findings.length, 0, 'invalid UTF-8 must not be matched');
    });

    await test('over-cap file: the excerpt under the cap is matched', async () => {
        // 140 bytes with the secret inside the first 50: the slice excerpt
        // is what gets matched.
        setOPFS({ 'big.txt': fileHandle('y'.repeat(20) + AKIA + 'z'.repeat(100)) });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 50, patterns });
        const hit = result.findings.find((f) => f.location === 'opfs:big.txt');
        assert.ok(hit, 'expected the in-cap excerpt to be matched');
    });

    await test('over-cap file: content past the cap is not matched', async () => {
        setOPFS({ 'far.txt': fileHandle('y'.repeat(100) + AKIA) });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 50, patterns });
        assert.strictEqual(result.findings.length, 0, 'content past the byte cap must not be matched');
    });

    await test('excerpt cut mid-character is not matched', async () => {
        // Six 2-byte characters sliced at 5 bytes cuts the third one in
        // half: the fatal decode rejects the excerpt.
        setOPFS({ 'cut.txt': fileHandle('é'.repeat(6)) });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 5, patterns });
        assert.strictEqual(result.findings.length, 0, 'a cut mid-character must not be matched');
    });

    await test('entry cap: over-budget trees are truncated, not silently dropped', async () => {
        const many = {};
        for (let i = 0; i < 300; i++) many['f' + i + '.txt'] = fileHandle('clean prose number ' + i);
        setOPFS(many);
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.strictEqual(result.stats.files, 256);
        assert.strictEqual(result.truncated.entries, true);
    });

    await test('depth cap: directories at maxDepth are not entered', async () => {
        setOPFS({
            d1: dirHandle({
                d2: dirHandle({
                    d3: dirHandle({ 'secret.txt': fileHandle('api_key=' + AKIA) }),
                }),
            }),
        });
        const result = await probe({ maxEntries: 256, maxDepth: 2, maxFileBytes: 8192, patterns });
        assert.strictEqual(result.findings.length, 0, 'd3 sits at depth 2 and must not be entered');
        assert.strictEqual(result.stats.files, 0);
        assert.strictEqual(result.truncated.depth, true);
    });

    await test('missing storage API contributes nothing', async () => {
        setNavigator({});
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.deepStrictEqual(result.findings, []);
    });

    await test('getDirectory that throws is skipped, not fatal', async () => {
        setNavigator({
            storage: {
                getDirectory: async () => {
                    throw new Error('denied');
                },
            },
        });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.deepStrictEqual(result.findings, []);
    });

    await test('broken file handle is skipped, siblings still scanned', async () => {
        setOPFS({
            'bad.txt': brokenFileHandle,
            'good.txt': fileHandle('api_key=' + AKIA),
        });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        const hit = result.findings.find((f) => f.location === 'opfs:good.txt');
        assert.ok(hit, 'the sibling file must still be scanned');
    });

    await test('file names are never matched: clean content under a credential-shaped name stays silent', async () => {
        // The surface is scoped to file content: a credential-shaped file
        // name with clean prose must not fire the key tier, and prose must
        // not trip the opaque entropy tier under the empty key.
        setOPFS({ 'password.txt': fileHandle('Just prose about nothing in particular.') });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.strictEqual(result.findings.length, 0);
    });

    await test('encoded and structured content is matched in decoded views', async () => {
        const many = {};
        for (let i = 0; i < 64; i++) many['k' + i] = 'safe value ' + i;
        many.last = B64_SECRET; // 65th leaf: beyond the cap, never collected
        setOPFS({
            'pct.txt': fileHandle('%41' + AKIA),
            'badpct.txt': fileHandle('%ZZ'), // malformed escape: no decoded view
            'b64.txt': fileHandle(B64_SECRET),
            'json.txt': fileHandle('{"note":"' + AKIA + '","n":42}'),
            'quoted.txt': fileHandle('"' + AKIA + '"'),
            'arr.txt': fileHandle('["' + AKIA + '"]'),
            'broken.txt': fileHandle('{"broken":'), // invalid JSON: no views
            'capped.txt': fileHandle(JSON.stringify(many)),
            'tiny.txt': fileHandle('AKIA'), // under entropyMinLength: H = 0
        });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        const byLocation = {};
        for (const f of result.findings) {
            assert.strictEqual(f.finding_type, 'secret_value');
            byLocation[f.location] = (byLocation[f.location] || 0) + 1;
        }
        // b64.txt fires twice: the value tier on the decoded secret and the
        // opaque entropy tier on the raw blob.
        assert.deepStrictEqual(byLocation, {
            'opfs:pct.txt': 1,
            'opfs:b64.txt': 2,
            'opfs:json.txt': 1,
            'opfs:quoted.txt': 1,
            'opfs:arr.txt': 1,
        });
        assert.ok(result.findings.some((f) => f.matched_pattern === 'entropy_opaque'));
    });

    await test('base64 views decoding to control characters are dropped', async () => {
        // SOH and DEL are control characters; tab, CR and LF are the
        // tolerated exceptions and decode to harmless short views.
        setOPFS({
            'soh.txt': fileHandle('QQFC'),
            'del.txt': fileHandle('QX8='),
            'tab.txt': fileHandle('QQlC'),
            'cr.txt': fileHandle('QQ1C'),
            'lf.txt': fileHandle('QQpC'),
        });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.deepStrictEqual(result.findings, []);
    });

    await test('high-entropy content fires the opaque tier at ceiling confidence', async () => {
        // H ≈ 5.58 clears the 4.0 + 1.5 strong margin: the opaque tier
        // lands on the ceiling bucket of its confidence pair.
        setOPFS({ 'h48.txt': fileHandle(H48) });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.findings[0].location, 'opfs:h48.txt');
        assert.strictEqual(result.findings[0].matched_pattern, 'entropy_opaque');
        assert.strictEqual(result.findings[0].confidence, 0.6);
        assert.strictEqual(result.findings[0].severity, 'medium');
    });

    await test('placeholder patterns demote content instead of firing the value tier', async () => {
        const withPlaceholders = { ...patterns, placeholderPatterns: ['AKIAIOSFODNN7EXAMPLE'] };
        setOPFS({ 'ph.txt': fileHandle(AKIA) });
        const demoted = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns: withPlaceholders });
        assert.strictEqual(demoted.findings.length, 1);
        assert.strictEqual(demoted.findings[0].finding_type, 'secret_placeholder');
        assert.strictEqual(demoted.findings[0].severity, 'info');
        assert.strictEqual(demoted.findings[0].confidence, 0.3);

        // A placeholder-demoted raw value still entropy-scans its decoded
        // views: the entropy shortcut must recompute on the decoded view.
        const pctPlaceholder = { ...patterns, placeholderPatterns: ['^%41'] };
        setOPFS({ 'pctph.txt': fileHandle('%41' + DECODED_SECRET) });
        const decoded = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns: pctPlaceholder });
        assert.deepStrictEqual(
            decoded.findings.map((f) => [f.finding_type, f.matched_pattern]),
            [
                ['secret_placeholder', '^%41'],
                ['secret_value', 'sk-[A-Za-z0-9]{32,}'],
                ['secret_value', 'entropy_opaque'],
            ]
        );
    });

    await test('decoded JWTs fire alg=none, expiry and sensitive-claim signals', async () => {
        setOPFS({
            'jwt-none.txt': fileHandle(JWT_ALG_NONE),
            'jwt-exp.txt': fileHandle(JWT_EXPIRED),
            'jwt-claim.txt': fileHandle(JWT_SENSITIVE),
        });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        const byLocation = Object.fromEntries(result.findings.map((f) => [f.location, f]));
        assert.strictEqual(result.findings.length, 3);
        assert.strictEqual(byLocation['opfs:jwt-none.txt'].matched_pattern, 'jwt_alg_none');
        assert.strictEqual(byLocation['opfs:jwt-none.txt'].severity, 'high');
        assert.strictEqual(byLocation['opfs:jwt-none.txt'].confidence, 0.9);
        assert.strictEqual(byLocation['opfs:jwt-exp.txt'].matched_pattern, 'jwt_expired');
        assert.strictEqual(byLocation['opfs:jwt-exp.txt'].severity, 'medium');
        assert.strictEqual(byLocation['opfs:jwt-exp.txt'].confidence, 0.7);
        assert.strictEqual(byLocation['opfs:jwt-claim.txt'].matched_pattern, 'jwt_sensitive_claims');
        assert.strictEqual(byLocation['opfs:jwt-claim.txt'].severity, 'medium');
    });

    await test('malformed and signal-less JWTs are skipped; exclusions win first', async () => {
        const raw = (text) => Buffer.from(text).toString('base64url');
        const hdr = b64url({ alg: 'HS256' });
        setOPFS({
            // Header is not valid UTF-8 once decoded.
            'badbin.txt': fileHandle('abcdefgh.' + b64url({ sub: 'user' }) + '.sig'),
            // Header decodes to text that is not JSON.
            'badjson.txt': fileHandle(
                Buffer.from('not json').toString('base64url') + '.' + b64url({ sub: 'user' }) + '.sig'
            ),
            'noalg.txt': fileHandle(b64url({ typ: 'JWT' }) + '.' + b64url({ sub: 'user' }) + '.sig'),
            'quiet.txt': fileHandle(b64url({ alg: 'HS256' }) + '.' + b64url({ sub: 'user' }) + '.sig'),
            // The header parses, but is not an object.
            'hdrnull.txt': fileHandle(raw('   null   ') + '.' + hdr + '.sig'),
            'paystr.txt': fileHandle(hdr + '.' + raw('"string"') + '.sig'),
            // 33 occurrences: deduped to one finding, then the cap breaks.
            'rep.txt': fileHandle(Array(33).fill(JWT_ALG_NONE).join(' ')),
            // Exclusions win before any analysis, in both passes.
            'excl.txt': fileHandle('placeholder ' + JWT_ALG_NONE),
        });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.findings[0].location, 'opfs:rep.txt');
        assert.strictEqual(result.findings[0].matched_pattern, 'jwt_alg_none');
    });

    await test('a failed slice read is skipped, siblings still scanned', async () => {
        const brokenRead = {
            kind: 'file',
            getFile: async () => ({
                slice: () => ({
                    arrayBuffer: async () => {
                        throw new Error('read failed');
                    },
                }),
            }),
        };
        setOPFS({ 'broken-read.txt': brokenRead, 'good.txt': fileHandle('api_key=' + AKIA) });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        const hit = result.findings.find((f) => f.location === 'opfs:good.txt');
        assert.ok(hit, 'the sibling file must still be scanned');
        assert.strictEqual(result.stats.files, 2); // both entries are visited
    });

    await test('a directory that throws mid-walk keeps the entries it yielded', async () => {
        setNavigator({
            storage: {
                getDirectory: async () => ({
                    kind: 'directory',
                    entries() {
                        return (async function* () {
                            yield ['a.txt', fileHandle('api_key=' + AKIA)];
                            throw new Error('engine edge');
                        })();
                    },
                }),
            },
        });
        const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        const hit = result.findings.find((f) => f.location === 'opfs:a.txt');
        assert.ok(hit, 'the entry yielded before the throw must be scanned');
        assert.strictEqual(result.stats.files, 1);
    });

    await test('a nested budget exhaustion stops the parent walk', async () => {
        // Budget 2: the nested dir spends both units (f1 scanned, f2 trips
        // the cap), so the parent must break before reaching after.txt.
        setOPFS({
            sub: dirHandle({ 'f1.txt': fileHandle('api_key=' + AKIA + '\n'), 'f2.txt': fileHandle('clean') }),
            'after.txt': fileHandle('api_key=' + AKIA + '\n'),
        });
        const result = await probe({ maxEntries: 2, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.strictEqual(result.stats.files, 1);
        assert.strictEqual(result.stats.directories, 1);
        assert.strictEqual(result.truncated.entries, true);
        assert.deepStrictEqual(
            result.findings.map((f) => f.location),
            ['opfs:sub/f1.txt']
        );
    });

    await test('a navigator without a usable storage API contributes nothing', async () => {
        setNavigator(undefined);
        const noNav = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.deepStrictEqual(noNav.findings, []);

        setNavigator({ storage: { getDirectory: 'not a function' } });
        const notFn = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns });
        assert.deepStrictEqual(notFn.findings, []);
        assert.strictEqual(notFn.stats.files, 0);
    });

    await test('an invalid pattern is skipped with a warning, the probe continues', async () => {
        const badPatterns = { ...patterns, keyPatterns: ['[bad(', ...patterns.keyPatterns] };
        const errors = [];
        const origError = console.error;
        console.error = (...args) => errors.push(args);
        try {
            setOPFS({ 'good.txt': fileHandle('api_key=' + AKIA + '\n') });
            const result = await probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns: badPatterns });
            assert.deepStrictEqual(
                result.findings.map((f) => f.location),
                ['opfs:good.txt']
            );
        } finally {
            console.error = origError;
        }
        assert.strictEqual(errors.length, 1);
        assert.match(String(errors[0][0]), /Skipping invalid pattern/);
    });

    await test('an incomplete pattern config fails loudly', async () => {
        setOPFS({});
        await assert.rejects(
            probe({ maxEntries: 256, maxDepth: 4, maxFileBytes: 8192, patterns: undefined }),
            /config is missing/
        );
    });

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
