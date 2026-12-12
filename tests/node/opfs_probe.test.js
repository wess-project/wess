// Unit tests for core/scanner/opfs_probe.js (run with: node tests/node/opfs_probe.test.js)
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
    .readFileSync(path.join(scannerDir, 'opfs_probe.js'), 'utf8')
    .replace('__MATCHER_BODY__', matcherSrc)
    .trim()
    // The asset is a bare arrow function, not a CommonJS module: prettier
    // keeps module-style files in expression-statement form, so drop the
    // statement-terminating semicolon before wrapping it as an expression.
    .replace(/;$/, '');
// The probe asset is a single async arrow function: evaluate it the way the
// Python runner hands it to frame.evaluate().
const probe = eval(`(${probeSrc})
//# sourceURL=${path.join(scannerDir, 'opfs_probe.js')}`);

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
const AKIA = 'AKIAIOSFODNN7EXAMPLE';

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

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
