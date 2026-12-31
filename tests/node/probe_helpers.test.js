// Unit tests for core/scanner/probe_helpers.js (run with: node tests/node/probe_helpers.test.js)
//
// The helpers are required as a plain CommonJS module here — the one
// consumer that loads them directly — while every browser probe gets the
// same body spliced in at its __PROBE_HELPERS__ marker (the contract in
// wess/core/scanner/probe_assets.py, mirrored by tests/node/load_asset.js).
// Testing the module directly pins each helper's behaviour contract: the
// byte caps, the fatal-UTF-8 gates, and the cancel-on-overflow streaming.
'use strict';

const assert = require('node:assert');
const path = require('node:path');
const { compilePattern, envelope, pushAt, readBlobSlice, readBodyExcerpt } = require(
    path.join(__dirname, '..', '..', 'wess', 'core', 'scanner', 'probe_helpers.js')
);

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
    // --- compilePattern -------------------------------------------------

    await test('a plain pattern compiles case-insensitively by default and keeps its source', () => {
        const compiled = compilePattern('api[_-]?key');
        assert.ok(compiled, 'expected a compiled pattern');
        assert.strictEqual(compiled.source, 'api[_-]?key');
        assert.ok(compiled.re.flags.includes('u'));
        assert.ok(compiled.re.flags.includes('i'), 'case-insensitive by default');
        assert.ok(compiled.re.test('api-key'));
        assert.ok(compiled.re.test('API-KEY'), 'patterns are case-insensitive by default');
    });

    await test('a legacy (?i) prefix is stripped and the source kept verbatim', () => {
        const compiled = compilePattern('(?i)PASSWORD');
        assert.ok(compiled, 'expected a compiled pattern');
        assert.strictEqual(compiled.source, '(?i)PASSWORD');
        assert.ok(compiled.re.flags.includes('i'));
        assert.ok(compiled.re.test('password'));
        assert.ok(compiled.re.test('PASSWORD'));
    });

    await test('a pattern JS cannot compile returns null, never throws', () => {
        assert.strictEqual(compilePattern('(unclosed'), null);
        assert.strictEqual(compilePattern('(?i)['), null);
    });

    // --- envelope -------------------------------------------------------

    await test('envelope is the exact { findings, stats, truncated } wire shape', () => {
        const findings = [{ a: 1 }];
        const stats = { localStorage: 2 };
        const env = envelope(findings, stats, true);
        assert.deepStrictEqual(env, { findings: findings, stats: stats, truncated: true });
        // The wire shape carries the arrays/objects by reference — no copy.
        assert.strictEqual(env.findings, findings);
        assert.strictEqual(env.stats, stats);
    });

    // --- pushAt ---------------------------------------------------------

    await test('pushAt stamps location and the storage source onto every finding', () => {
        const findings = [];
        const list = [{ source: 'js_walk', location: 'stale' }, { source: 'js_walk' }];
        pushAt(findings, list, 'localStorage:auth_token');
        assert.strictEqual(findings.length, 2);
        for (const f of findings) {
            assert.strictEqual(f.location, 'localStorage:auth_token');
            assert.strictEqual(f.source, 'storage');
        }
        // An empty matcher list attaches nothing.
        pushAt(findings, [], 'unused');
        assert.strictEqual(findings.length, 2);
    });

    // --- readBlobSlice --------------------------------------------------

    await test('readBlobSlice reads the blob as text', async () => {
        assert.strictEqual(await readBlobSlice(new Blob(['token-value']), 8192), 'token-value');
    });

    await test('readBlobSlice never buffers past the byte cap', async () => {
        const blob = new Blob(['A'.repeat(100) + 'SECRET']);
        assert.strictEqual(await readBlobSlice(blob, 10), 'A'.repeat(10));
    });

    await test('bytes that are not valid UTF-8 decode to null, not replacement text', async () => {
        const blob = new Blob([new Uint8Array([0x61, 0xff, 0x62])]);
        assert.strictEqual(await readBlobSlice(blob, 8192), null);
    });

    await test('a slice cut mid-character decodes to null', async () => {
        // 'Aé' as UTF-8: 0x41 0xC3 0xA9 — cutting at 2 bytes splits the é.
        const blob = new Blob([new Uint8Array([0x41, 0xc3, 0xa9])]);
        assert.strictEqual(await readBlobSlice(blob, 2), null);
        assert.strictEqual(await readBlobSlice(blob, 3), 'Aé');
    });

    await test('an unreadable (detached) blob returns null', async () => {
        const detached = {
            slice() {
                throw new Error('blob is detached');
            },
        };
        assert.strictEqual(await readBlobSlice(detached, 8192), null);
    });

    // --- readBodyExcerpt --------------------------------------------------

    // A real ReadableStream over fixed chunks; the underlying cancel is
    // tracked so the tests can pin that an over-cap body is cancelled,
    // never drained.
    function bodyOf(chunks) {
        const state = { cancelled: false };
        const stream = new ReadableStream({
            start(controller) {
                for (const chunk of chunks) controller.enqueue(chunk);
                controller.close();
            },
            cancel() {
                state.cancelled = true;
            },
        });
        return { body: stream, state };
    }

    const u8 = (s) => new Uint8Array(Buffer.from(s, 'utf8'));

    await test('a response without a body returns null', async () => {
        assert.strictEqual(await readBodyExcerpt({}, 8192), null);
        assert.strictEqual(await readBodyExcerpt({ body: null }, 8192), null);
    });

    await test('a body whose reader cannot be created returns null', async () => {
        const res = {
            body: {
                getReader() {
                    throw new Error('locked');
                },
            },
        };
        assert.strictEqual(await readBodyExcerpt(res, 8192), null);
    });

    await test('readBodyExcerpt stops at the cap and cancels the stream', async () => {
        const { body, state } = bodyOf([u8('AAAAAAAAAA'), u8('BBBBBBBBBB'), u8('CCCCCCCCCC')]);
        const text = await readBodyExcerpt({ body }, 12);
        assert.strictEqual(text, 'AAAAAAAAAABB');
        assert.strictEqual(state.cancelled, true, 'the over-cap body must be cancelled, not drained');
    });

    await test('an empty body decodes to empty text', async () => {
        const stream = new ReadableStream({
            start(controller) {
                controller.close();
            },
        });
        assert.strictEqual(await readBodyExcerpt({ body: stream }, 8192), '');
    });

    await test('a read that fails mid-stream returns null', async () => {
        let reads = 0;
        const res = {
            body: {
                getReader: () => ({
                    read: async () => {
                        reads += 1;
                        if (reads === 1) return { done: false, value: u8('ok') };
                        throw new Error('network failure');
                    },
                    cancel: async () => {},
                }),
            },
        };
        assert.strictEqual(await readBodyExcerpt(res, 8192), null);
    });

    await test('a failing cancel is swallowed: the excerpt still returns', async () => {
        const res = {
            body: {
                getReader: () => ({
                    read: async () => ({ done: true }),
                    cancel: async () => {
                        throw new Error('stream already errored');
                    },
                }),
            },
        };
        assert.strictEqual(await readBodyExcerpt(res, 8192), '');
    });

    await test('an excerpt cut mid-character decodes to null', async () => {
        // Chunk 1 ends mid-'é': the 2-byte excerpt 0x41 0xC3 is not UTF-8.
        const { body } = bodyOf([new Uint8Array([0x41, 0xc3]), new Uint8Array([0xa9, 0x42])]);
        assert.strictEqual(await readBodyExcerpt({ body }, 2), null);
    });

    await test('a binary body returns null, not replacement text', async () => {
        const { body } = bodyOf([new Uint8Array([0x61, 0xff, 0x62])]);
        assert.strictEqual(await readBodyExcerpt({ body }, 8192), null);
    });

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
