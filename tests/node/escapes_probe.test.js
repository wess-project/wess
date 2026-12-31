// Unit tests for core/scanner/escapes_init.js + escapes_probe.js
// (run with: node tests/node/escapes_probe.test.js)
//
// The instrumentation is evaluated against a fake page environment
// (fake navigator / BroadcastChannel / window / location); the probe
// reads the recordings the fakes accumulate.  The matcher is spliced
// into the probe through the shared loader (tests/node/load_asset.js, the
// JS twin of the Python splice contract), so the tests run the shipped
// source without a browser.
'use strict';

const assert = require('node:assert');
const { evalScript, loadProbe, loadSource } = require('./load_asset');

const rawProbe = loadProbe('escapes_probe.js');
// Mirrors the shipped finding_scoring entries this probe stamps from.
const scoring = {
    beacon_exposure: { severity: 'medium', confidence: 0.9 },
    cross_tab_leak: { severity: 'medium', confidence: 0.9 },
    wildcard_postmessage: { severity: 'medium', confidence: 0.9 },
};
const probe = (opts) => rawProbe({ scoring, ...opts });
const initSrc = loadSource('escapes_init.js')
    // build_escapes_init_script() substitutes the engine recording caps into
    // the asset's placeholder tokens; the tests pin the shipped values so the
    // instrumentation runs under the same bounds the browser would get.  Each
    // replacement is padded to the token's width so the evaluated source keeps
    // the file's byte offsets — coverage attribution stays exact.
    .replace(/__MAX_ESCAPE_RECORDS__/g, '64'.padEnd('__MAX_ESCAPE_RECORDS__'.length))
    .replace(/__MAX_ESCAPE_TEXT__/g, '4096'.padEnd('__MAX_ESCAPE_TEXT__'.length))
    .replace(/__MAX_ESCAPE_FORM_ENTRIES__/g, '32'.padEnd('__MAX_ESCAPE_FORM_ENTRIES__'.length));

// Canary values, same shapes as the Python integration fixture.
const AKIA = 'AKIAIOSFODNN7EXAMPLE';
const SK = 'sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz';
const GHP = 'ghp_aB3dE5gH7iJ9kL1mN4pQ6rS8tU0vW2xY4z6B'; // gitleaks:allow
// 48 distinct alphanumerics: Shannon H ≈ 5.585, past threshold + strong
// margin (4.0 + 1.5), so the gated entropy tier reports its ceiling.
const H48 = 'A1B2C3D4E5F6G7H8I9J0KLMNOPQRSTUVWXYZabcdefghijkl';
// JWT fixtures mirror the other probe suites': base64url segments.
const b64url = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const b64raw = (text) => Buffer.from(text).toString('base64url');
const JWT_ALG_NONE = b64url({ alg: 'none' }) + '.' + b64url({ sub: '1234567890' }) + '.';
const JWT_EXPIRED = b64url({ alg: 'HS256' }) + '.' + b64url({ exp: 1000000000, sub: 'user' }) + '.sig';
const JWT_SENSITIVE = b64url({ alg: 'HS256' }) + '.' + b64url({ api_key: 'v' }) + '.sig';
// The AKIA key base64-encoded: raw recordings carry no literal secret, so
// a finding can only come from a collected/decoded view.
const AKIA_B64 = Buffer.from(AKIA).toString('base64');

const patterns = {
    keyPatterns: ['(?i)(password|passwd|pwd|api[_-]?key|secret|token|auth)'],
    valuePatterns: ['(?i)(AKIA[0-9A-Z]{16})', '(?i)(sk-[A-Za-z0-9]{32,})', '(?i)(ghp_[A-Za-z0-9]{36})'],
    placeholderPatterns: [],
    exclusions: [],
    entropyThreshold: 4.0,
    entropyMinLength: 16,
    entropyStrongMargin: 1.5,
    gatedConfidence: [0.6, 0.8],
    opaqueConfidence: [0.4, 0.6],
    previewLimit: 20,
};

const ORIGIN = 'https://app.example';

let beaconCalls;
let channelCalls;
let windowCalls;
let listenerCalls;

// The fake page environment: every escape API is a spy that records the
// call and (for BroadcastChannel) forwards to the "page-side" sink.
function installGlobals() {
    beaconCalls = [];
    channelCalls = [];
    windowCalls = [];
    listenerCalls = [];
    globalThis.location = { href: ORIGIN + '/page' };
    globalThis.window = {
        postMessage: (msg, target) => windowCalls.push([msg, target]),
        addEventListener: (type) => listenerCalls.push(type),
    };
    // Node >= 21 ships a read-only navigator global; redefine it.
    Object.defineProperty(globalThis, 'navigator', {
        value: {
            sendBeacon: (url, data) => {
                beaconCalls.push([url, data]);
                return true;
            },
        },
        configurable: true,
        writable: true,
    });
    globalThis.BroadcastChannel = class BroadcastChannel {
        constructor(name) {
            this.name = name;
        }
        postMessage(msg) {
            channelCalls.push(msg);
        }
    };
}

// Install the globals, run the instrumentation, and return the recording
// the page's own escape calls now accumulate into.
function runInit() {
    installGlobals();
    evalScript(initSrc, 'escapes_init.js');
    return globalThis.window.__wessEscapes;
}

const passed = { value: 0 };
const failed = { value: 0 };
async function test(name, fn) {
    try {
        await fn();
        passed.value++;
        console.log(`ok - ${name}`);
    } catch (e) {
        failed.value++;
        console.error(`not ok - ${name}: ${e.message}`);
    }
}

async function main() {
    await test('beacon query parameters and payload are matched', async () => {
        runInit();
        navigator.sendBeacon('/collect?api_key=' + AKIA);
        navigator.sendBeacon('/telemetry', SK);
        // The page's own beacons still went out, unchanged.
        assert.deepStrictEqual(beaconCalls, [
            ['/collect?api_key=' + AKIA, undefined],
            ['/telemetry', SK],
        ]);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const query = result.findings.filter((f) => f.location === 'beacon:' + ORIGIN + '/collect?api_key');
        // Key tier (api_key) + value tier (AKIA shape), both as the escape type.
        assert.strictEqual(query.length, 2);
        assert.ok(query.every((f) => f.finding_type === 'beacon_exposure'));
        assert.ok(query.some((f) => f.severity === 'medium'));
        assert.ok(query.some((f) => f.severity === 'high' && f.value_preview === AKIA));
        const payload = result.findings.filter((f) => f.location === 'beacon:' + ORIGIN + '/telemetry/payload');
        // Value tier (sk- shape) + opaque tier (token-shaped, high entropy)
        // — the matcher's two tiers on one value, both the escape type;
        // Python-side dedup folds same-type-same-preview groups.
        assert.ok(payload.some((f) => f.severity === 'high' && f.value_preview === SK.slice(0, 20)));
        assert.ok(payload.every((f) => f.finding_type === 'beacon_exposure'));
        assert.strictEqual(result.stats.beacons, 2);
    });

    await test('base64-encoded beacon parameter decodes to the secret', async () => {
        runInit();
        // The beacon carries the AKIA key base64-encoded: the matcher's
        // base64 view decodes it (the textual check passes), and the value
        // tier fires on the decoded leaf.
        navigator.sendBeacon('/collect?blob=' + Buffer.from(AKIA, 'utf8').toString('base64'));
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const hits = result.findings.filter((f) => f.location === 'beacon:' + ORIGIN + '/collect?blob');
        assert.ok(
            hits.some((f) => f.severity === 'high' && f.value_preview === AKIA),
            'expected the value tier to fire on the decoded AKIA leaf'
        );
        assert.ok(hits.every((f) => f.finding_type === 'beacon_exposure'));
    });

    await test('base64 beacon parameter of binary junk yields no finding', async () => {
        runInit();
        // Repeated 0x01/0x7f bytes: the base64 view decodes to valid UTF-8
        // control characters, the textual check rejects it, and the raw
        // value stays below the entropy threshold — nothing is reported.
        const junk = Buffer.concat(Array.from({ length: 12 }, () => Buffer.from([0x01, 0x7f]))).toString('base64');
        navigator.sendBeacon('/collect?blob=' + junk);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const hits = result.findings.filter((f) => f.location === 'beacon:' + ORIGIN + '/collect?blob');
        assert.deepStrictEqual(hits, [], 'binary junk must not produce findings');
    });

    await test('placeholder findings keep their type through the escape rewrite', async () => {
        runInit();
        // The shipped AWS example key under placeholder rules: the key
        // tier rewrites to the escape type, the demoted placeholder keeps
        // secret_placeholder — the semantics outrank the channel it rode.
        navigator.sendBeacon('/collect?api_key=' + AKIA);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns: { ...patterns, placeholderPatterns: ['^AKIAIOSFODNN7EXAMPLE$'] },
        });
        const query = result.findings.filter((f) => f.location === 'beacon:' + ORIGIN + '/collect?api_key');
        assert.strictEqual(query.length, 2);
        const placeholder = query.find((f) => f.finding_type === 'secret_placeholder');
        assert.ok(placeholder, 'expected the demoted placeholder finding');
        assert.strictEqual(placeholder.severity, 'info');
        assert.strictEqual(placeholder.confidence, 0.3);
        assert.ok(query.some((f) => f.finding_type === 'beacon_exposure' && f.severity === 'medium'));
    });

    await test('FormData form entries match as key/value records', async () => {
        runInit();
        const fd = new FormData();
        fd.append('api_key', AKIA);
        fd.append('note', 'hello');
        navigator.sendBeacon('/form', fd);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const field = result.findings.filter((f) => f.location === 'beacon:' + ORIGIN + '/form/payload/api_key');
        assert.ok(field.some((f) => f.finding_type === 'beacon_exposure' && f.severity === 'high'));
        // The inert field records nothing.
        assert.ok(!result.findings.some((f) => f.location.endsWith('/payload/note')));
    });

    await test('URLSearchParams payload is recorded as text', async () => {
        runInit();
        navigator.sendBeacon('/q', new URLSearchParams({ api_key: AKIA }));
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const hit = result.findings.find((f) => f.location === 'beacon:' + ORIGIN + '/q/payload');
        assert.ok(hit);
        assert.strictEqual(hit.finding_type, 'beacon_exposure');
        // The preview is the recorded text — the serialized pair, capped —
        // not the extracted token (the matcher previews the view it matched in).
        assert.strictEqual(hit.value_preview, ('api_key=' + AKIA).slice(0, 20));
    });

    await test('Blob payload is read as a slice under the cap', async () => {
        runInit();
        navigator.sendBeacon('/blob', new Blob([SK]));
        const full = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const hit = full.findings.find(
            (f) => f.location === 'beacon:' + ORIGIN + '/blob/payload' && f.finding_type === 'beacon_exposure'
        );
        assert.ok(hit);
        assert.strictEqual(hit.value_preview, SK.slice(0, 20));
        // Under the byte cap the slice is too short to match.
        const capped = await probe({
            maxBlobBytes: 4,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        assert.ok(!capped.findings.some((f) => f.location === 'beacon:' + ORIGIN + '/blob/payload'));
    });

    await test('broadcast messages and storage listeners are reported', async () => {
        runInit();
        const channel = new BroadcastChannel('session-sync');
        channel.postMessage({ access_token: GHP });
        window.addEventListener('storage', () => {});
        window.addEventListener('click', () => {}); // not counted
        // The page's own broadcast still went out, unchanged.
        assert.deepStrictEqual(channelCalls, [{ access_token: GHP }]);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: false,
            scanCrossTab: true,
            scanPostMessage: false,
            patterns,
        });
        const obs = result.findings.find((f) => f.matched_pattern === 'channel');
        assert.ok(obs);
        assert.strictEqual(obs.finding_type, 'cross_tab_leak');
        assert.strictEqual(obs.location, 'broadcast:session-sync');
        assert.ok(obs.detail.includes('1 message(s)'));
        // The high tier is the value match on the message's token; its
        // preview is the recorded message text (the stringified object),
        // truncated at the cap.
        const match = result.findings.find((f) => f.finding_type === 'cross_tab_leak' && f.severity === 'high');
        assert.ok(match);
        assert.ok(match.matched_pattern.includes('ghp_'));
        assert.strictEqual(match.value_preview.length, patterns.previewLimit);
        const listener = result.findings.find((f) => f.matched_pattern === 'storage_listener');
        assert.ok(listener);
        assert.strictEqual(listener.location, 'storage-event:listener');
        assert.strictEqual(result.stats.channels, 1);
        assert.strictEqual(result.stats.messages, 1);
        assert.strictEqual(result.stats.storageListeners, 1);
    });

    await test('wildcard postMessages are recorded and matched; targeted ones are not', async () => {
        runInit();
        window.postMessage(SK, '*');
        window.postMessage('ping', '*');
        window.postMessage('secret-ish', 'https://other.example'); // targeted: not recorded
        // All three went through — recording never swallows a call.
        assert.strictEqual(windowCalls.length, 3);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: false,
            scanCrossTab: false,
            scanPostMessage: true,
            patterns,
        });
        const obs = result.findings.find((f) => f.matched_pattern === 'wildcard');
        assert.ok(obs);
        assert.ok(obs.detail.includes('2 message(s)'));
        assert.ok(!obs.detail.includes('at least'));
        const match = result.findings.find(
            (f) => f.finding_type === 'wildcard_postmessage' && f.value_preview === SK.slice(0, 20)
        );
        assert.ok(match);
        assert.strictEqual(match.location, 'postmessage:*');
        assert.strictEqual(result.stats.postMessages, 2);
    });

    await test('deselected surfaces contribute nothing', async () => {
        runInit();
        navigator.sendBeacon('/collect?api_key=' + AKIA);
        new BroadcastChannel('session-sync').postMessage({ token: SK });
        window.postMessage(SK, '*');
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: false,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        assert.deepStrictEqual(result.findings, []);
        assert.deepStrictEqual(result.stats, {});
    });

    await test('over-cap recording is truncated, never silently dropped', async () => {
        runInit();
        for (let i = 0; i < 70; i++) navigator.sendBeacon('/collect?api_key=' + AKIA);
        const rec = globalThis.window.__wessEscapes;
        assert.strictEqual(rec.beacons.length, 64);
        assert.strictEqual(rec.truncated.beacons, true);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        assert.strictEqual(result.truncated.beacons, true);
        assert.strictEqual(result.stats.beacons, 64);
    });

    await test('FormData over the entry cap is flagged', async () => {
        runInit();
        const fd = new FormData();
        for (let i = 0; i < 35; i++) fd.append('field_' + i, 'value_' + i);
        navigator.sendBeacon('/form', fd);
        const rec = globalThis.window.__wessEscapes;
        assert.strictEqual(rec.beacons[0].entries.length, 32);
        assert.strictEqual(rec.truncated.formEntries, true);
    });

    await test('without the instrumentation the probe contributes nothing', async () => {
        installGlobals(); // no eval(initSrc): the APIs stay unpatched
        navigator.sendBeacon('/collect?api_key=' + AKIA);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: true,
            scanPostMessage: true,
            patterns,
        });
        assert.deepStrictEqual(result.findings, []);
    });

    await test("the wrappers preserve the page's own calls", async () => {
        const rec = runInit();
        navigator.sendBeacon('/a', 'data');
        assert.strictEqual(beaconCalls.length, 1);
        assert.strictEqual(beaconCalls[0][0], '/a');
        // Re-running the instrumentation is a no-op: the guard sees the
        // recording and the APIs are not wrapped twice.
        evalScript(initSrc, 'escapes_init.js');
        assert.strictEqual(globalThis.window.__wessEscapes, rec);
        navigator.sendBeacon('/b', 'data');
        assert.strictEqual(beaconCalls.length, 2);
    });

    await test('broadcast messages are recorded as bounded text: strings, symbols, cycles, hostile objects', async () => {
        runInit();
        const channel = new BroadcastChannel('session-sync');
        // Strings are recorded as-is.
        channel.postMessage('plain string');
        // JSON.stringify yields undefined for symbols: the String() fallback
        // records what the wire would carry.
        channel.postMessage(Symbol('tok'));
        // JSON.stringify throws on the cycle: the fallback String() gives
        // '[object Object]' — the same text the wire would carry.
        const circular = { note: 'x' };
        circular.self = circular;
        channel.postMessage(circular);
        // String() throws too (cycle + hostile toString): the record falls
        // back to empty text rather than breaking the instrumentation.
        const unstringifiable = {
            toString() {
                throw new Error('nope');
            },
        };
        unstringifiable.self = unstringifiable;
        channel.postMessage(unstringifiable);
        const rec = globalThis.window.__wessEscapes;
        assert.strictEqual(rec.channels.length, 4);
        assert.strictEqual(rec.channels[0].text, 'plain string');
        assert.strictEqual(rec.channels[1].text, 'Symbol(tok)');
        assert.strictEqual(rec.channels[2].text, '[object Object]');
        assert.strictEqual(rec.channels[3].text, '');
        // The page's own broadcasts still went out, unchanged.
        assert.strictEqual(channelCalls.length, 4);
    });

    await test('form values that are not strings are recorded as null', async () => {
        runInit();
        const fd = new FormData();
        // An engine whose entries yield a non-string value: it is recorded
        // as null rather than coerced text.
        fd.entries = function* () {
            yield ['api_key', AKIA];
            yield ['count', 42];
        };
        navigator.sendBeacon('/form', fd);
        const rec = globalThis.window.__wessEscapes;
        assert.deepStrictEqual(rec.beacons[0].entries, [
            ['api_key', AKIA],
            ['count', null],
        ]);
    });

    await test('a missing or non-function API is left alone, never fatal', async () => {
        // No navigator global at all: the sendBeacon patch has no target.
        installGlobals();
        Object.defineProperty(globalThis, 'navigator', {
            value: undefined,
            configurable: true,
            writable: true,
        });
        evalScript(initSrc, 'escapes_init.js');
        assert.ok(globalThis.window.__wessEscapes, 'the recording exists');
        // The rest of the instrumentation still runs.
        globalThis.window.postMessage('still here', '*');
        assert.strictEqual(globalThis.window.__wessEscapes.postMessages.length, 1);

        // navigator exists but sendBeacon is not a function: that patch is
        // skipped, the others still apply.
        installGlobals();
        globalThis.navigator.sendBeacon = 'not-a-function';
        evalScript(initSrc, 'escapes_init.js');
        globalThis.window.postMessage('still here', '*');
        assert.strictEqual(globalThis.window.__wessEscapes.postMessages.length, 1);
        assert.strictEqual(beaconCalls.length, 0);
    });

    await test('a broadcast on a nameless channel records the empty name', async () => {
        runInit();
        // A channel-like object without a name: the record falls back to ''.
        const nameless = Object.create(BroadcastChannel.prototype);
        BroadcastChannel.prototype.postMessage.call(nameless, 'hello');
        const rec = globalThis.window.__wessEscapes;
        assert.strictEqual(rec.channels.length, 1);
        assert.strictEqual(rec.channels[0].name, '');
        assert.strictEqual(rec.channels[0].text, 'hello');
        assert.strictEqual(channelCalls.length, 1);
    });

    await test('ArrayBuffer, typed-array, and plain-object beacon payloads are described', async () => {
        runInit();
        navigator.sendBeacon('/ab', new TextEncoder().encode(SK).buffer);
        navigator.sendBeacon('/ta', new Uint8Array(Buffer.from(SK, 'utf8')));
        navigator.sendBeacon('/obj', { note: 'hello' });
        const unstringifiable = {
            toString() {
                throw new Error('nope');
            },
        };
        navigator.sendBeacon('/evil', unstringifiable);
        const rec = globalThis.window.__wessEscapes;
        // Binary-ish payload types are decoded to text under the cap; the
        // plain object records its String() conversion; the hostile one '' .
        assert.strictEqual(rec.beacons[0].text, SK);
        assert.strictEqual(rec.beacons[1].text, SK);
        assert.strictEqual(rec.beacons[2].text, '[object Object]');
        assert.strictEqual(rec.beacons[3].text, '');
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const abHit = result.findings.find(
            (f) => f.location === 'beacon:' + ORIGIN + '/ab/payload' && f.severity === 'high'
        );
        assert.ok(abHit, 'the ArrayBuffer payload text must be matched');
        const taHit = result.findings.find(
            (f) => f.location === 'beacon:' + ORIGIN + '/ta/payload' && f.severity === 'high'
        );
        assert.ok(taHit, 'the typed-array payload text must be matched');
        assert.ok(!result.findings.some((f) => f.location === 'beacon:' + ORIGIN + '/obj/payload'));
        assert.ok(!result.findings.some((f) => f.location === 'beacon:' + ORIGIN + '/evil/payload'));
    });

    await test('a throwing recording hook never breaks the page call', async () => {
        runInit();
        // The hook stringifies the URL before recording: a hostile toString
        // throws inside the hook, and the wrapper must still run the call.
        const evilUrl = {
            toString() {
                throw new Error('boom');
            },
        };
        navigator.sendBeacon(evilUrl, 'data');
        assert.strictEqual(beaconCalls.length, 1);
        assert.strictEqual(beaconCalls[0][0], evilUrl);
        assert.strictEqual(globalThis.window.__wessEscapes.beacons.length, 0);
    });

    await test('an API on a non-configurable target stays unpatched', async () => {
        installGlobals();
        // Lock sendBeacon down before the instrumentation runs: patching a
        // non-configurable property throws, and the API must stay as-is.
        Object.defineProperty(globalThis.navigator, 'sendBeacon', {
            value: (url, data) => {
                beaconCalls.push([url, data]);
                return true;
            },
            configurable: false,
            writable: false,
        });
        evalScript(initSrc, 'escapes_init.js');
        navigator.sendBeacon('/collect?api_key=' + AKIA);
        const rec = globalThis.window.__wessEscapes;
        assert.ok(rec, 'the recording exists even when a patch fails');
        assert.strictEqual(rec.beacons.length, 0);
        assert.strictEqual(beaconCalls.length, 1);
    });

    await test('cross-tab recording over the cap is truncated, never silently dropped', async () => {
        runInit();
        const channel = new BroadcastChannel('session-sync');
        for (let i = 0; i < 70; i++) channel.postMessage({ i: i });
        const rec = globalThis.window.__wessEscapes;
        assert.strictEqual(rec.channels.length, 64);
        assert.strictEqual(rec.truncated.channels, true);
    });

    await test('postMessage recording over the cap is truncated, never silently dropped', async () => {
        runInit();
        for (let i = 0; i < 70; i++) window.postMessage('msg-' + i, '*');
        const rec = globalThis.window.__wessEscapes;
        assert.strictEqual(rec.postMessages.length, 64);
        assert.strictEqual(rec.truncated.postMessages, true);
    });

    await test('missing pattern config fails loudly', async () => {
        await assert.rejects(
            () =>
                probe({
                    maxBlobBytes: 8192,
                    scanBeacon: true,
                    scanCrossTab: false,
                    scanPostMessage: false,
                    patterns: undefined,
                }),
            /config is missing/
        );
    });

    await test('invalid matcher pattern is skipped with a warning', async () => {
        const origErr = console.error;
        const errs = [];
        console.error = (...args) => errs.push(args.join(' '));
        let result;
        try {
            runInit();
            navigator.sendBeacon('/collect?api_key=' + AKIA);
            result = await probe({
                maxBlobBytes: 8192,
                scanBeacon: true,
                scanCrossTab: false,
                scanPostMessage: false,
                patterns: { ...patterns, valuePatterns: ['[bad(', ...patterns.valuePatterns] },
            });
        } finally {
            console.error = origErr;
        }
        assert.strictEqual(errs.length, 1, 'one warning for the one invalid pattern');
        assert.ok(errs[0].includes('Skipping invalid pattern'), 'the warning names the pattern');
        assert.ok(
            result.findings.some((f) => f.finding_type === 'beacon_exposure' && f.severity === 'high'),
            'the valid patterns still match'
        );
    });

    await test('gated entropy tier under a credential-shaped parameter', async () => {
        runInit();
        // H48 under api_key: the key tier fires on the name, and the
        // high-entropy value under it reports the gated ceiling (0.8).
        navigator.sendBeacon('/g?api_key=' + H48);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const hits = result.findings.filter((f) => f.location === 'beacon:' + ORIGIN + '/g?api_key');
        const keyHit = hits.find((f) => f.finding_type === 'beacon_exposure' && f.severity === 'medium');
        assert.ok(keyHit, 'expected the key tier on the parameter name');
        const entHit = hits.find((f) => f.matched_pattern === 'entropy');
        assert.ok(entHit, 'expected the gated entropy tier');
        assert.strictEqual(entHit.severity, 'high');
        assert.strictEqual(entHit.confidence, 0.8);
    });

    await test('percent-encoded beacon parameters decode; malformed escapes fall back to raw', async () => {
        runInit();
        // '%41' decodes to 'A'; the secret rides along in the decoded view.
        // '%ZZ' invalidates percent-decoding; the raw view still matches.
        navigator.sendBeacon(
            '/collect?p=' + encodeURIComponent('%41' + AKIA) + '&q=' + encodeURIComponent('%ZZ' + AKIA)
        );
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const base = 'beacon:' + ORIGIN + '/collect';
        for (const suffix of ['p', 'q']) {
            const hits = result.findings.filter(
                (f) => f.location === base + '?' + suffix && f.matched_pattern.includes('AKIA')
            );
            assert.strictEqual(hits.length, 1, 'one value-tier hit for ' + suffix);
        }
    });

    await test('the view expansion is capped at MAX_VIEWS', async () => {
        runInit();
        // A percent-escape chain one link deeper than the view cap: the
        // secret only becomes reachable past the cap.  It is base64-encoded
        // so the mid-chain views cannot fire the raw tier; the control
        // payload proves the beacon was walked.
        const chain = '%25'.repeat(12) + '41' + AKIA_B64;
        navigator.sendBeacon('/v', chain);
        navigator.sendBeacon('/k', AKIA_B64);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        assert.strictEqual(
            result.findings.filter((f) => f.location === 'beacon:' + ORIGIN + '/v/payload').length,
            0,
            'the past-cap chain contributes nothing'
        );
        assert.strictEqual(
            result.findings.filter(
                (f) => f.location === 'beacon:' + ORIGIN + '/k/payload' && f.matched_pattern.includes('AKIA')
            ).length,
            1,
            'the control payload proves the beacon was walked'
        );
    });

    await test('JSON payload leaves are walked: object, array, quoted string', async () => {
        runInit();
        navigator.sendBeacon('/j1', JSON.stringify({ a: AKIA_B64 }));
        navigator.sendBeacon('/j2', JSON.stringify(['filler', AKIA_B64]));
        navigator.sendBeacon('/j3', '"' + AKIA_B64 + '"');
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        for (const p of ['j1', 'j2', 'j3']) {
            const hits = result.findings.filter(
                (f) => f.location === 'beacon:' + ORIGIN + '/' + p + '/payload' && f.matched_pattern.includes('AKIA')
            );
            assert.strictEqual(hits.length, 1, 'the leaf of ' + p + ' fires the value tier');
        }
    });

    await test('invalid JSON payloads are skipped; leaf cap and depth bound drop inner secrets', async () => {
        runInit();
        const leaves65 = {};
        for (let i = 0; i < 65; i++) leaves65['k' + i] = 'filler value ' + i;
        leaves65.k64 = AKIA_B64; // the 65th leaf — past MAX_JSON_LEAVES
        const deep = { a: { b: { c: { d: { e: AKIA_B64 } } } } }; // e sits at depth 4
        navigator.sendBeacon('/x1', '{"bad');
        navigator.sendBeacon('/x2', JSON.stringify(leaves65));
        navigator.sendBeacon('/x3', JSON.stringify(deep));
        navigator.sendBeacon('/x4', JSON.stringify({ a: { b: { c: AKIA_B64 } } }));
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const hits = result.findings.filter((f) => f.matched_pattern.includes('AKIA'));
        assert.strictEqual(hits.length, 1, 'only the depth-3 control leaf fires');
        assert.strictEqual(hits[0].location, 'beacon:' + ORIGIN + '/x4/payload');
    });

    await test('JWT beacon parameters: alg=none, expired, sensitive claims', async () => {
        runInit();
        navigator.sendBeacon('/jwt?a=' + JWT_ALG_NONE + '&b=' + JWT_EXPIRED + '&c=' + JWT_SENSITIVE);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const base = 'beacon:' + ORIGIN + '/jwt';
        const cases = [
            ['a', 'jwt_alg_none', 'high', 0.9],
            ['b', 'jwt_expired', 'medium', 0.7],
            ['c', 'jwt_sensitive_claims', 'medium', 0.7],
        ];
        for (const [suffix, pattern, severity, confidence] of cases) {
            const hit = result.findings.find((f) => f.location === base + '?' + suffix);
            assert.ok(hit, 'expected the ' + pattern + ' finding');
            // The JWT semantics outrank the channel it rode: the type is kept.
            assert.strictEqual(hit.finding_type, 'token_analysis');
            assert.strictEqual(hit.matched_pattern, pattern);
            assert.strictEqual(hit.severity, severity);
            assert.strictEqual(hit.confidence, confidence);
        }
    });

    await test('malformed JWT payload text is skipped', async () => {
        runInit();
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
        navigator.sendBeacon('/jwtbad', script);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        assert.deepStrictEqual(result.findings, []);
    });

    await test('repeated JWTs are deduped and the scan cap breaks', async () => {
        runInit();
        // 33 occurrences: the first yields the finding, the rest hit the
        // dedup set, and the 33rd trips the MAX_JWT_CANDIDATES break.
        navigator.sendBeacon('/jwtrep', Array(33).fill(JWT_ALG_NONE).join(' '));
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const hits = result.findings.filter((f) => f.finding_type === 'token_analysis');
        assert.strictEqual(hits.length, 1, 'one finding for 33 identical tokens');
        assert.strictEqual(hits[0].matched_pattern, 'jwt_alg_none');
    });

    await test('exclusion suppresses the matcher and the JWT pass alike', async () => {
        runInit();
        // The parameter carries the exclusion word AND a JWT AND a secret:
        // with the exclusion rule on, both passes bail out.
        navigator.sendBeacon('/e?x=' + encodeURIComponent('placeholder ' + JWT_ALG_NONE + ' ' + AKIA));
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns: { ...patterns, exclusions: ['placeholder'] },
        });
        assert.deepStrictEqual(result.findings, []);
        assert.strictEqual(result.stats.beacons, 1);
    });

    await test('without a frame base URL, relative beacons are unresolvable and absolute ones stand', async () => {
        runInit();
        globalThis.location = {}; // no href: the base is undefined
        navigator.sendBeacon('/rel?api_key=' + AKIA);
        navigator.sendBeacon(ORIGIN + '/abs?api_key=' + AKIA);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        assert.strictEqual(
            result.findings.filter((f) => f.location.startsWith('beacon:' + ORIGIN + '/abs')).length,
            2,
            'the absolute beacon matched (key + value tiers)'
        );
        assert.strictEqual(result.stats.beacons, 1, 'only the absolute beacon was walkable');
    });

    await test('malformed recording entries are skipped without dying', async () => {
        runInit();
        navigator.sendBeacon('/valid?api_key=' + AKIA);
        const rec = globalThis.window.__wessEscapes;
        // A null entry, a non-string URL, and a blob without slice().
        rec.beacons.unshift(null);
        rec.beacons.push({ url: 123 });
        rec.beacons.push({ url: ORIGIN + '/noslice', blob: {} });
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        assert.strictEqual(result.stats.beacons, 2, 'the valid and the sliceless blob beacons count');
        assert.ok(
            result.findings.some((f) => f.location === 'beacon:' + ORIGIN + '/valid?api_key'),
            'the valid beacon matched'
        );
        assert.ok(
            !result.findings.some((f) => f.location.includes('/noslice')),
            'the sliceless blob contributes nothing'
        );
    });

    await test('a non-http(s) beacon never went out and is skipped', async () => {
        runInit();
        navigator.sendBeacon('ftp://' + ORIGIN.replace('https://', '') + '/x?api_key=' + AKIA);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        assert.deepStrictEqual(result.findings, []);
        assert.strictEqual(result.stats.beacons, 0);
    });

    await test('unreadable blob payloads read as null and are skipped', async () => {
        runInit();
        // Binary that is not valid UTF-8: the fatal decode fails.
        navigator.sendBeacon('/bin', new Blob([new Uint8Array([0xff, 0xfe, 0xfd])]));
        // A detached blob: slice() throws.
        navigator.sendBeacon('/det', 'detached-payload');
        const rec = globalThis.window.__wessEscapes;
        rec.beacons[1].blob = {
            slice: () => {
                throw new Error('detached');
            },
        };
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        assert.deepStrictEqual(result.findings, [], 'neither blob payload is reportable');
        assert.strictEqual(result.stats.beacons, 2);
    });

    await test('form entries with a falsy name or a non-string value are handled', async () => {
        runInit();
        const fd = new FormData();
        // An empty field name records as ''; a non-string value records as
        // null — the key tier can still fire on a credential-shaped name.
        fd.entries = function* () {
            yield ['', 'x'];
            yield ['api_key', null];
            yield ['note', 42];
        };
        navigator.sendBeacon('/form', fd);
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: true,
            scanCrossTab: false,
            scanPostMessage: false,
            patterns,
        });
        const field = result.findings.filter((f) => f.location === 'beacon:' + ORIGIN + '/form/payload/api_key');
        // The null value records as '': the key tier fires on the field
        // name, and the empty value feeds no other tier.
        assert.strictEqual(field.length, 1, 'the key tier fires on the api_key field name');
        assert.strictEqual(field[0].severity, 'medium');
        assert.ok(
            !result.findings.some((f) => f.location.endsWith('/payload/note')),
            'the inert field records nothing'
        );
        assert.ok(
            !result.findings.some((f) => f.location === 'beacon:' + ORIGIN + '/form/payload/'),
            'the nameless field records nothing'
        );
    });

    await test('malformed channel messages are skipped; nameless and textless ones contribute nothing', async () => {
        runInit();
        const rec = globalThis.window.__wessEscapes;
        rec.channels = [
            null, // a null message is skipped
            { name: 42, text: 'x' + AKIA }, // a non-string name falls back to ''
            { name: 'c', text: 42 }, // a non-string text records as ''
            { name: 'c', text: '' }, // an empty text is skipped
        ];
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: false,
            scanCrossTab: true,
            scanPostMessage: false,
            patterns,
        });
        assert.strictEqual(result.stats.channels, 2, 'the empty name and "c" are two channels');
        assert.strictEqual(result.stats.messages, 3, 'the null message is not counted');
        const hit = result.findings.find((f) => f.location === 'broadcast:' && f.matched_pattern.includes('AKIA'));
        assert.ok(hit, 'the nameless channel still carries the message match');
        const obs = result.findings.filter((f) => f.matched_pattern === 'channel');
        assert.strictEqual(obs.length, 2, 'one observation per channel');
    });

    await test('the postMessage surface reports the truncation flag and skips malformed texts', async () => {
        runInit();
        for (let i = 0; i < 70; i++) window.postMessage('msg-' + i, '*');
        const rec = globalThis.window.__wessEscapes;
        rec.postMessages.push({ text: 42 }, { text: '' }, { text: SK });
        const result = await probe({
            maxBlobBytes: 8192,
            scanBeacon: false,
            scanCrossTab: false,
            scanPostMessage: true,
            patterns,
        });
        const obs = result.findings.find((f) => f.matched_pattern === 'wildcard');
        assert.ok(obs, 'expected the wildcard observation');
        assert.ok(obs.detail.includes('at least 67'), 'the truncated flag prefixes the count');
        assert.strictEqual(result.stats.postMessages, 67);
        const hit = result.findings.filter((f) => f.location === 'postmessage:*' && f.matched_pattern.includes('sk-'));
        assert.strictEqual(hit.length, 1, 'only the well-formed text matches');
    });

    console.log(`\n${passed.value} test(s) passed${failed.value ? `, ${failed.value} FAILED` : ''}`);
    if (failed.value) process.exitCode = 1;
}

main();
