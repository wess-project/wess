// Unit tests for core/scanner/escapes_init.js + escapes_probe.js
// (run with: node tests/node/escapes_probe.test.js)
//
// The instrumentation is evaluated against a fake page environment
// (fake navigator / BroadcastChannel / window / location); the probe
// reads the recordings the fakes accumulate.  The matcher is spliced
// into the probe the same way storage.py does it, so the tests run the
// shipped source without a browser.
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
    .readFileSync(path.join(scannerDir, 'escapes_probe.js'), 'utf8')
    .replace('__MATCHER_BODY__', matcherSrc)
    .trim()
    .replace(/;$/, '');
const probe = eval(`(${probeSrc})
//# sourceURL=${path.join(scannerDir, 'escapes_probe.js')}`);
const initSrc = fs
    .readFileSync(path.join(scannerDir, 'escapes_init.js'), 'utf8')
    .trim()
    // build_escapes_init_script() substitutes the engine recording caps into
    // the asset's placeholder tokens; the tests pin the shipped values so the
    // instrumentation runs under the same bounds the browser would get.
    .replace(/__MAX_ESCAPE_RECORDS__/g, '64')
    .replace(/__MAX_ESCAPE_TEXT__/g, '4096')
    .replace(/__MAX_ESCAPE_FORM_ENTRIES__/g, '32');

// Canary values, same shapes as the Python integration fixture.
const AKIA = 'AKIAIOSFODNN7EXAMPLE';
const SK = 'sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz';
const GHP = 'ghp_aB3dE5gH7iJ9kL1mN4pQ6rS8tU0vW2xY4z6B'; // gitleaks:allow

const patterns = {
    keyPatterns: ['(?i)(password|passwd|pwd|api[_-]?key|secret|token|auth)'],
    valuePatterns: ['(?i)(AKIA[0-9A-Z]{16})', '(?i)(sk-[A-Za-z0-9]{32,})', '(?i)(ghp_[A-Za-z0-9]{36})'],
    placeholderPatterns: [],
    exclusions: [],
    entropyThreshold: 4.0,
    entropyMinLength: 16,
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
    eval(`${initSrc}
//# sourceURL=${path.join(scannerDir, 'escapes_init.js')}`);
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
        assert.ok(payload.some((f) => f.severity === 'high' && f.value_preview === SK));
        assert.ok(payload.every((f) => f.finding_type === 'beacon_exposure'));
        assert.strictEqual(result.stats.beacons, 2);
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
        // The preview is the recorded text — the serialized pair — not the
        // extracted token (the matcher previews the view it matched in).
        assert.strictEqual(hit.value_preview, 'api_key=' + AKIA);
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
        assert.strictEqual(hit.value_preview, SK);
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
        // The high tier is the value match; its preview is the recorded
        // message text (the stringified object), which carries the token.
        const match = result.findings.find((f) => f.finding_type === 'cross_tab_leak' && f.severity === 'high');
        assert.ok(match);
        assert.ok(match.value_preview.includes(GHP));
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
        const match = result.findings.find((f) => f.finding_type === 'wildcard_postmessage' && f.value_preview === SK);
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
        eval(`${initSrc}
//# sourceURL=${path.join(scannerDir, 'escapes_init.js')}`);
        assert.strictEqual(globalThis.window.__wessEscapes, rec);
        navigator.sendBeacon('/b', 'data');
        assert.strictEqual(beaconCalls.length, 2);
    });

    console.log(`\n${passed.value} test(s) passed${failed.value ? `, ${failed.value} FAILED` : ''}`);
    if (failed.value) process.exitCode = 1;
}

main();
