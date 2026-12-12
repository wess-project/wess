// Unit tests for core/scanner/sw_probe.js (run with: node tests/node/sw_probe.test.js)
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
    .readFileSync(path.join(scannerDir, 'sw_probe.js'), 'utf8')
    .replace('__MATCHER_BODY__', matcherSrc)
    .trim()
    // The asset is a bare arrow function, not a CommonJS module: prettier
    // keeps module-style files in expression-statement form, so drop the
    // statement-terminating semicolon before wrapping it as an expression.
    .replace(/;$/, '');
// The probe asset is a single async arrow function: evaluate it the way the
// Python runner hands it to frame.evaluate().
const probe = eval(`(${probeSrc})
//# sourceURL=${path.join(scannerDir, 'sw_probe.js')}`);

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

const AKIA = 'AKIAIOSFODNN7EXAMPLE';
const SW_URL = 'https://app.example/sw.js';
const SCOPE = 'https://app.example/';

// Node's global navigator is getter-only, so the fake is installed with
// defineProperty (the native descriptor is configurable).
function setNavigator(value) {
    Object.defineProperty(globalThis, 'navigator', { value: value, configurable: true, writable: true });
}

// Fake service worker API: getRegistrations resolves the list, controller is
// the controlling worker (or null).  Registrations mirror the
// ServiceWorkerRegistration shape the probe uses: scope, active/waiting/
// installing (each { scriptURL } or null), and pushManager with
// getSubscription() resolving the subscription (or null).
function registration(scope, opts) {
    const o = opts || {};
    return {
        scope: scope,
        active: o.active === undefined ? { scriptURL: SW_URL } : o.active,
        waiting: o.waiting === undefined ? null : o.waiting,
        installing: o.installing === undefined ? null : o.installing,
        pushManager: o.pushManager,
    };
}

function setServiceWorker(registrations, controller) {
    setNavigator({
        serviceWorker: {
            getRegistrations: async () => registrations,
            controller: controller === undefined ? null : controller,
        },
    });
}

function pushManager(subscription) {
    return { getSubscription: async () => subscription };
}

// The probe fetches worker scripts through global fetch; the fake resolves a
// real Node Response (undici), so the body stream behaves as the probe
// expects.
function setFetch(fn) {
    Object.defineProperty(globalThis, 'fetch', { value: fn, configurable: true, writable: true });
}

function scriptFetch(text) {
    return async () => new Response(text);
}

const SW_ARGS = { maxRegistrations: 16, maxScriptBytes: 262144, scanServiceWorker: true, scanPush: false, patterns };
const PUSH_ARGS = { maxRegistrations: 16, maxScriptBytes: 262144, scanServiceWorker: false, scanPush: true, patterns };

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
    await test('registration enumerated as service_worker at sw:<scope>', async () => {
        setServiceWorker([registration(SCOPE)]);
        setFetch(scriptFetch('self.addEventListener("install", () => {});'));
        const result = await probe(SW_ARGS);
        const reg = result.findings.find((f) => f.finding_type === 'service_worker' && f.location === 'sw:' + SCOPE);
        assert.ok(reg, 'expected the registration to be enumerated at its scope');
        assert.strictEqual(reg.matched_pattern, 'registration');
        assert.strictEqual(reg.value_preview, SW_URL);
        assert.strictEqual(result.stats.registrations, 1);
    });

    await test('controlled page flagged at sw:controller', async () => {
        setServiceWorker([], { scriptURL: SW_URL });
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.findings[0].location, 'sw:controller');
        assert.strictEqual(result.findings[0].matched_pattern, 'controller');
        assert.strictEqual(result.findings[0].value_preview, SW_URL);
    });

    await test('worker script AKIA hits the value tier at sw:<script-url>', async () => {
        setServiceWorker([registration(SCOPE)]);
        setFetch(scriptFetch('const API_KEY = "' + AKIA + '";\n'));
        const result = await probe(SW_ARGS);
        const hit = result.findings.find((f) => f.finding_type === 'secret_value' && f.location === 'sw:' + SW_URL);
        assert.ok(hit, 'expected the value tier to fire on the AKIA value in the worker script');
        assert.ok(hit.value_preview.includes(AKIA));
        assert.strictEqual(result.stats.scripts, 1);
    });

    await test('clean script contributes no script findings', async () => {
        setServiceWorker([registration(SCOPE)]);
        setFetch(scriptFetch('self.addEventListener("fetch", () => {});'));
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.length, 1, 'only the registration finding');
        assert.strictEqual(result.stats.scripts, 1);
    });

    await test('over-cap script: content under the cap matched, past-cap content dropped', async () => {
        const max = 8192;
        setServiceWorker([registration(SCOPE)]);
        // AKIA under the cap: matched.
        setFetch(scriptFetch(AKIA + 'x'.repeat(max + 1000)));
        let result = await probe({ ...SW_ARGS, maxScriptBytes: max });
        assert.strictEqual(result.findings.filter((f) => f.finding_type === 'secret_value').length, 1);
        // AKIA past the cap: dropped (the excerpt is cut at the cap).
        setFetch(scriptFetch('x'.repeat(max + 1000) + AKIA));
        result = await probe({ ...SW_ARGS, maxScriptBytes: max });
        assert.strictEqual(result.findings.filter((f) => f.finding_type === 'secret_value').length, 0);
    });

    await test('script fetch failure is skipped, registration stands', async () => {
        setServiceWorker([registration(SCOPE)]);
        setFetch(async () => {
            throw new Error('net down');
        });
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.stats.scripts, 0);
    });

    await test('non-ok script response is skipped', async () => {
        setServiceWorker([registration(SCOPE)]);
        setFetch(async () => new Response('nope', { status: 404 }));
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.stats.scripts, 0);
    });

    await test('active/waiting/installing scripts deduped by URL', async () => {
        setServiceWorker([
            registration(SCOPE, {
                active: { scriptURL: SW_URL },
                waiting: { scriptURL: SW_URL },
                installing: { scriptURL: SW_URL },
            }),
        ]);
        setFetch(scriptFetch('clean worker prose'));
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.stats.scripts, 1);
        // A distinct waiting script is fetched as a second script.
        setServiceWorker([registration(SCOPE, { waiting: { scriptURL: 'https://app.example/sw2.js' } })]);
        const result2 = await probe(SW_ARGS);
        assert.strictEqual(result2.stats.scripts, 2);
    });

    await test('push subscription reported at push:endpoint with VAPID note', async () => {
        const sub = {
            endpoint: 'https://push.example/send/token123',
            options: { applicationServerKey: new ArrayBuffer(65), userVisibleOnly: true },
        };
        setServiceWorker([registration(SCOPE, { pushManager: pushManager(sub) })]);
        const result = await probe(PUSH_ARGS);
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.findings[0].finding_type, 'push_subscription');
        assert.strictEqual(result.findings[0].location, 'push:endpoint');
        assert.strictEqual(result.findings[0].matched_pattern, 'endpoint');
        assert.strictEqual(result.findings[0].value_preview, 'https://push.example/send/token123');
        assert.ok(result.findings[0].detail.includes('present'));
        assert.strictEqual(result.stats.subscriptions, 1);
    });

    await test('subscription without applicationServerKey noted absent', async () => {
        const sub = { endpoint: 'https://push.example/send/token123', options: {} };
        setServiceWorker([registration(SCOPE, { pushManager: pushManager(sub) })]);
        const result = await probe(PUSH_ARGS);
        assert.ok(result.findings[0].detail.includes('absent'));
    });

    await test('no subscription contributes nothing', async () => {
        setServiceWorker([registration(SCOPE, { pushManager: pushManager(null) })]);
        const result = await probe(PUSH_ARGS);
        assert.strictEqual(result.findings.length, 0);
        assert.strictEqual(result.stats.subscriptions, 0);
    });

    await test('registration without pushManager contributes nothing', async () => {
        setServiceWorker([registration(SCOPE)]);
        const result = await probe(PUSH_ARGS);
        assert.strictEqual(result.findings.length, 0);
        assert.strictEqual(result.stats.registrations, 1);
    });

    await test('scanServiceWorker off suppresses the SW half', async () => {
        const sub = { endpoint: 'https://push.example/send/token123', options: {} };
        setServiceWorker([registration(SCOPE, { pushManager: pushManager(sub) })], { scriptURL: SW_URL });
        setFetch(scriptFetch(AKIA));
        const result = await probe(PUSH_ARGS);
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.findings[0].finding_type, 'push_subscription');
        assert.strictEqual(result.stats.scripts, undefined);
    });

    await test('scanPush off suppresses the push half', async () => {
        const sub = { endpoint: 'https://push.example/send/token123', options: {} };
        setServiceWorker([registration(SCOPE, { pushManager: pushManager(sub) })]);
        setFetch(scriptFetch('clean worker prose'));
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.filter((f) => f.finding_type === 'push_subscription').length, 0);
        assert.strictEqual(result.stats.subscriptions, undefined);
    });

    await test('missing serviceWorker API contributes nothing', async () => {
        setNavigator({});
        const result = await probe(SW_ARGS);
        assert.deepStrictEqual(result, { findings: [], stats: {}, truncated: {} });
    });

    await test('getRegistrations failure degrades to empty', async () => {
        setNavigator({
            serviceWorker: {
                getRegistrations: async () => {
                    throw new Error('blocked');
                },
            },
        });
        const result = await probe(SW_ARGS);
        assert.deepStrictEqual(result, { findings: [], stats: {}, truncated: {} });
    });

    await test('over-cap registrations truncated, never silently dropped', async () => {
        setServiceWorker([registration('/a/'), registration('/b/'), registration('/c/')]);
        setFetch(scriptFetch('clean worker prose'));
        const result = await probe({ ...SW_ARGS, maxRegistrations: 2 });
        assert.strictEqual(result.stats.registrations, 2);
        assert.strictEqual(result.truncated.registrations, true);
        const regFindings = result.findings.filter((f) => f.location.startsWith('sw:/'));
        assert.strictEqual(regFindings.length, 2);
    });

    await test('null registration entry skipped without dying', async () => {
        setServiceWorker([null, registration(SCOPE)]);
        setFetch(scriptFetch('clean worker prose'));
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.stats.registrations, 2);
    });

    await test('endpoint preview capped at 80 chars', async () => {
        const sub = { endpoint: 'https://push.example/send/' + 't'.repeat(200), options: {} };
        setServiceWorker([registration(SCOPE, { pushManager: pushManager(sub) })]);
        const result = await probe(PUSH_ARGS);
        assert.strictEqual(result.findings[0].value_preview.length, 80);
    });

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
