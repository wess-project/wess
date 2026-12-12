// Unit tests for core/scanner/posture_probe.js (run with: node tests/node/posture_probe.test.js)
'use strict';

const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const scannerDir = path.join(__dirname, '..', '..', 'wess', 'core', 'scanner');
const probeSrc = fs
    .readFileSync(path.join(scannerDir, 'posture_probe.js'), 'utf8')
    .trim()
    // The asset is a bare arrow function, not a CommonJS module: drop the
    // statement-terminating semicolon before wrapping it as an expression.
    .replace(/;$/, '');
// The probe asset is a single async arrow function taking an options argument
// (the permission/feature name lists): evaluate it the way the Python runner
// hands it to frame.evaluate(), and default the options to the shipped engine
// lists so the bare probe() calls below exercise the engine-config names.
const rawProbe = eval(`(${probeSrc})
//# sourceURL=${path.join(scannerDir, 'posture_probe.js')}`);
const OPTIONS = {
    permissions: ['geolocation', 'clipboard-read', 'notifications', 'camera', 'microphone', 'persistent-storage'],
    features: ['camera', 'microphone', 'geolocation', 'fullscreen', 'payment', 'usb'],
};
const probe = (options = OPTIONS) => rawProbe(options);

// Fake navigator: `states === null` drops the permissions API entirely (the
// way an engine without it looks); otherwise query() resolves with the mapped
// state, or throws for a name the map does not carry (the way an engine
// rejects unsupported names).
function setNavigator(states) {
    Object.defineProperty(globalThis, 'navigator', {
        value:
            states === null
                ? {}
                : {
                      permissions: {
                          query: async ({ name }) => {
                              if (!Object.prototype.hasOwnProperty.call(states, name)) {
                                  throw new Error('unknown permission: ' + name);
                              }
                              return { state: states[name] };
                          },
                      },
                  },
        configurable: true,
        writable: true,
    });
}

// Fake document: pass `{ featurePolicy: p }`, `{ permissionsPolicy: p }`
// (the legacy alias), `{}` (no policy APIs), or `undefined` (no document).
function setDocument(doc) {
    Object.defineProperty(globalThis, 'document', { value: doc, configurable: true, writable: true });
}

function setSecureContext(secure) {
    Object.defineProperty(globalThis, 'window', {
        value: { isSecureContext: secure },
        configurable: true,
        writable: true,
    });
}

// Every probed page: permissions all prompt, no policy, secure context.
function resetEnv() {
    setNavigator({
        geolocation: 'prompt',
        'clipboard-read': 'prompt',
        notifications: 'prompt',
        camera: 'prompt',
        microphone: 'prompt',
        'persistent-storage': 'prompt',
    });
    setDocument({ featurePolicy: { allowsFeature: () => true } });
    setSecureContext(true);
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
    await test('granted permissions are reported; prompt and denied are not', async () => {
        resetEnv();
        setNavigator({
            geolocation: 'granted',
            'clipboard-read': 'granted',
            notifications: 'prompt',
            camera: 'denied',
            microphone: 'prompt',
            'persistent-storage': 'prompt',
        });
        const result = await probe();
        assert.deepStrictEqual(
            result.findings.map((f) => f.location),
            ['permission:geolocation', 'permission:clipboard-read']
        );
        assert.strictEqual(result.stats.permissions, 6);
    });

    await test('an unknown permission name throws: skipped, never fatal', async () => {
        resetEnv();
        setNavigator({ geolocation: 'granted' });
        const result = await probe();
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.findings[0].location, 'permission:geolocation');
        assert.strictEqual(result.stats.permissions, 1);
    });

    await test('navigator without permissions: no permission findings, zero stats', async () => {
        resetEnv();
        setNavigator(null);
        const result = await probe();
        assert.strictEqual(result.findings.length, 0);
        assert.strictEqual(result.stats.permissions, 0);
    });

    await test('blocked features are reported; allowed ones are not', async () => {
        resetEnv();
        setDocument({
            featurePolicy: { allowsFeature: (f) => f !== 'camera' && f !== 'microphone' },
        });
        const result = await probe();
        assert.deepStrictEqual(
            result.findings.map((f) => f.location),
            ['feature-policy:camera', 'feature-policy:microphone']
        );
        assert.strictEqual(result.stats.features, 6);
    });

    await test('no blocked features: no feature findings', async () => {
        resetEnv();
        const result = await probe();
        assert.strictEqual(result.findings.length, 0);
        assert.strictEqual(result.stats.features, 6);
    });

    await test('document without a policy API: no feature findings, zero stats', async () => {
        resetEnv();
        setDocument({});
        const result = await probe();
        assert.strictEqual(result.findings.length, 0);
        assert.strictEqual(result.stats.features, 0);
    });

    await test('permissionsPolicy is the featurePolicy fallback', async () => {
        resetEnv();
        setDocument({
            permissionsPolicy: { allowsFeature: (f) => f !== 'camera' },
        });
        const result = await probe();
        assert.deepStrictEqual(
            result.findings.map((f) => f.location),
            ['feature-policy:camera']
        );
        assert.strictEqual(result.stats.features, 6);
    });

    await test('insecure context is reported; a secure one is not', async () => {
        resetEnv();
        setSecureContext(false);
        let result = await probe();
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.findings[0].location, 'security-context');
        assert.ok(result.findings[0].detail.includes('not a secure context'));

        setSecureContext(true);
        result = await probe();
        assert.strictEqual(result.findings.length, 0);
    });

    await test('every posture finding carries the slim shape', async () => {
        resetEnv();
        setNavigator({ camera: 'granted' });
        setDocument({ featurePolicy: { allowsFeature: () => false } });
        setSecureContext(false);
        const result = await probe();
        assert.ok(result.findings.length > 1);
        for (const f of result.findings) {
            // Slim wire: location + detail only; the finding type, risk text,
            // and everything detection-shaped are assigned Python-side.
            assert.deepStrictEqual(Object.keys(f).sort(), ['detail', 'location']);
            assert.strictEqual(typeof f.detail, 'string');
            assert.ok(f.detail.length > 0);
        }
    });

    await test('stats count only what the probe actually queried', async () => {
        resetEnv();
        setNavigator({ geolocation: 'granted' });
        setDocument({ featurePolicy: { allowsFeature: (f) => f === 'camera' } });
        const result = await probe();
        assert.strictEqual(result.stats.permissions, 1);
        assert.strictEqual(result.stats.features, 6);
    });

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
