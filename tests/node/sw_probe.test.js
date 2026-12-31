// Unit tests for core/scanner/sw_probe.js (run with: node tests/node/sw_probe.test.js)
'use strict';

const assert = require('node:assert');
const { loadProbe } = require('./load_asset');

// The probe asset is a single async arrow function: loadProbe evaluates it
// the way the Python runner hands it to frame.evaluate().
const rawProbe = loadProbe('sw_probe.js');
// Mirrors the shipped finding_scoring entries this probe stamps from.
const scoring = {
    service_worker: { severity: 'medium', confidence: 0.9 },
    push_subscription: { severity: 'medium', confidence: 0.9 },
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

const AKIA = 'AKIAIOSFODNN7EXAMPLE';
const SW_URL = 'https://app.example/sw.js';
const SCOPE = 'https://app.example/';

// JWT fixtures mirror the indexeddb suite's: base64url segments.
const b64url = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const b64raw = (text) => Buffer.from(text).toString('base64url');
const JWT_ALG_NONE = b64url({ alg: 'none' }) + '.' + b64url({ sub: '1234567890' }) + '.';
const JWT_EXPIRED = b64url({ alg: 'HS256' }) + '.' + b64url({ exp: 1000000000, sub: 'user' }) + '.sig';
const JWT_SENSITIVE = b64url({ alg: 'HS256' }) + '.' + b64url({ api_key: 'v' }) + '.sig';
// 48 distinct alphanumerics: Shannon H ≈ 5.585, past threshold + strong
// margin (4.0 + 1.5), so the opaque tier reports its ceiling confidence.
const H48 = 'A1B2C3D4E5F6G7H8I9J0KLMNOPQRSTUVWXYZabcdefghijkl';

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
        assert.strictEqual(reg.value_preview, SW_URL.slice(0, 20));
        assert.strictEqual(result.stats.registrations, 1);
    });

    await test('controlled page flagged at sw:controller', async () => {
        setServiceWorker([], { scriptURL: SW_URL });
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.findings[0].location, 'sw:controller');
        assert.strictEqual(result.findings[0].matched_pattern, 'controller');
        assert.strictEqual(result.findings[0].value_preview, SW_URL.slice(0, 20));
    });

    await test('worker script AKIA hits the value tier at sw:<script-url>', async () => {
        setServiceWorker([registration(SCOPE)]);
        setFetch(scriptFetch('const API_KEY = "' + AKIA + '";\n'));
        const result = await probe(SW_ARGS);
        // The preview is the script's leading characters (capped), so the
        // pattern — not the preview — identifies the match.
        const hit = result.findings.find((f) => f.location === 'sw:' + SW_URL && f.matched_pattern.includes('AKIA'));
        assert.ok(hit, 'expected the value tier to fire on the AKIA value in the worker script');
        assert.strictEqual(result.stats.scripts, 1);
    });

    await test('token-shaped high-entropy script fires the opaque entropy tier', async () => {
        setServiceWorker([registration(SCOPE)]);
        // The 62-char alphabet used once each: token-shaped, Shannon
        // H = log2(62) ≈ 5.95 — past the 4.0 threshold and the 5.5 strong
        // margin, so the opaque tier carries its ceiling confidence.  Code
        // prose stays quiet (not token-shaped); this is the tier's target.
        setFetch(scriptFetch('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'));
        const result = await probe(SW_ARGS);
        const hit = result.findings.find((f) => f.matched_pattern === 'entropy_opaque');
        assert.ok(hit, 'expected the opaque entropy tier to fire on the token-shaped script');
        assert.strictEqual(hit.severity, 'medium');
        assert.strictEqual(hit.location, 'sw:' + SW_URL);
        assert.strictEqual(hit.confidence, 0.6);
    });

    await test('base64 script of binary junk decodes to nothing reportable', async () => {
        setServiceWorker([registration(SCOPE)]);
        // Repeated 0x01/0x7f bytes: valid base64, valid UTF-8 (control
        // chars), so the decode reaches the textual check — which rejects
        // it.  Low entropy keeps the opaque tier quiet: the script yields
        // no findings at all, only the registration stands.
        const junk = Buffer.concat(Array.from({ length: 12 }, () => Buffer.from([0x01, 0x7f]))).toString('base64');
        setFetch(scriptFetch(junk));
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.length, 1, 'only the registration finding');
        assert.strictEqual(result.stats.scripts, 1);
    });

    await test('medium-entropy token-shaped script carries the floor confidence', async () => {
        setServiceWorker([registration(SCOPE)]);
        // 20 distinct chars twice each: H = log2(20) ≈ 4.32 — past the
        // 4.0 threshold but under the 5.5 strong margin, so the opaque
        // tier buckets at its floor.
        setFetch(scriptFetch('ABCDEFGHIJKLMNOPQRST'.repeat(2)));
        const result = await probe(SW_ARGS);
        const hit = result.findings.find((f) => f.matched_pattern === 'entropy_opaque');
        assert.ok(hit, 'expected the opaque entropy tier to fire');
        assert.strictEqual(hit.confidence, 0.4);
    });

    await test('base64-wrapped secret in a worker script is found after decoding', async () => {
        setServiceWorker([registration(SCOPE)]);
        // The script text is base64 for `const API_KEY = "<AKIA>";`: the
        // decoded view is textual, and the value tier fires on the AKIA
        // leaf inside it — obfuscation by encoding does not hide it.
        const wrapped = Buffer.from('const API_KEY = "' + AKIA + '";', 'utf8').toString('base64');
        setFetch(scriptFetch(wrapped));
        const result = await probe(SW_ARGS);
        const hit = result.findings.find((f) => f.location === 'sw:' + SW_URL && f.matched_pattern.includes('AKIA'));
        assert.ok(hit, 'expected the value tier to fire on the decoded AKIA leaf');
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
        assert.strictEqual(result.findings[0].value_preview, 'https://push.example/send/token123'.slice(0, 20));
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

    await test('endpoint preview capped at 20 chars', async () => {
        const sub = { endpoint: 'https://push.example/send/' + 't'.repeat(200), options: {} };
        setServiceWorker([registration(SCOPE, { pushManager: pushManager(sub) })]);
        const result = await probe(PUSH_ARGS);
        assert.strictEqual(result.findings[0].value_preview.length, 20);
    });

    await test('missing pattern config fails loudly', async () => {
        await assert.rejects(() => probe({ ...SW_ARGS, patterns: undefined }), /config is missing/);
    });

    await test('invalid pattern is skipped with a warning', async () => {
        const origErr = console.error;
        const errs = [];
        console.error = (...args) => errs.push(args.join(' '));
        let result;
        try {
            setServiceWorker([registration(SCOPE)]);
            setFetch(scriptFetch('const API_KEY = "' + AKIA + '";'));
            result = await probe({
                ...SW_ARGS,
                patterns: { ...patterns, keyPatterns: ['[bad(', ...patterns.keyPatterns] },
            });
        } finally {
            console.error = origErr;
        }
        assert.strictEqual(errs.length, 1, 'one warning for the one invalid pattern');
        assert.ok(errs[0].includes('Skipping invalid pattern'), 'the warning names the pattern');
        const hit = result.findings.find((f) => f.location === 'sw:' + SW_URL && f.matched_pattern.includes('AKIA'));
        assert.ok(hit, 'the valid patterns still match');
    });

    await test('a script under entropyMinLength yields no entropy tier', async () => {
        setServiceWorker([registration(SCOPE)]);
        // 7 chars: entropy() short-circuits to 0 before measuring.
        setFetch(scriptFetch('sw.js\n'));
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.length, 1, 'only the registration finding');
        assert.strictEqual(result.stats.scripts, 1);
    });

    await test('percent-encoded scripts decode; malformed escapes fall back to raw', async () => {
        const u1 = 'https://app.example/a.js';
        const u2 = 'https://app.example/b.js';
        setServiceWorker([registration(SCOPE, { active: { scriptURL: u1 }, waiting: { scriptURL: u2 } })]);
        // u1: '%41' decodes to 'A'; the secret rides along in the decoded view.
        // u2: '%ZZ' invalidates percent-decoding; the raw view still matches.
        setFetch(async (url) => new Response(url === u1 ? '%41' + AKIA : '%ZZ' + AKIA));
        const result = await probe(SW_ARGS);
        const hits = result.findings.filter((f) => f.matched_pattern.includes('AKIA'));
        assert.strictEqual(hits.length, 2, 'one value-tier hit per script');
        assert.strictEqual(result.stats.scripts, 2);
    });

    await test('JSON script leaves are walked: quoted string, array; invalid JSON skipped', async () => {
        const u1 = 'https://app.example/j1.js';
        const u2 = 'https://app.example/j2.js';
        const u3 = 'https://app.example/j3.js';
        setServiceWorker([
            registration(SCOPE, {
                active: { scriptURL: u1 },
                waiting: { scriptURL: u2 },
                installing: { scriptURL: u3 },
            }),
        ]);
        setFetch(
            async (url) => new Response(url === u1 ? '"' + AKIA + '"' : url === u2 ? '["a","' + AKIA + '"]' : '{"bad')
        );
        const result = await probe(SW_ARGS);
        const hits = result.findings.filter((f) => f.matched_pattern.includes('AKIA'));
        assert.strictEqual(hits.length, 2, 'the quoted and array leaves fire; the invalid JSON contributes none');
        assert.strictEqual(result.stats.scripts, 3);
    });

    await test('JSON leaf cap and depth bound drop inner secrets', async () => {
        // The leaf secrets are base64-encoded: the raw script text then
        // carries no literal secret, so a finding can only come from a
        // collected leaf — the cap and the depth bound become observable.
        const secretB64 = Buffer.from(AKIA).toString('base64');
        const u1 = 'https://app.example/c1.js';
        const u2 = 'https://app.example/c2.js';
        const u3 = 'https://app.example/c3.js';
        const leaves65 = {};
        for (let i = 0; i < 65; i++) leaves65['k' + i] = 'filler value ' + i;
        leaves65.k64 = secretB64; // the 65th leaf — past MAX_JSON_LEAVES
        const deep = { a: { b: { c: { d: { e: secretB64 } } } } }; // e sits at depth 4
        setServiceWorker([
            registration(SCOPE, {
                active: { scriptURL: u1 },
                waiting: { scriptURL: u2 },
                installing: { scriptURL: u3 },
            }),
        ]);
        setFetch(
            async (url) =>
                new Response(
                    url === u1
                        ? JSON.stringify(leaves65)
                        : url === u2
                          ? JSON.stringify(deep)
                          : JSON.stringify({ a: { b: { c: secretB64 } } })
                )
        );
        const result = await probe(SW_ARGS);
        const hits = result.findings.filter((f) => f.matched_pattern.includes('AKIA'));
        assert.strictEqual(hits.length, 1, 'only the depth-3 control leaf fires');
        assert.strictEqual(hits[0].location, 'sw:' + u3);
    });

    await test('JWT script signals: alg=none, expired, sensitive claims', async () => {
        const u1 = 'https://app.example/jwt1.js';
        const u2 = 'https://app.example/jwt2.js';
        const u3 = 'https://app.example/jwt3.js';
        setServiceWorker([
            registration(SCOPE, {
                active: { scriptURL: u1 },
                waiting: { scriptURL: u2 },
                installing: { scriptURL: u3 },
            }),
        ]);
        setFetch(async (url) => new Response(url === u1 ? JWT_ALG_NONE : url === u2 ? JWT_EXPIRED : JWT_SENSITIVE));
        const result = await probe(SW_ARGS);
        const algNone = result.findings.find((f) => f.location === 'sw:' + u1);
        assert.ok(algNone, 'expected the alg=none finding');
        assert.strictEqual(algNone.finding_type, 'token_analysis');
        assert.strictEqual(algNone.matched_pattern, 'jwt_alg_none');
        assert.strictEqual(algNone.severity, 'high');
        assert.strictEqual(algNone.confidence, 0.9);
        const expired = result.findings.find((f) => f.location === 'sw:' + u2);
        assert.ok(expired, 'expected the expired-token finding');
        assert.strictEqual(expired.matched_pattern, 'jwt_expired');
        assert.strictEqual(expired.severity, 'medium');
        assert.strictEqual(expired.confidence, 0.7);
        const sensitive = result.findings.find((f) => f.location === 'sw:' + u3);
        assert.ok(sensitive, 'expected the sensitive-claims finding');
        assert.strictEqual(sensitive.matched_pattern, 'jwt_sensitive_claims');
        assert.strictEqual(sensitive.severity, 'medium');
        assert.strictEqual(sensitive.confidence, 0.7);
    });

    await test('malformed JWTs in a script are skipped', async () => {
        setServiceWorker([registration(SCOPE)]);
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
        setFetch(scriptFetch(script));
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.length, 1, 'only the registration finding');
    });

    await test('repeated JWTs are deduped and the scan cap breaks', async () => {
        // 33 occurrences: the first yields the finding, the rest hit the
        // dedup set, and the 33rd trips the MAX_JWT_CANDIDATES break.
        const rep = Array(33).fill(JWT_ALG_NONE).join(' ');
        setServiceWorker([registration(SCOPE)]);
        setFetch(scriptFetch(rep));
        const result = await probe(SW_ARGS);
        const hits = result.findings.filter((f) => f.finding_type === 'token_analysis');
        assert.strictEqual(hits.length, 1, 'one finding for 33 identical tokens');
        assert.strictEqual(hits[0].matched_pattern, 'jwt_alg_none');
    });

    await test('exclusion wins over both the matcher and the JWT pass', async () => {
        setServiceWorker([registration(SCOPE)]);
        setFetch(scriptFetch('placeholder ' + JWT_ALG_NONE + ' ' + AKIA));
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.length, 1, 'the exclusion suppresses value and JWT findings alike');
    });

    await test('placeholder pattern demotes the script finding', async () => {
        setServiceWorker([registration(SCOPE)]);
        setFetch(scriptFetch('REDACTED-' + AKIA));
        const result = await probe({ ...SW_ARGS, patterns: { ...patterns, placeholderPatterns: ['REDACTED'] } });
        const ph = result.findings.find((f) => f.finding_type === 'secret_placeholder');
        assert.ok(ph, 'expected the placeholder finding');
        assert.strictEqual(ph.severity, 'info');
        assert.strictEqual(ph.location, 'sw:' + SW_URL);
        assert.strictEqual(
            result.findings.filter((f) => f.finding_type === 'secret_value').length,
            0,
            'the demoted view never feeds the value tier'
        );
    });

    await test('multi-view script: the opaque tier fires on a later decoded view', async () => {
        setServiceWorker([registration(SCOPE)]);
        // The JSON object contributes two leaves: low-entropy prose and
        // H48.  The entropy loop walks the views; the opaque tier fires on
        // the third (a decoded view, not the raw value).
        setFetch(scriptFetch('{"a":"filler value","b":"' + H48 + '"}'));
        const result = await probe(SW_ARGS);
        const hit = result.findings.find((f) => f.matched_pattern === 'entropy_opaque');
        assert.ok(hit, 'expected the opaque tier on the decoded leaf');
        assert.strictEqual(hit.confidence, 0.6, 'H48 is past the strong margin');
        assert.strictEqual(hit.location, 'sw:' + SW_URL);
    });

    await test('a registration without scope previews empty at sw:', async () => {
        setServiceWorker([registration(undefined)]);
        setFetch(scriptFetch('clean worker prose'));
        const result = await probe(SW_ARGS);
        const reg = result.findings.find((f) => f.matched_pattern === 'registration');
        assert.ok(reg, 'expected the registration finding');
        assert.strictEqual(reg.location, 'sw:');
        assert.strictEqual(reg.value_preview, SW_URL.slice(0, 20));
    });

    await test('a registration with no scripts has an empty preview and fetches nothing', async () => {
        setServiceWorker([registration(SCOPE, { active: null, waiting: null, installing: null })]);
        let fetched = 0;
        setFetch(async () => {
            fetched++;
            return new Response('clean worker prose');
        });
        const result = await probe(SW_ARGS);
        const reg = result.findings.find((f) => f.matched_pattern === 'registration');
        assert.strictEqual(reg.value_preview, '', 'no script URL to preview');
        assert.strictEqual(fetched, 0, 'no fetch issued');
        assert.strictEqual(result.stats.scripts, 0);
    });

    await test('no fetch global: scripts skipped, registration stands', async () => {
        setServiceWorker([registration(SCOPE)]);
        delete globalThis.fetch;
        try {
            const result = await probe(SW_ARGS);
            assert.strictEqual(result.findings.length, 1, 'only the registration finding');
            assert.strictEqual(result.stats.scripts, 0);
        } finally {
            setFetch(scriptFetch('clean worker prose'));
        }
    });

    await test('getSubscription failure degrades to no subscription', async () => {
        setServiceWorker([
            registration(SCOPE, {
                pushManager: {
                    getSubscription: async () => {
                        throw new Error('permission denied');
                    },
                },
            }),
        ]);
        const result = await probe(PUSH_ARGS);
        assert.strictEqual(result.findings.length, 0);
        assert.strictEqual(result.stats.subscriptions, 0);
    });

    await test('a subscription without endpoint previews empty', async () => {
        const sub = { options: {} };
        setServiceWorker([registration(SCOPE, { pushManager: pushManager(sub) })]);
        const result = await probe(PUSH_ARGS);
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.findings[0].value_preview, '');
        assert.ok(result.findings[0].detail.includes('absent'));
    });

    await test('a controller without scriptURL previews empty', async () => {
        setServiceWorker([], {});
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.length, 1);
        assert.strictEqual(result.findings[0].location, 'sw:controller');
        assert.strictEqual(result.findings[0].value_preview, '');
    });

    await test('unreadable response bodies are skipped', async () => {
        setServiceWorker([registration(SCOPE)]);
        // No body at all.
        setFetch(async () => ({ ok: true, body: null }));
        let result = await probe(SW_ARGS);
        assert.strictEqual(result.stats.scripts, 0, 'bodyless response: no script');
        // getReader throws.
        setFetch(async () => ({
            ok: true,
            body: {
                getReader: () => {
                    throw new Error('no reader');
                },
            },
        }));
        result = await probe(SW_ARGS);
        assert.strictEqual(result.stats.scripts, 0, 'unreadable stream: no script');
        // read throws mid-stream.
        setFetch(async () => ({
            ok: true,
            body: {
                getReader: () => ({
                    read: async () => {
                        throw new Error('stream broke');
                    },
                    cancel: async () => {},
                }),
            },
        }));
        result = await probe(SW_ARGS);
        assert.strictEqual(result.stats.scripts, 0, 'broken stream: no script');
        // cancel throws after a clean read: the empty excerpt still counts.
        setFetch(async () => ({
            ok: true,
            body: {
                getReader: () => ({
                    read: async () => ({ done: true }),
                    cancel: async () => {
                        throw new Error('cancel failed');
                    },
                }),
            },
        }));
        result = await probe(SW_ARGS);
        assert.strictEqual(result.stats.scripts, 1, 'the cancel failure is survivable');
        assert.strictEqual(result.findings.length, 1, 'the empty script contributes nothing');
    });

    await test('a binary script decodes to nothing reportable', async () => {
        setServiceWorker([registration(SCOPE)]);
        // 0xff is never valid UTF-8: the fatal decode returns null.
        setFetch(async () => new Response(new Uint8Array([0xff, 0xfe, 0xfd])));
        const result = await probe(SW_ARGS);
        assert.strictEqual(result.findings.length, 1, 'only the registration finding');
        assert.strictEqual(result.stats.scripts, 0, 'the binary body is never counted');
    });

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
