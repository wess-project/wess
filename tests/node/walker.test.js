// Unit tests for wess/core/walker.js (run with: node tests/node/walker.test.js)
'use strict';

const assert = require('node:assert');
const { CORE_DIR, loadProbeFrom } = require('./load_asset');

// The walker asset is a single synchronous arrow function: loadProbeFrom
// evaluates it the way the Python runner hands it to page.evaluate().  It
// reads window, document, ShadowRoot and Node from the global scope at
// call time, so each test installs its mocks on globalThis first.
const walk = loadProbeFrom(CORE_DIR, 'walker.js');

// Pattern fixture mirroring the shipped secret config's shape.  Key names
// used below never match keyPatterns, so assertions pin the value tier.
const patterns = {
    keyPatterns: ['(?i)(password|passwd|pwd|api[_-]?key|secret|token|auth)'],
    valuePatterns: ['AKIA[A-Z0-9]{16}', 'sk-[A-Za-z0-9]{32,}'],
    placeholderPatterns: [],
    exclusions: [],
    entropyThreshold: 4.0,
    entropyMinLength: 16,
    entropyStrongMargin: 1.5,
    gatedConfidence: [0.6, 0.8],
    opaqueConfidence: [0.4, 0.6],
    previewLimit: 20,
};

// Both values match a value pattern and sit below the entropy threshold
// (H(AKIAIOSFODNN7EXAMPLE) ≈ 3.68, H(sk-aaa…) ≈ 0.56), so one record
// yields exactly one finding.
const SECRET = 'AKIAIOSFODNN7EXAMPLE';
const SK_SECRET = 'sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
// Derived, not a literal: the base64 form of the AWS example key trips
// gitleaks' generic-api-key entropy rule on its own.
const B64_SECRET = Buffer.from(SECRET).toString('base64');

// Minimal DOM mocks.  MockElement/MockShadowRoot extend MockNode so the
// walker's instanceof checks behave like the browser's.  Shadow roots keep
// their DOM content behind symbol-keyed fields and prototype getters:
// Object.keys() must see only script-attached properties — the browser's
// ShadowRoot exposes none of its own (that is why scanShadowDom exists).
const K_CHILDREN = Symbol('children');
const K_TEXT = Symbol('textNodes');

class MockNode {}

class MockShadowRoot extends MockNode {
    constructor({ children = [], textNodes = [] } = {}) {
        super();
        this[K_CHILDREN] = children;
        this[K_TEXT] = textNodes;
    }
    get childNodes() {
        return this[K_TEXT].map((text) => ({ nodeType: 3, textContent: text }));
    }
    get children() {
        return this[K_CHILDREN];
    }
}

class MockElement extends MockNode {
    constructor(tagName, { id = '', attrs = {}, children = [], textNodes = [], shadowRoot = null } = {}) {
        super();
        this.tagName = tagName;
        this.id = id;
        this.attributes = Object.entries(attrs).map(([name, value]) => ({ name, value }));
        this.childNodes = textNodes.map((text) => ({ nodeType: 3, textContent: text }));
        this.children = children;
        this.shadowRoot = shadowRoot;
    }
}

function setGlobals({ window = {}, iframes = [] } = {}) {
    Object.defineProperty(globalThis, 'ShadowRoot', { value: MockShadowRoot, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'Node', { value: MockNode, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'window', { value: window, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'document', {
        value: { querySelectorAll: (sel) => (sel === 'iframe' ? iframes : []) },
        configurable: true,
        writable: true,
    });
}

function walkWith(args) {
    return walk({ maxDepth: 3, maxProps: 10, followIframes: false, followShadowDom: false, patterns, ...args });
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
    await test('a string value matching a value pattern is recorded at its key path', () => {
        setGlobals({ window: { creds: SECRET, safe: 'safe value here' } });
        const findings = walkWith({});
        assert.deepStrictEqual(
            findings.map((f) => f.location),
            ['creds']
        );
        assert.strictEqual(findings[0].finding_type, 'secret_value');
        assert.strictEqual(findings[0].source, 'js_walk');
    });

    await test('the depth cap stops the walk before deeper secrets', () => {
        const deep = { l1: { l2: { l3: { creds: SECRET } } } };
        setGlobals({ window: deep });
        assert.strictEqual(walkWith({ maxDepth: 2 }).length, 0);
        assert.deepStrictEqual(
            walkWith({ maxDepth: 3 }).map((f) => f.location),
            ['l1.l2.l3.creds']
        );
    });

    await test('circular references are visited once, not forever', () => {
        const a = { creds: SECRET };
        a.self = a;
        a.peer = { back: a };
        setGlobals({ window: { a } });
        const findings = walkWith({ maxDepth: 10 });
        assert.deepStrictEqual(
            findings.map((f) => f.location),
            ['a.creds']
        );
    });

    await test('shadow roots are penetrated: DOM content first, then script-attached keys', () => {
        const nestedShadow = new MockShadowRoot({ textNodes: ['inner text ' + SECRET] });
        const innerEl = new MockElement('span', { attrs: { 'data-x': SK_SECRET }, shadowRoot: nestedShadow });
        const outerShadow = new MockShadowRoot({ children: [innerEl], textNodes: ['outer text ' + SECRET] });
        outerShadow.creds = SECRET; // script-attached property: the key-walk half
        const host = new MockElement('div', { id: 'host', shadowRoot: outerShadow });
        setGlobals({ window: { host } });

        const findings = walkWith({ followShadowDom: true, maxDepth: 6 });
        assert.deepStrictEqual(
            findings.map((f) => f.location),
            [
                'host.shadowRoot.#text',
                'host.shadowRoot.span.@data-x',
                'host.shadowRoot.span.shadowRoot.#text',
                'host.shadowRoot.creds',
            ]
        );

        // followShadowDom off: the Node branch does not penetrate at all.
        setGlobals({ window: { host } });
        assert.strictEqual(walkWith({ maxDepth: 6 }).length, 0);
    });

    await test('same-origin iframes are walked under their src; cross-origin throws are skipped', () => {
        const frame = { src: 'https://example.com/frame', contentWindow: { creds: SECRET } };
        const crossOrigin = {
            src: 'https://other.example/x',
            get contentWindow() {
                throw new Error('SecurityError: cross-origin');
            },
        };
        setGlobals({ window: { safe: 'safe value here' }, iframes: [frame, crossOrigin] });
        const findings = walkWith({ followIframes: true });
        assert.deepStrictEqual(
            findings.map((f) => f.location),
            ['iframe[https://example.com/frame].creds']
        );

        setGlobals({ window: { safe: 'safe value here' }, iframes: [frame] });
        assert.strictEqual(walkWith({ followIframes: false }).length, 0);
    });

    await test('maxProps caps the keys walked per level', () => {
        setGlobals({ window: { a: 'safe value here', b: 'safe value too', creds: SECRET } });
        assert.strictEqual(walkWith({ maxProps: 2 }).length, 0);
        assert.deepStrictEqual(
            walkWith({ maxProps: 3 }).map((f) => f.location),
            ['creds']
        );
    });

    await test('number and boolean values are recorded under credential keys', () => {
        setGlobals({ window: { apiToken: 42, auth: true, count: 7 } });
        const findings = walkWith({});
        assert.deepStrictEqual(
            findings.map((f) => [f.location, f.finding_type, f.severity, f.value_preview]),
            [
                ['apiToken', 'secret_key', 'medium', '42'],
                ['auth', 'secret_key', 'medium', 'true'],
            ]
        );
    });

    await test('a getter that throws is skipped, the record continues', () => {
        setGlobals({
            window: {
                get boom() {
                    throw new Error('getter failed');
                },
                creds: SECRET,
            },
        });
        assert.deepStrictEqual(
            walkWith({}).map((f) => f.location),
            ['creds']
        );
    });

    await test('an object whose key enumeration throws is skipped', () => {
        const poisoned = new Proxy(
            { creds: SECRET },
            {
                ownKeys() {
                    throw new TypeError('no keys');
                },
            }
        );
        setGlobals({ window: { poisoned, creds: SECRET } });
        assert.deepStrictEqual(
            walkWith({}).map((f) => f.location),
            ['creds']
        );
    });

    await test('null and undefined iframe contentWindows are walked safely', () => {
        // src '' also pins the about:blank fallback label of the iframe path.
        const iframes = [{ src: '', contentWindow: null }, { contentWindow: undefined }];
        setGlobals({ window: { safe: 'safe value here' }, iframes });
        assert.deepStrictEqual(walkWith({ followIframes: true }), []);
    });

    await test('a throwing shadowRoot getter is guarded in both walk paths', () => {
        const poisonEl = new MockElement('span');
        Object.defineProperty(poisonEl, 'shadowRoot', {
            get() {
                throw new Error('SecurityError: cross-origin');
            },
        });
        const outer = new MockShadowRoot({ children: [poisonEl], textNodes: ['inner text ' + SECRET] });
        const host = new MockElement('div', { id: 'host', shadowRoot: outer });
        // host: the throw lands inside scanShadowDom's nested-shadow access;
        // loose: the same getter, reached from the key walk's Node branch.
        setGlobals({ window: { host, loose: poisonEl } });
        const findings = walkWith({ followShadowDom: true, maxDepth: 6 });
        assert.deepStrictEqual(
            findings.map((f) => f.location),
            ['host.shadowRoot.#text']
        );
    });

    await test('plain objects with a shadowRoot property are penetrated when enabled', () => {
        const inner = new MockShadowRoot({ textNodes: ['deep ' + SECRET] });
        setGlobals({ window: { wrapper: { shadowRoot: inner, creds: 'safe value here' } } });
        assert.deepStrictEqual(
            walkWith({ followShadowDom: true, maxDepth: 6 }).map((f) => f.location),
            ['wrapper.shadowRoot.#text']
        );

        // shadowRoot null: penetration is skipped, the object walks normally.
        setGlobals({ window: { box: { shadowRoot: null, creds: SECRET } } });
        assert.deepStrictEqual(
            walkWith({ followShadowDom: true }).map((f) => f.location),
            ['box.creds']
        );
    });

    await test('shadow scans skip non-text nodes, blank text and empty attributes', () => {
        class MixedRoot extends MockShadowRoot {
            get childNodes() {
                return [
                    { nodeType: 1, textContent: 'element node ' + SECRET },
                    { nodeType: 3, textContent: '   ' },
                    { nodeType: 3, textContent: 'real ' + SECRET },
                ];
            }
        }
        const mixed = new MixedRoot();
        const div = new MockElement('div', { attrs: { 'data-empty': '', 'data-ok': SK_SECRET } });
        const span = new MockElement('span', { id: 'inner', attrs: { 'data-x': 'safe attribute' } });
        mixed[K_CHILDREN] = [div, span];
        const host = new MockElement('div', { id: 'host', shadowRoot: mixed });
        setGlobals({ window: { host } });
        const findings = walkWith({ followShadowDom: true, maxDepth: 6 });
        assert.deepStrictEqual(
            findings.map((f) => f.location),
            ['host.shadowRoot.#text', 'host.shadowRoot.div.@data-ok']
        );
    });

    await test('the shadow scan respects the depth cap', () => {
        const inner = new MockShadowRoot({ textNodes: ['inner ' + SECRET] });
        const midEl = new MockElement('span', { shadowRoot: inner });
        const outer = new MockShadowRoot({ children: [midEl], textNodes: ['outer ' + SECRET] });
        const host = new MockElement('div', { id: 'host', shadowRoot: outer });
        setGlobals({ window: { host } });
        const findings = walkWith({ followShadowDom: true, maxDepth: 1 });
        assert.deepStrictEqual(
            findings.map((f) => f.location),
            ['host.shadowRoot.#text']
        );
    });

    await test('the shadow scan caps text nodes and elements at maxProps', () => {
        const root = new MockShadowRoot({ textNodes: ['safe one', 'safe two', 'safe ' + SECRET] });
        root[K_CHILDREN] = [
            new MockElement('a', { attrs: { 'data-x': 'safe' } }),
            new MockElement('b', { attrs: { 'data-x': 'safe' } }),
            new MockElement('c', { attrs: { 'data-x': SK_SECRET } }),
        ];
        const host = new MockElement('div', { id: 'host', shadowRoot: root });
        setGlobals({ window: { host } });
        assert.deepStrictEqual(walkWith({ followShadowDom: true, maxDepth: 6, maxProps: 2 }), []);
    });

    await test('walker runs with ShadowRoot and Node globals undefined', () => {
        setGlobals({ window: { box: { creds: SECRET } } });
        Object.defineProperty(globalThis, 'ShadowRoot', { value: undefined, configurable: true, writable: true });
        Object.defineProperty(globalThis, 'Node', { value: undefined, configurable: true, writable: true });
        assert.deepStrictEqual(
            walkWith({ followShadowDom: true }).map((f) => f.location),
            ['box.creds']
        );
    });

    await test('high-entropy values fire the gated and opaque entropy tiers', () => {
        // 20 distinct alphanumerics: H ≈ 4.32 — above the 4.0 threshold,
        // below the 5.5 strong margin, so both tiers land on the floor
        // bucket of their confidence pair.
        const HIGHENT = 'Xk9mQ2vL7zR4nB8wY5tG';
        setGlobals({ window: { apiSecret: HIGHENT, blob: HIGHENT } });
        const findings = walkWith({});
        assert.deepStrictEqual(
            findings.map((f) => [f.location, f.finding_type, f.confidence, f.severity]),
            [
                ['apiSecret', 'secret_key', 0.5, 'medium'],
                ['apiSecret', 'secret_value', 0.6, 'high'],
                ['blob', 'secret_value', 0.4, 'medium'],
            ]
        );
        assert.strictEqual(findings[1].matched_pattern, 'entropy');
        assert.strictEqual(findings[2].matched_pattern, 'entropy_opaque');

        // Same entropy, not token-shaped, ordinary key: stays quiet.
        setGlobals({ window: { note: 'Xk9$mQ2!vL7&zR4*nB8' } });
        assert.deepStrictEqual(walkWith({}), []);

        // H = log2(48) ≈ 5.58 clears the 4.0 + 1.5 strong margin: both
        // tiers land on the ceiling bucket of their confidence pair.
        const H48 = 'A1B2C3D4E5F6G7H8I9J0KLMNOPQRSTUVWXYZabcdefghijkl';
        setGlobals({ window: { apiSecret: H48, blob: H48 } });
        const strong = walkWith({});
        assert.deepStrictEqual(
            strong.map((f) => [f.location, f.finding_type, f.confidence]),
            [
                ['apiSecret', 'secret_key', 0.5],
                ['apiSecret', 'secret_value', 0.8],
                ['blob', 'secret_value', 0.6],
            ]
        );
    });

    await test('percent-, base64- and JSON-encoded secrets are found in decoded views', () => {
        setGlobals({
            window: {
                pct: '%41KIAIOSFODNN7EXAMPLE',
                badpct: '%ZZ', // malformed escape: decode yields nothing
                b64: B64_SECRET,
                badb64: '//79', // valid base64, bytes are not valid UTF-8
                json: '{"note":"AKIAIOSFODNN7EXAMPLE","n":42}',
                jsonstr: '"AKIAIOSFODNN7EXAMPLE"',
                jsonbad: '{"broken":', // invalid JSON: no views
                jsonarr: '["AKIAIOSFODNN7EXAMPLE"]',
            },
        });
        assert.deepStrictEqual(
            walkWith({}).map((f) => f.location),
            ['pct', 'b64', 'json', 'jsonstr', 'jsonarr']
        );
    });

    await test('base64 views decoding to non-text are dropped', () => {
        // SOH and DEL are control characters; tab, CR and LF are the
        // tolerated exceptions and decode to harmless short views.
        setGlobals({ window: { soh: 'QQFC', del: 'QX8=', tab: 'QQlC', cr: 'QQ1C', lf: 'QQpC' } });
        assert.deepStrictEqual(walkWith({}), []);
    });

    await test('json leaf collection is capped by depth and leaf count', () => {
        // The secret sits at leaf depth 2 (found); the depth-4 branch is
        // pruned, and a 65th leaf — base64-encoded so only leaf extraction
        // can reveal it — is dropped by the leaf cap.
        const deep = JSON.stringify({ a: { b: SECRET, c: { d: { e: { f: 'x' } } } } });
        const many = {};
        for (let i = 0; i < 64; i++) many['k' + i] = 'safe value ' + i;
        many.last = B64_SECRET;
        setGlobals({ window: { deep, capped: JSON.stringify(many) } });
        assert.deepStrictEqual(
            walkWith({}).map((f) => f.location),
            ['deep']
        );
    });

    await test('a placeholder-demoted raw value still entropy-scans its decoded views', () => {
        const pats = { ...patterns, placeholderPatterns: ['^%41'] };
        // Raw view matches the placeholder pattern and is demoted; the
        // percent-decoded view (H ≈ 4.39) then reaches the opaque tier.
        setGlobals({ window: { blob: '%41Xk9mQ2vL7zR4nB8wY5tG' } });
        const findings = walkWith({ patterns: pats });
        assert.deepStrictEqual(
            findings.map((f) => [f.finding_type, f.severity, f.matched_pattern]),
            [
                ['secret_placeholder', 'info', '^%41'],
                ['secret_value', 'medium', 'entropy_opaque'],
            ]
        );
    });

    await test('exclusion patterns suppress findings before any tier', () => {
        const pats = { ...patterns, exclusions: ['(?i)example'] };
        setGlobals({ window: { creds: SECRET, apiToken: SECRET } });
        assert.deepStrictEqual(walkWith({ patterns: pats }), []);
    });

    await test('an invalid pattern is skipped with a warning, the walk continues', () => {
        const pats = { ...patterns, keyPatterns: ['[bad(', ...patterns.keyPatterns] };
        const errors = [];
        const origError = console.error;
        console.error = (...args) => errors.push(args);
        try {
            setGlobals({ window: { creds: SECRET } });
            assert.deepStrictEqual(
                walkWith({ patterns: pats }).map((f) => f.location),
                ['creds']
            );
        } finally {
            console.error = origError;
        }
        assert.strictEqual(errors.length, 1);
        assert.match(String(errors[0][0]), /Skipping invalid pattern/);
    });

    await test('an incomplete pattern config fails loudly', () => {
        setGlobals({ window: {} });
        assert.throws(() => walkWith({ patterns: undefined }), /config is missing/);
    });

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
