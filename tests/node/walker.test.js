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

    console.log(`\n${passed} test(s) passed${failed ? `, ${failed} FAILED` : ''}`);
    if (failed) process.exitCode = 1;
}

main();
