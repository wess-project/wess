"""JS object graph traversal + secret matching bridge.

The traversal and the secret matching both run *inside the browser* via
``page.evaluate()``. The matcher source (``secret_matcher.js``) is spliced
into the walker script string through the shared splice contract
(:mod:`wess.core.scanner.probe_assets`), so the two stay in sync
automatically. Only matched Finding objects (value truncated to <=80 chars)
cross the IPC boundary; non-matching values never leave the browser.

Shadow-root penetration (``follow_shadow_dom``) covers both halves of a
ShadowRoot: its script-attached JS properties (the ordinary key walk) and
its DOM content — element attributes, text nodes, and nested open shadow
roots — which a key walk alone never reaches because ``Object.keys()`` on
a ShadowRoot is empty.
"""

from __future__ import annotations

import json

from playwright.async_api import Page

from wess.config.engine_models import SecretPatterns
from wess.config.user_models import WalkerConfig
from wess.core.scanner.probe_assets import splice
from wess.core.scanner.secret_match import RawFinding, patterns_payload
from wess.utils.logging import get_logger

log = get_logger("walker")

# The walker body. Runs inside the browser. Receives maxDepth, maxProps,
# followIframes, followShadowDom and patterns. The matcher body is spliced
# in at the marked line by build_walker_script().
_WALKER_TEMPLATE = """\
({ maxDepth, maxProps, followIframes, followShadowDom, patterns }) => {
    // --- inlined from core/scanner/secret_matcher.js ---
    __MATCHER_BODY__
    const matcher = buildMatcher(patterns);
    const { matchRecord, entropy } = matcher;

    const findings = [];
    const visited = new WeakSet();

    function recordFinding(key, value, type, ent, path) {
        for (const f of matchRecord(key, value, type, ent)) {
            f.location = path;
            findings.push(f);
        }
    }

    // Reading .shadowRoot can throw SecurityError on cross-origin frames;
    // every shadow-root access in the walker goes through this guard.
    function getShadowRoot(obj) {
        try { return obj.shadowRoot; } catch { return null; }
    }

    // Shadow-root DOM content scan. Object.keys() on a ShadowRoot is empty —
    // its content lives in the DOM tree, which the JS key walk never sees —
    // so penetration reaches element attributes (location segment
    // ``.@name``), text nodes (``.#text``), and nested open shadow roots
    // here. Budget: at most maxProps elements (and text nodes) per level —
    // the same coarse per-level budget the key walk uses — bounded by
    // maxDepth. The attribute's own name is the record key, so key patterns
    // match against attribute names (e.g. data-token).
    function scanShadowDom(root, path, depth) {
        if (depth > maxDepth) return;

        // Direct text nodes of this root (or element).
        const childNodes = root.childNodes;
        for (let i = 0; i < childNodes.length && i < maxProps; i++) {
            const node = childNodes[i];
            if (node.nodeType !== 3) continue;  // Node.TEXT_NODE
            const text = node.textContent;
            if (text.trim() === '') continue;
            recordFinding('text', text, 'string', entropy(text), path + '.#text');
        }

        // Element children: attributes, their own subtree, nested shadow roots.
        const children = root.children;
        for (let i = 0; i < children.length && i < maxProps; i++) {
            const el = children[i];
            const seg = path + '.' + el.tagName.toLowerCase() + (el.id ? '#' + el.id : '');
            const attrs = el.attributes;
            for (let j = 0; j < attrs.length; j++) {
                const attr = attrs[j];
                if (!attr.value) continue;
                recordFinding(attr.name, attr.value, 'string', entropy(attr.value), seg + '.@' + attr.name);
            }
            scanShadowDom(el, seg, depth + 1);
            const nested = getShadowRoot(el);
            if (nested) walk(nested, seg + '.shadowRoot', depth + 1);
        }
    }

    function walk(obj, path, depth) {
        if (depth > maxDepth) return;
        if (obj === null || obj === undefined) return;
        if (visited.has(obj)) return;  // circular ref guard
        visited.add(obj);

        // A ShadowRoot's own JS keys are empty: scan its DOM content before
        // the key walk (which still picks up script-attached properties).
        if (typeof ShadowRoot !== 'undefined' && obj instanceof ShadowRoot) {
            scanShadowDom(obj, path, depth);
        }

        let keys;
        try { keys = Object.keys(obj); } catch { return; }
        if (keys.length > maxProps) keys = keys.slice(0, maxProps);

        for (const key of keys) {
            const fullKey = path ? `${path}.${key}` : key;
            let val;
            try { val = obj[key]; } catch { continue; }

            if (typeof val === 'string') {
                recordFinding(key, val, 'string', entropy(val), fullKey);
            } else if (typeof val === 'number' || typeof val === 'boolean') {
                recordFinding(key, String(val), typeof val, 0, fullKey);
            } else if (typeof val === 'object' && val !== null) {
                if (typeof Node !== 'undefined' && val instanceof Node) {
                    // Don't descend into the light DOM tree itself, but do
                    // penetrate open shadow roots — scanShadowDom covers
                    // their DOM content. Cross-origin reads throw and are
                    // caught by getShadowRoot.
                    if (followShadowDom) {
                        const root = getShadowRoot(val);
                        if (root) walk(root, fullKey + '.shadowRoot', depth + 1);
                    }
                    continue;
                }
                if (followShadowDom) {
                    const root = getShadowRoot(val);
                    if (root) walk(root, fullKey + '.shadowRoot', depth + 1);
                }
                walk(val, fullKey, depth + 1);
            }
        }
    }

    walk(window, '', 0);

    // Iframes (same-origin only; cross-origin access throws and is caught)
    if (followIframes) {
        for (const iframe of document.querySelectorAll('iframe')) {
            try {
                walk(iframe.contentWindow, 'iframe[' + (iframe.src || 'about:blank') + ']', 0);
            } catch (e) { /* cross-origin: skip */ }
        }
    }

    return findings;
}
"""


def build_walker_script() -> str:
    """Return the full walker script with the matcher body spliced in.

    The splice contract — export line stripped, body inlined at the
    ``__MATCHER_BODY__`` marker — lives in
    :func:`wess.core.scanner.probe_assets.splice`, shared with the storage
    probes; the matcher source is read through the cached shipped-asset
    reader on the first walk, so a missing file is a
    :class:`wess.config.defaults.ConfigError` instead of a bare ``OSError``
    and later walks reuse the memoized text.
    """
    return splice(_WALKER_TEMPLATE, asset="walker script")


async def walk_and_match(page: Page, walker_cfg: WalkerConfig, secret_cfg: SecretPatterns) -> list[RawFinding]:
    """Execute traversal + secret matching in-browser.

    Returns a list of raw finding dicts (one per matched record).
    Non-matching values never leave the browser.
    """
    script = build_walker_script()
    args = json.dumps(
        {
            "maxDepth": walker_cfg.max_depth,
            "maxProps": walker_cfg.max_properties_per_level,
            "followIframes": walker_cfg.follow_iframes,
            "followShadowDom": walker_cfg.follow_shadow_dom,
            "patterns": patterns_payload(secret_cfg),
        }
    )
    raw = await page.evaluate(f"({script})({args})")
    findings = raw if isinstance(raw, list) else []
    log.info("JS walk complete: %d finding(s)", len(findings))
    return findings


__all__ = ["build_walker_script", "walk_and_match"]
