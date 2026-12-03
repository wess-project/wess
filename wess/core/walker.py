"""JS object graph traversal + secret matching bridge.

The traversal and the secret matching both run *inside the browser* via
``page.evaluate()``. The matcher source (``secret_matcher.js``) is read through
the cached shipped-asset reader (:func:`wess.config.defaults.read_text`) on the
first walk and spliced into the walker script string, so the two stay in sync
automatically. Only matched Finding objects (value truncated to <=80 chars)
cross the IPC boundary; non-matching values never leave the browser.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from playwright.async_api import Page

from wess.config.defaults import read_text
from wess.config.models import SecretPatterns, WalkerConfig
from wess.utils.logging import get_logger

log = get_logger("walker")

#: The matcher the walker splices in; read lazily on the first walk, so an
#: unused module does not pay for the file read (see :func:`build_walker_script`).
_MATCHER_JS_PATH = Path(__file__).parent / "scanner" / "secret_matcher.js"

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

    function walk(obj, path, depth) {
        if (depth > maxDepth) return;
        if (obj === null || obj === undefined) return;
        if (visited.has(obj)) return;  // circular ref guard
        visited.add(obj);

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
                    // Don't descend into the DOM tree itself, but do
                    // penetrate open shadow roots. Reading shadowRoot can
                    // throw SecurityError on cross-origin frames; skip.
                    if (followShadowDom) {
                        let root;
                        try { root = val.shadowRoot; } catch { root = null; }
                        if (root) walk(root, fullKey + '.shadowRoot', depth + 1);
                    }
                    continue;
                }
                if (followShadowDom) {
                    let root;
                    try { root = val.shadowRoot; } catch { root = null; }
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

    The matcher module's ``module.exports`` line is stripped so the body
    (function declarations + ``buildMatcher``) can be inlined into the
    walker's top-level scope.  The source is read on the first call through the
    cached shipped-asset reader, so a missing file is a
    :class:`wess.config.defaults.ConfigError` instead of a bare ``OSError``, and
    later walks reuse the memoized text.
    """
    matcher_js = read_text(_MATCHER_JS_PATH, label="Matcher script", cached=True)
    matcher_body = matcher_js.replace("module.exports = { buildMatcher };", "").strip()
    return _WALKER_TEMPLATE.replace("__MATCHER_BODY__", matcher_body)


def _patterns_payload(secrets: SecretPatterns) -> dict[str, Any]:
    return {
        "keyPatterns": list(secrets.key_patterns),
        "valuePatterns": list(secrets.value_patterns),
        "exclusions": list(secrets.exclusions),
        "entropyThreshold": secrets.entropy_threshold,
        "entropyMinLength": secrets.entropy_min_length,
    }


async def walk_and_match(page: Page, walker_cfg: WalkerConfig, secret_cfg: SecretPatterns) -> list[dict[str, Any]]:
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
            "patterns": _patterns_payload(secret_cfg),
        }
    )
    raw = await page.evaluate(f"({script})({args})")
    findings = raw if isinstance(raw, list) else []
    log.info("JS walk complete: %d finding(s)", len(findings))
    return findings


__all__ = ["build_walker_script", "walk_and_match"]
