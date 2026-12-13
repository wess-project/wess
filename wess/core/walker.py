"""JS object graph traversal + secret matching bridge.

The traversal and the secret matching both run *inside the browser* via
``page.evaluate()``. The traversal itself is the shipped JS asset
``wess/core/walker.js`` — a bare arrow-function expression like every
probe asset, node-tested by ``tests/node/walker.test.js``; the matcher
source (``secret_matcher.js``) is spliced into it through the shared
splice contract (:mod:`wess.core.scanner.probe_assets`), so the two stay
in sync automatically. Only matched Finding objects (value truncated to
<= preview_limit chars) cross the IPC boundary; non-matching values never leave the
browser.

Shadow-root penetration (``follow_shadow_dom``) covers both halves of a
ShadowRoot: its script-attached JS properties (the ordinary key walk) and
its DOM content — element attributes, text nodes, and nested open shadow
roots — which a key walk alone never reaches because ``Object.keys()`` on
a ShadowRoot is empty.
"""

from __future__ import annotations

import json
from pathlib import Path

from playwright.async_api import Page

from wess.config.defaults import read_text
from wess.config.engine_models import SecretPatterns
from wess.config.user_models import WalkerConfig
from wess.core.scanner.probe_assets import splice
from wess.core.scanner.secret_match import RawFinding, patterns_payload
from wess.utils.logging import get_logger

log = get_logger("walker")

_WALKER_JS_PATH = Path(__file__).parent / "walker.js"


def build_walker_script() -> str:
    """Return the full walker script with the matcher body spliced in.

    The walker asset (``wess/core/walker.js``) is a bare arrow-function
    expression like every probe asset: read through the cached
    shipped-asset reader, trailing ``;`` dropped, and the matcher body
    inlined at the ``__MATCHER_BODY__`` marker through the shared splice
    contract (:func:`wess.core.scanner.probe_assets.splice`) — the walker
    splices the matcher only.  A missing file is a
    :class:`wess.config.defaults.ConfigError` instead of a bare ``OSError``
    and later walks reuse the memoized text.
    """
    walker_js = read_text(_WALKER_JS_PATH, label="Walker script", cached=True).strip()
    return splice(walker_js.removesuffix(";"), asset="walker script")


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
