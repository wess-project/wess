"""Unit tests for the walker bridge (core/walker.py) with a mocked Playwright page.

No browser is launched: page.evaluate is an AsyncMock that records the
script string and returns canned findings.

Coverage decision: the assembled walker script (asset ``wess/core/walker.js``)
has two runtime guards.  ``tests/node/walker.test.js`` runs it against a
minimal DOM/window mock — depth cap, circular refs, shadow-root
penetration, iframe following, attribute/text-node recording — and the
integration slice (``tests/test_integration.py``) scans real pages through
the real script in Chromium.  The string-level pins below keep the splice
contract honest on the Python side: matcher body inlined, export line
stripped, shadow-root guards present in the assembled asset.

Background on the shadow-root logic (measured against the assembled
script in Chromium, 2026-12-12):

- ``Object.keys`` on a ``ShadowRoot`` is empty, so the key walk alone never
  reaches shadow content.  The walker compensates with ``scanShadowDom``:
  shadow-root penetration also scans element attributes (``.@name``
  location segments), text nodes (``.#text``), and nested open shadow
  roots, under the same ``maxProps`` per-level budget and ``maxDepth``
  bound as the key walk.  The integration slice covers it with
  ``nested_shadow.html`` (canaries in both halves at two nested levels).
- The ``shadow.html`` fixture keeps its canary on ``window``: it pins the
  followShadowDom wiring, not shadow-content traversal.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

from helpers import make_secrets

from wess.config.user_models import WalkerConfig
from wess.core.walker import build_walker_script, walk_and_match


def walker_cfg(**overrides: Any) -> WalkerConfig:
    return WalkerConfig._from_default_config(overrides)


def make_page(findings: list[dict[str, Any]] | None = None) -> AsyncMock:
    page = AsyncMock()
    page.evaluate = AsyncMock(return_value=findings if findings is not None else [])
    return page


class TestBuildWalkerScript:
    """Pin the splice contract of the generated script: string-level
    assertions against the assembled ``walker.js`` asset (matcher body,
    shadow-root guards, entropy function) that ``build_walker_script``
    embeds in browser probes.  The emitted JavaScript's behavior itself
    is covered by ``tests/node/*.test.js`` and the integration suite.
    """

    def test_script_contains_matcher_body(self) -> None:
        script = build_walker_script()
        # The matcher's buildMatcher function must be inlined
        assert "function buildMatcher" in script
        # The module.exports line must be stripped
        assert "module.exports" not in script

    def test_script_is_valid_function_expression(self) -> None:
        script = build_walker_script()
        # The asset is an IIFE-style function expression behind its header
        # comment: ({...}) => {...}
        assert "({ maxDepth, maxProps, followIframes, followShadowDom, patterns }) => {" in script
        assert "const matcher = buildMatcher(patterns)" in script

    def test_script_contains_walker_logic(self) -> None:
        script = build_walker_script()
        assert "WeakSet" in script
        assert "instanceof Node" in script
        assert "shadowRoot" in script
        assert "querySelectorAll('iframe')" in script

    def test_shadow_root_access_is_guarded(self) -> None:
        # Reading shadowRoot on a cross-origin frame throws SecurityError;
        # every shadow-root access in the walker goes through one guard.
        script = build_walker_script()
        assert script.count("return obj.shadowRoot;") == 1
        assert script.count("getShadowRoot(") == 4  # definition + 3 call sites

    def test_script_scans_shadow_dom_content(self) -> None:
        # A ShadowRoot's own JS keys are empty: penetration must reach its
        # DOM content (attributes, text nodes, nested roots) explicitly.
        script = build_walker_script()
        assert "function scanShadowDom" in script
        assert "obj instanceof ShadowRoot" in script
        assert "el.attributes" in script
        assert "node.nodeType !== 3" in script
        assert "'.@' + attr.name" in script
        assert "'.#text'" in script

    def test_script_contains_entropy_function(self) -> None:
        script = build_walker_script()
        assert "function entropy" in script


class TestWalkAndMatch:
    async def test_passes_config_to_evaluate(self) -> None:
        page = make_page()
        cfg = walker_cfg(max_depth=5, max_properties_per_level=100, follow_iframes=False, follow_shadow_dom=False)
        await walk_and_match(page, cfg, make_secrets())

        assert page.evaluate.call_count == 1
        call_arg = page.evaluate.call_args.args[0]
        # The script contains the serialized config
        assert '"maxDepth": 5' in call_arg
        assert '"maxProps": 100' in call_arg
        assert '"followIframes": false' in call_arg
        assert '"followShadowDom": false' in call_arg
        assert '"keyPatterns"' in call_arg
        assert '"valuePatterns"' in call_arg
        assert '"placeholderPatterns"' in call_arg

    async def test_returns_findings_list(self) -> None:
        findings = [
            {
                "finding_type": "secret_value",
                "severity": "high",
                "confidence": 0.9,
                "location": "window.apiKey",
                "detail": "Value matches known secret format",
                "value_preview": "AKIAIOSFODNN7EXAMPLE",
                "matched_pattern": "AKIA[A-Z0-9]{16}",
                "source": "js_walk",
            }
        ]
        page = make_page(findings)
        result = await walk_and_match(page, walker_cfg(), make_secrets())
        assert result == findings

    async def test_returns_empty_list_when_no_findings(self) -> None:
        page = make_page([])
        result = await walk_and_match(page, walker_cfg(), make_secrets())
        assert result == []

    async def test_returns_empty_list_on_non_list_result(self) -> None:
        page = make_page()
        page.evaluate = AsyncMock(return_value="unexpected string")
        result = await walk_and_match(page, walker_cfg(), make_secrets())
        assert result == []

    async def test_custom_exclusions_passed_through(self) -> None:
        page = make_page()
        secrets = make_secrets(exclusions=["placeholder"])
        await walk_and_match(page, walker_cfg(), secrets)
        call_arg = page.evaluate.call_args.args[0]
        assert '"exclusions": ["placeholder"]' in call_arg

    async def test_entropy_threshold_passed_through(self) -> None:
        page = make_page()
        secrets = make_secrets(entropy_threshold=5.0, entropy_min_length=20, preview_limit=64)
        await walk_and_match(page, walker_cfg(), secrets)
        call_arg = page.evaluate.call_args.args[0]
        assert '"entropyThreshold": 5.0' in call_arg
        assert '"entropyMinLength": 20' in call_arg
        assert '"previewLimit": 64' in call_arg
