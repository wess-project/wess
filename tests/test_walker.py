"""Unit tests for the walker bridge (core/walker.py) with a mocked Playwright page.

No browser is launched: page.evaluate is an AsyncMock that records the
script string and returns canned findings.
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
    assertions against the Python-side JS template (matcher body,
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
        # The script is an IIFE-style function expression: ({...}) => {...}
        assert script.startswith("({ maxDepth, maxProps")
        assert "const matcher = buildMatcher(patterns)" in script

    def test_script_contains_walker_logic(self) -> None:
        script = build_walker_script()
        assert "WeakSet" in script
        assert "instanceof Node" in script
        assert "shadowRoot" in script
        assert "querySelectorAll('iframe')" in script

    def test_shadow_root_access_is_guarded(self) -> None:
        # Reading shadowRoot on a cross-origin frame throws SecurityError;
        # every access in the walker must be wrapped in try/catch.
        script = build_walker_script()
        assert script.count("try { root = val.shadowRoot; } catch { root = null; }") == 2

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
        secrets = make_secrets(entropy_threshold=5.0, entropy_min_length=20)
        await walk_and_match(page, walker_cfg(), secrets)
        call_arg = page.evaluate.call_args.args[0]
        assert '"entropyThreshold": 5.0' in call_arg
        assert '"entropyMinLength": 20' in call_arg
