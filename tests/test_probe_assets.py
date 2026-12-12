"""Unit tests for the shared matcher-splice contract (core/scanner/probe_assets.py).

The contract the walker and every spliced storage probe share: the
matcher's export line is stripped and its body inlined at the
``__MATCHER_BODY__`` marker, with fail-fast errors naming the asset when
either half of the contract is broken.
"""

from __future__ import annotations

import pytest

from wess.config.defaults import ConfigError
from wess.core.scanner import probe_assets


class TestMatcherBody:
    def test_body_carries_build_matcher_without_the_export_line(self) -> None:
        body = probe_assets.matcher_body()
        assert "function buildMatcher" in body
        assert "module.exports" not in body

    def test_missing_export_line_fails_fast_naming_the_asset(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A prettier reformat or an export-list change must not silently
        # ship a probe that matches nothing.
        monkeypatch.setattr(
            probe_assets,
            "read_text",
            lambda *_args, **_kwargs: "function buildMatcher(p) { return p; }",
        )
        with pytest.raises(ConfigError, match="secret_matcher\\.js"):
            probe_assets.matcher_body()


class TestSplice:
    def test_marker_is_replaced_by_the_body(self) -> None:
        out = probe_assets.splice("const m = { a: 1 };\n__MATCHER_BODY__;\nreturn m;", asset="test asset")
        assert "__MATCHER_BODY__" not in out
        assert "function buildMatcher" in out
        assert "const m = { a: 1 };" in out
        assert "module.exports" not in out

    def test_missing_marker_fails_fast_naming_the_asset(self) -> None:
        with pytest.raises(ConfigError, match="test asset"):
            probe_assets.splice("const m = {};", asset="test asset")
