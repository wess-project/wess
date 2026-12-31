"""Unit tests for the shared splice contract (core/scanner/probe_assets.py).

The contract the walker and every spliced storage probe share: each
asset's export line is stripped and its body inlined at its marker — the
matcher at ``__MATCHER_BODY__``, the shared helpers at
``__PROBE_HELPERS__`` (narrowed to the declarations the probe source
references, so no bundle ships an unreachable helper) — with fail-fast
errors naming the asset when any half of the contract is broken.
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


class TestHelpersBody:
    def test_body_carries_the_helpers_without_the_export_line(self) -> None:
        body = probe_assets.helpers_body()
        for name in ("compilePattern", "envelope", "pushAt", "readBlobSlice", "readBodyExcerpt"):
            assert f"function {name}" in body
        assert "module.exports" not in body

    def test_missing_export_line_fails_fast_naming_the_asset(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A prettier reformat or an export-list change must not silently
        # ship a probe that reads bodies uncapped or stamps unattached findings.
        monkeypatch.setattr(
            probe_assets,
            "read_text",
            lambda *_args, **_kwargs: "function pushAt(findings, list, location) {}",
        )
        with pytest.raises(ConfigError, match="probe_helpers\\.js"):
            probe_assets.helpers_body()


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

    def test_helpers_are_spliced_at_their_marker(self) -> None:
        out = probe_assets.splice(
            "__MATCHER_BODY__;\n__PROBE_HELPERS__;\npushAt(findings, [], 'loc');", asset="test asset", helpers=True
        )
        # The marker as a statement is gone; the inlined header comment may
        # still name it (the assertion checks the leftover-identifier form).
        assert "__PROBE_HELPERS__;" not in out
        assert "function pushAt" in out
        assert "module.exports" not in out

    def test_missing_helpers_marker_fails_fast_naming_the_asset(self) -> None:
        # A value-bearing probe whose builder asks for the helpers but whose
        # asset carries no marker would ship without pushAt/readBodyExcerpt.
        with pytest.raises(ConfigError, match="test asset"):
            probe_assets.splice("__MATCHER_BODY__;", asset="test asset", helpers=True)

    def test_unhonored_helpers_marker_fails_fast_naming_the_asset(self) -> None:
        # The reverse drift: an asset carrying the marker whose builder does
        # not splice the helpers would ship the marker as a bare identifier.
        with pytest.raises(ConfigError, match="test asset"):
            probe_assets.splice("__MATCHER_BODY__;\n__PROBE_HELPERS__;", asset="test asset")


class TestPruneHelpers:
    def test_only_referenced_declarations_are_spliced(self) -> None:
        # A probe calling pushAt and envelope ships neither compilePattern
        # nor the blob/body readers — the dead declarations the whole-body
        # splice used to carry into every value-bearing bundle.
        out = probe_assets.splice(
            "__MATCHER_BODY__;\n__PROBE_HELPERS__;\npushAt(findings, [], 'loc');\nreturn envelope(findings, stats, false);",
            asset="test asset",
            helpers=True,
        )
        assert "function pushAt" in out
        assert "function envelope" in out
        assert "function compilePattern" not in out
        assert "function readBlobSlice" not in out
        assert "function readBodyExcerpt" not in out

    def test_a_kept_helper_never_loses_a_callee(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Transitive closure: the probe references only pushAt, but the
        # synthetic pushAt body calls readBlobSlice — both must ship.
        monkeypatch.setattr(
            probe_assets,
            "helpers_body",
            lambda: (
                "function pushAt(findings, list, location) { return readBlobSlice(list, location); }\n"
                "function readBlobSlice(blob, maxBytes) { return null; }"
            ),
        )
        out = probe_assets.splice(
            "__MATCHER_BODY__;\n__PROBE_HELPERS__;\npushAt(findings, [], 'loc');", asset="test asset", helpers=True
        )
        assert "function pushAt" in out
        assert "function readBlobSlice" in out

    def test_an_asset_without_declarations_splices_verbatim(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Defensive: a helpers body with no top-level declaration has
        # nothing to prune and is spliced as-is rather than dropped.
        monkeypatch.setattr(probe_assets, "helpers_body", lambda: "// header only\n")
        out = probe_assets.splice("__MATCHER_BODY__;\n__PROBE_HELPERS__;", asset="test asset", helpers=True)
        assert "// header only" in out
