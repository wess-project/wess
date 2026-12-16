"""Unit tests for the shipped-config helpers in ``wess/config/defaults.py``:
violation formatting and the text-asset read cache."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import BaseModel, ValidationError, field_validator

from wess.config.defaults import ConfigError, default_section, format_violations, read_text, reset_config_caches


class TestFormatViolations:
    def test_non_validation_error_passes_through(self) -> None:
        assert format_violations(ValueError("boom")) == ["boom"]

    def test_one_line_per_violation(self) -> None:
        class _M(BaseModel):
            a: int
            b: str

        with pytest.raises(ValidationError) as exc_info:
            _M.model_validate({"a": "not-an-int", "b": 5})
        lines = format_violations(exc_info.value)
        assert len(lines) == 2
        assert lines[0].startswith("a: ")
        assert lines[1].startswith("b: ")

    def test_value_error_uses_the_custom_message(self) -> None:
        class _M(BaseModel):
            x: int  # noqa: V107 — pydantic reads the field via model_validate()

            @field_validator("x")
            @classmethod
            def _positive(cls, v: int) -> int:
                if v <= 0:
                    raise ValueError("x must be positive")
                return v

        with pytest.raises(ValidationError) as exc_info:
            _M.model_validate({"x": -1})
        assert format_violations(exc_info.value) == ["x: x must be positive"]


class TestReadTextCache:
    def test_cached_read_memoizes_until_reset(self, tmp_path: Path) -> None:
        asset = tmp_path / "asset.js"
        asset.write_text("v1", encoding="utf-8")
        assert read_text(asset, label="Asset", cached=True) == "v1"
        asset.write_text("v2", encoding="utf-8")
        # Still the cached first read: the second call does not hit the file.
        assert read_text(asset, label="Asset", cached=True) == "v1"
        reset_config_caches()
        assert read_text(asset, label="Asset", cached=True) == "v2"

    def test_uncached_read_always_hits_the_file(self, tmp_path: Path) -> None:
        asset = tmp_path / "asset.js"
        asset.write_text("v1", encoding="utf-8")
        assert read_text(asset, label="Asset") == "v1"
        asset.write_text("v2", encoding="utf-8")
        assert read_text(asset, label="Asset") == "v2"

    def test_missing_file_names_the_label_and_path(self, tmp_path: Path) -> None:
        missing = tmp_path / "nope.js"
        with pytest.raises(ConfigError, match=r"Asset file not found"):
            read_text(missing, label="Asset", cached=True)


class TestDefaultSection:
    """default_section walks the shipped default.yaml: a missing path or a
    non-mapping leaf is a hard ConfigError, never a silent default."""

    def test_missing_section_path_raises(self) -> None:
        with pytest.raises(ConfigError, match="missing mandatory section"):
            default_section("no.such.section")

    def test_scalar_leaf_raises(self) -> None:
        # timeout_seconds is a top-level scalar in the shipped defaults:
        # asking for it as a section names a mapping expectation, hard error.
        with pytest.raises(ConfigError, match="must be a mapping"):
            default_section("timeout_seconds")
