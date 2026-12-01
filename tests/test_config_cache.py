"""Unit tests for the cache config section (CacheConfig + default.yaml parity)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from wess.cli.config import CacheConfig, ConfigError, load_config


class TestCacheConfigModel:
    def test_sentinel_defaults(self) -> None:
        cfg = CacheConfig()
        assert cfg.db_path == Path("./DO_NOT_USE")
        assert cfg.nvd_api_key == ""
        assert cfg.sync_timeout_seconds == 1

    def test_valid_values(self) -> None:
        cfg = CacheConfig(db_path=Path("/tmp/cache.db"), nvd_api_key="abc123", sync_timeout_seconds=120)
        assert cfg.db_path == Path("/tmp/cache.db")
        assert cfg.nvd_api_key == "abc123"
        assert cfg.sync_timeout_seconds == 120

    def test_timeout_must_be_positive(self) -> None:
        with pytest.raises(ValidationError):
            CacheConfig(sync_timeout_seconds=0)
        with pytest.raises(ValidationError):
            CacheConfig(sync_timeout_seconds=-1)

    def test_extra_fields_rejected(self) -> None:
        with pytest.raises(ValidationError):
            CacheConfig(unknown_field="x")  # type: ignore[call-arg]

    def test_db_path_expands_user(self) -> None:
        # Scan and sync must open the same file: ~ resolves at the model.
        cfg = CacheConfig(db_path=Path("~/.wess/cve_cache.db"))
        assert cfg.db_path == Path.home() / ".wess/cve_cache.db"
        assert "~" not in str(cfg.db_path)


class TestDefaultConfigParity:
    """The _check_section parity check must pass for the cache section."""

    def test_cache_section_in_default_yaml(self) -> None:
        # load_config(None, ...) reads default.yaml and validates all sections.
        cfg = load_config(None, {"target_url": "https://example.com"})
        assert isinstance(cfg.cache, CacheConfig)
        assert cfg.cache.db_path == Path.home() / ".wess/cve_cache.db"  # ~ is expanded
        assert cfg.cache.nvd_api_key == ""
        assert cfg.cache.sync_timeout_seconds == 60

    def test_cache_section_fields_match_model(self) -> None:
        # This would raise ConfigError if default.yaml and CacheConfig drift.
        load_config(None, {"target_url": "https://example.com"})


class TestCacheConfigOverrides:
    def test_db_path_override(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com", "cache": {"db_path": "/tmp/custom.db"}})
        assert cfg.cache.db_path == Path("/tmp/custom.db")

    def test_nvd_api_key_override(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com", "cache": {"nvd_api_key": "key123"}})
        assert cfg.cache.nvd_api_key == "key123"

    def test_sync_timeout_override(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com", "cache": {"sync_timeout_seconds": 300}})
        assert cfg.cache.sync_timeout_seconds == 300

    def test_invalid_timeout_rejected(self) -> None:
        with pytest.raises((ConfigError, ValidationError)):
            load_config(None, {"target_url": "https://example.com", "cache": {"sync_timeout_seconds": 0}})
