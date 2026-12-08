"""Unit tests for the engine cache config: the ``CacheEngine`` model, its
parity with ``engine.yaml``, and the isolation that keeps cache values out of
user config (the cache section is engine-managed, like ``network``)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from wess.cli.app import config_to_yaml
from wess.config.defaults import ConfigError, load_engine_default_data, set_dotted
from wess.config.loading import load_config, load_engine_config
from wess.config.models import CacheEngine, SyncFeedSettings


def _write_engine(tmp_path: Path, redirect_engine_config: Any, data: dict[str, Any]) -> None:
    """Write *data* as engine.yaml and point the engine loader at it."""
    p = tmp_path / "engine.yaml"
    p.write_text(yaml.safe_dump(data))
    redirect_engine_config(p)


class TestCacheEngineModel:
    def test_fields_are_required(self) -> None:
        # No defaults in the model: values come only from engine.yaml. This
        # direct-constructor path is test-only; the CLI feeds the values in.
        with pytest.raises(ValidationError):
            CacheEngine()

    def test_shipped_values_load(self) -> None:
        cache = load_engine_config().cache
        assert cache.db_path == Path.home() / ".wess" / "cve_cache.db"
        assert cache.nvd_api_key == ""
        assert cache.sync_timeout_seconds == 60

    def test_timeout_must_be_positive(self, tmp_path: Path, redirect_engine_config: Any) -> None:
        data = load_engine_default_data()
        data["cache"]["sync_timeout_seconds"] = -1
        _write_engine(tmp_path, redirect_engine_config, data)
        with pytest.raises(ConfigError, match="sync_timeout_seconds"):
            load_engine_config()

    def test_extra_fields_rejected(self, tmp_path: Path, redirect_engine_config: Any) -> None:
        data = load_engine_default_data()
        data["cache"]["unknown_field"] = "x"
        _write_engine(tmp_path, redirect_engine_config, data)
        with pytest.raises(ConfigError, match="unknown_field"):
            load_engine_config()

    def test_db_path_expands_user(self, tmp_path: Path, redirect_engine_config: Any) -> None:
        # Scan and sync must open the same file: ~ resolves at the model.
        data = load_engine_default_data()
        data["cache"]["db_path"] = "~/.wess/cve_cache.db"
        _write_engine(tmp_path, redirect_engine_config, data)
        cache = load_engine_config().cache
        assert cache.db_path == Path.home() / ".wess" / "cve_cache.db"
        assert "~" not in str(cache.db_path)


class TestEngineCacheParity:
    """Required-fields + extra="forbid" parity must hold for the cache section."""

    def test_cache_keys_match_model_fields(self) -> None:
        data = load_engine_default_data()
        assert set(data["cache"]) == set(CacheEngine.model_fields)
        assert set(data["cache"]["sync"]) == set(SyncFeedSettings.model_fields)

    def test_user_config_cannot_set_cache(self) -> None:
        # ScanConfig is extra="forbid": a ``cache`` key in user/CLI config is a
        # hard error, so cache values are structurally not user-overridable.
        with pytest.raises(ConfigError, match="cache"):
            load_config(None, {"target_url": "https://example.com", "cache": {"db_path": "/tmp/x.db"}})

    def test_show_config_omits_cache(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com"})
        dumped = yaml.safe_load(config_to_yaml(cfg))
        assert "cache" not in dumped


class TestSyncFeedSettings:
    """``SyncFeedSettings`` declares the fields; ``engine.yaml`` holds the values."""

    def test_feed_fields_are_required(self) -> None:
        with pytest.raises(ValidationError):
            SyncFeedSettings()

    def test_shipped_feed_values_load(self) -> None:
        sync = load_engine_config().cache.sync
        assert sync.nvd.base_url == "https://services.nvd.nist.gov/rest/json/cves/2.0"
        assert sync.nvd.page_size == 2000
        assert sync.github.page_size == 100
        assert sync.osv.sleep_seconds == 1.0
        assert sync.backoff_max_retries == 5
        assert sync.retry_max == 3

    def test_feed_knob_override_loads(self, tmp_path: Path, redirect_engine_config: Any) -> None:
        data = load_engine_default_data()
        set_dotted(data, "cache.sync.nvd.page_size", 500)
        _write_engine(tmp_path, redirect_engine_config, data)
        assert load_engine_config().cache.sync.nvd.page_size == 500


class TestSyncFeedRejection:
    """Out-of-range and unknown feed knobs are rejected at engine-config load,
    naming the full dotted path (relocated here from the sync-layer tests)."""

    @pytest.mark.parametrize(
        ("dotted", "value"),
        [
            ("cache.sync.nvd.page_size", 0),
            ("cache.sync.github.page_size", -1),
            ("cache.sync.backoff_base_seconds", -0.5),
            ("cache.sync.retry_max", -1),
        ],
    )
    def test_out_of_range_values_are_rejected(
        self, tmp_path: Path, redirect_engine_config: Any, dotted: str, value: Any
    ) -> None:
        data = load_engine_default_data()
        set_dotted(data, dotted, value)
        _write_engine(tmp_path, redirect_engine_config, data)
        with pytest.raises(ConfigError, match=dotted):
            load_engine_config()

    def test_unknown_keys_are_rejected(self, tmp_path: Path, redirect_engine_config: Any) -> None:
        data = load_engine_default_data()
        data["cache"]["sync"]["nvd_pagesize"] = 10
        _write_engine(tmp_path, redirect_engine_config, data)
        with pytest.raises(ConfigError, match="nvd_pagesize"):
            load_engine_config()
