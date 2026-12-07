"""Unit tests for the cache config section (CacheConfig + default.yaml parity)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from wess.cli.app import config_to_yaml
from wess.config.defaults import ConfigError, load_default_config_data
from wess.config.loading import load_config
from wess.config.models import CacheConfig, SyncFeedSettings


class TestCacheConfigModel:
    def test_fields_are_required(self) -> None:
        # No defaults in the model: values come only from default.yaml. This
        # direct-constructor path is test-only; the CLI feeds the values in.
        with pytest.raises(ValidationError):
            CacheConfig()

    def test_valid_values(self) -> None:
        cfg = CacheConfig._from_default_config(
            {
                "db_path": Path("/tmp/cache.db"),
                "nvd_api_key": "abc123",
                "sync_timeout_seconds": 120,
            }
        )
        assert cfg.db_path == Path("/tmp/cache.db")
        assert cfg.nvd_api_key == "abc123"
        assert cfg.sync_timeout_seconds == 120

    def test_timeout_must_be_positive(self) -> None:
        with pytest.raises(ConfigError):
            CacheConfig._from_default_config({"sync_timeout_seconds": 0})
        with pytest.raises(ConfigError):
            CacheConfig._from_default_config({"sync_timeout_seconds": -1})

    def test_extra_fields_rejected(self) -> None:
        with pytest.raises(ConfigError, match="unknown_field"):
            CacheConfig._from_default_config({"unknown_field": "x"})

    def test_db_path_expands_user(self) -> None:
        # Scan and sync must open the same file: ~ resolves at the model.
        cfg = CacheConfig._from_default_config({"db_path": Path("~/.wess/cve_cache.db")})
        assert cfg.db_path == Path.home() / ".wess/cve_cache.db"
        assert "~" not in str(cfg.db_path)


class TestDefaultConfigParity:
    """Required-fields + extra="forbid" parity must hold for the cache section."""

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


class TestSyncFeedSettingsValues:
    """``SyncFeedSettings`` declares the fields; ``default.yaml`` holds the values."""

    def test_default_yaml_keys_are_exactly_the_model_fields(self) -> None:
        raw = load_default_config_data()
        assert set(raw["cache"]["sync"]) == set(SyncFeedSettings.model_fields)

    def test_the_model_holds_no_second_copy_of_the_values(self) -> None:
        # Guard against re-introducing the values in code: every field must
        # stay required, i.e. have no default at all.
        assert all(f.is_required() for f in SyncFeedSettings.model_fields.values())

    def test_from_default_config_reads_the_file(self, write_default_config) -> None:
        shipped = load_default_config_data()["cache"]["sync"]
        section = {
            **shipped,
            "nvd": {**shipped["nvd"], "page_size": 1234},
            "github": {**shipped["github"], "sleep_seconds": 11.5},
        }
        write_default_config({"cache": {"sync": section}})
        feed = SyncFeedSettings._from_default_config()
        assert feed.nvd.page_size == 1234
        assert feed.github.sleep_seconds == 11.5
        # A single-knob override wins over the file.
        assert SyncFeedSettings._from_default_config({"github": {"sleep_seconds": 2.0}}).github.sleep_seconds == 2.0

    def test_from_default_config_rejects_unknown_knobs(self) -> None:
        with pytest.raises(ConfigError, match="bogus"):
            SyncFeedSettings._from_default_config({"bogus": 1})

    def test_shipped_defaults_reach_the_loaded_config(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com"})
        assert cfg.cache.sync == SyncFeedSettings._from_default_config()


class TestSyncFeedOverrides:
    """Nested overrides: a user file or flag may set one knob, not a section."""

    def test_override_changes_the_effective_value(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com", "cache": {"sync": {"nvd": {"page_size": 50}}}})
        assert cfg.cache.sync.nvd.page_size == 50

    def test_override_keeps_sibling_knobs(self) -> None:
        defaults = SyncFeedSettings._from_default_config()
        cfg = load_config(None, {"target_url": "https://example.com", "cache": {"sync": {"nvd": {"page_size": 50}}}})
        assert cfg.cache.sync.github.page_size == defaults.github.page_size
        assert cfg.cache.sync.backoff_base_seconds == defaults.backoff_base_seconds
        assert cfg.cache.sync.github.sleep_seconds == defaults.github.sleep_seconds
        # The parent section's own fields survive a nested override too.
        assert cfg.cache.sync_timeout_seconds == 60

    def test_config_file_sets_a_nested_knob(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "config.yaml"
        cfg_file.write_text("cache:\n  sync:\n    github:\n      page_size: 25\n", encoding="utf-8")
        cfg = load_config(cfg_file, {"target_url": "https://example.com"})
        assert cfg.cache.sync.github.page_size == 25
        assert cfg.cache.sync.nvd.page_size == SyncFeedSettings._from_default_config().nvd.page_size

    def test_override_beats_config_file(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "config.yaml"
        cfg_file.write_text("cache:\n  sync:\n    nvd:\n      page_size: 25\n", encoding="utf-8")
        cfg = load_config(
            cfg_file,
            {"target_url": "https://example.com", "cache": {"sync": {"nvd": {"page_size": 7}}}},
        )
        assert cfg.cache.sync.nvd.page_size == 7

    def test_config_file_may_not_reset_parent_siblings(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "config.yaml"
        cfg_file.write_text('cache:\n  nvd_api_key: "file-key"\n', encoding="utf-8")
        cfg = load_config(cfg_file, {"target_url": "https://example.com"})
        assert cfg.cache.nvd_api_key == "file-key"
        assert cfg.cache.sync_timeout_seconds == 60
        assert cfg.cache.sync == SyncFeedSettings._from_default_config()

    def test_zero_durations_are_accepted(self) -> None:
        cfg = load_config(
            None,
            {
                "target_url": "https://example.com",
                "cache": {"sync": {"nvd": {"sleep_no_key_seconds": 0}, "retry_max": 0, "backoff_max_retries": 0}},
            },
        )
        assert cfg.cache.sync.nvd.sleep_no_key_seconds == 0
        assert cfg.cache.sync.retry_max == 0
        assert cfg.cache.sync.backoff_max_retries == 0

    def test_page_size_below_one_names_the_nested_field(self) -> None:
        bad = {"target_url": "https://example.com", "cache": {"sync": {"nvd": {"page_size": 0}}}}
        with pytest.raises(ConfigError, match=r"cache\.sync\.nvd\.page_size") as exc:
            load_config(None, bad)
        assert any(v.startswith("cache.sync.nvd.page_size") for v in exc.value.violations)

    def test_negative_duration_rejected(self) -> None:
        with pytest.raises(ConfigError, match=r"cache\.sync\.backoff_base_seconds"):
            load_config(
                None,
                {"target_url": "https://example.com", "cache": {"sync": {"backoff_base_seconds": -1}}},
            )

    def test_unknown_nested_key_rejected(self) -> None:
        with pytest.raises(ConfigError, match=r"cache\.sync\.nvd_pagesize"):
            load_config(None, {"target_url": "https://example.com", "cache": {"sync": {"nvd_pagesize": 10}}})

    def test_show_config_round_trips_the_nested_section(self) -> None:
        cfg = load_config(
            None, {"target_url": "https://example.com", "cache": {"sync": {"github": {"sleep_seconds": 1.5}}}}
        )
        dumped = yaml.safe_load(config_to_yaml(cfg))
        assert dumped["cache"]["sync"]["github"]["sleep_seconds"] == 1.5
        assert set(dumped["cache"]["sync"]) == set(SyncFeedSettings.model_fields)
