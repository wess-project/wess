"""Unit tests for config models, YAML loading, and JS pattern validation."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from wess.cli.config import (
    ConfigError,
    ScanConfig,
    SecretPatterns,
    WalkerConfig,
    config_to_yaml,
    load_config,
    validate_js_pattern,
)


class TestDefaults:
    def test_minimal_config_uses_defaults(self) -> None:
        cfg = ScanConfig(target_url="https://example.com")
        assert cfg.timeout_seconds == 30
        assert cfg.request_delay_ms == 500
        assert cfg.headless is True
        assert cfg.active is False
        assert cfg.output_dir == Path("./reports")
        assert cfg.secrets.entropy_threshold == 4.0
        assert cfg.secrets.entropy_min_length == 16
        assert cfg.network.capture_body_preview_bytes == 4096
        assert cfg.walker.max_depth == 8
        assert cfg.walker.max_properties_per_level == 500
        assert cfg.walker.skip_prototypes is True
        assert cfg.walker.follow_iframes is True
        assert cfg.walker.follow_shadow_dom is True
        assert "Server" in cfg.network.fingerprint_headers
        assert len(cfg.secrets.value_patterns) == 6

    def test_default_patterns_are_js_valid(self) -> None:
        secrets = SecretPatterns()
        for field in ("key_patterns", "value_patterns", "exclusions"):
            for pattern in getattr(secrets, field):
                validate_js_pattern(pattern, field)  # must not raise


class TestValidation:
    def test_missing_target_url(self) -> None:
        with pytest.raises(ValidationError):
            ScanConfig()  # type: ignore[call-arg]

    def test_timeout_must_be_positive(self) -> None:
        with pytest.raises(ValidationError):
            ScanConfig(target_url="https://x", timeout_seconds=0)

    def test_max_depth_bounds(self) -> None:
        with pytest.raises(ValidationError):
            ScanConfig(target_url="https://x", walker=WalkerConfig(max_depth=0))
        with pytest.raises(ValidationError):
            ScanConfig(target_url="https://x", walker=WalkerConfig(max_depth=33))

    def test_extra_fields_rejected(self) -> None:
        with pytest.raises(ValidationError):
            ScanConfig(target_url="https://x", bogus_field=1)  # type: ignore[call-arg]

    def test_python_named_group_rejected(self) -> None:
        with pytest.raises(ValidationError, match=r"Python-only named groups"):
            SecretPatterns(key_patterns=[r"(?P<name>x)"])

    def test_python_flag_ms_rejected(self) -> None:
        with pytest.raises(ValidationError, match=r"\(\?m\)"):
            SecretPatterns(value_patterns=[r"(?m)foo"])

    def test_python_flag_s_rejected(self) -> None:
        with pytest.raises(ValidationError, match=r"\(\?s\)"):
            SecretPatterns(value_patterns=[r"(?s)foo"])

    def test_python_flag_x_rejected(self) -> None:
        with pytest.raises(ValidationError, match=r"\(\?x\)"):
            SecretPatterns(exclusions=[r"(?x)foo"])

    def test_case_insensitive_flag_allowed(self) -> None:
        pats = SecretPatterns(key_patterns=[r"(?i)password"])
        assert pats.key_patterns == [r"(?i)password"]

    def test_js_named_group_allowed(self) -> None:
        pats = SecretPatterns(key_patterns=[r"(?<name>x)"])
        assert pats.key_patterns == [r"(?<name>x)"]

    def test_invalid_regex_rejected(self) -> None:
        with pytest.raises(ValidationError):
            SecretPatterns(key_patterns=[r"(unclosed"])

    def test_validate_js_pattern_error_names_field(self) -> None:
        with pytest.raises(ValueError, match="my_field"):
            validate_js_pattern(r"(?P<n>x)", "my_field")


class TestLoadConfig:
    def test_missing_file_is_error(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="not found"):
            load_config(tmp_path / "nope.yaml")

    def test_missing_file_without_path_uses_defaults(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com"})
        assert cfg.target_url == "https://example.com"
        assert cfg.timeout_seconds == 30

    def test_empty_file_ok_with_override(self, tmp_path: Path) -> None:
        p = tmp_path / "empty.yaml"
        p.write_text("")
        cfg = load_config(p, {"target_url": "https://example.com"})
        assert cfg.target_url == "https://example.com"

    def test_non_mapping_root_rejected(self, tmp_path: Path) -> None:
        p = tmp_path / "list.yaml"
        p.write_text("- a\n- b\n")
        with pytest.raises(ConfigError, match="mapping"):
            load_config(p, {"target_url": "https://example.com"})

    def test_invalid_yaml_rejected(self, tmp_path: Path) -> None:
        p = tmp_path / "bad.yaml"
        p.write_text("target_url: [unclosed\n")
        with pytest.raises(ConfigError, match="Invalid YAML"):
            load_config(p)

    def test_missing_target_url_gets_placeholder(self, tmp_path: Path) -> None:
        # show-config has no URL argument, so a missing target_url is
        # synthesized rather than an error.
        p = tmp_path / "no-url.yaml"
        p.write_text("timeout_seconds: 5\n")
        cfg = load_config(p)
        assert cfg.target_url == "https://example.com"
        assert cfg.timeout_seconds == 5

    def test_bad_pattern_in_file_fails_fast(self, tmp_path: Path) -> None:
        p = tmp_path / "bad-pattern.yaml"
        p.write_text("target_url: https://example.com\nsecrets:\n  key_patterns:\n    - '(?P<name>x)'\n")
        with pytest.raises(ConfigError, match=r"Python-only named groups"):
            load_config(p)

    def test_cli_overrides_win(self, tmp_path: Path) -> None:
        p = tmp_path / "cfg.yaml"
        p.write_text("target_url: https://from-file.com\ntimeout_seconds: 11\n")
        cfg = load_config(p, {"target_url": "https://from-cli.com", "timeout_seconds": 7})
        assert cfg.target_url == "https://from-cli.com"
        assert cfg.timeout_seconds == 7

    def test_none_overrides_are_ignored(self, tmp_path: Path) -> None:
        p = tmp_path / "cfg.yaml"
        p.write_text("target_url: https://x.com\ntimeout_seconds: 11\n")
        cfg = load_config(p, {"timeout_seconds": None})
        assert cfg.timeout_seconds == 11

    def test_shipped_default_yaml_loads(self) -> None:
        default = Path("wess/config/default.yaml")
        cfg = load_config(default, {"target_url": "https://example.com"})
        assert cfg.timeout_seconds == 30
        assert cfg.walker.max_depth == 8
        assert len(cfg.secrets.value_patterns) == 6


class TestConfigToYaml:
    def test_round_trip(self) -> None:
        cfg = ScanConfig(target_url="https://example.com", timeout_seconds=9)
        text = config_to_yaml(cfg)
        assert "target_url: https://example.com" in text
        assert "timeout_seconds: 9" in text
        # parseable YAML
        import yaml

        data = yaml.safe_load(text)
        assert data["target_url"] == "https://example.com"
        assert data["walker"]["max_depth"] == 8

    def test_network_section_serialized(self) -> None:
        cfg = ScanConfig(target_url="https://example.com")
        text = config_to_yaml(cfg)
        assert "fingerprint_headers" in text
        assert "capture_body_preview_bytes: 4096" in text
