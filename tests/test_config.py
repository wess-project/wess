"""Unit tests for config models, YAML loading, and JS pattern validation."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

import wess.cli.config as config_mod
from wess.cli.config import (
    ConfigError,
    ScanConfig,
    SecretPatterns,
    WalkerConfig,
    config_to_yaml,
    load_config,
    validate_config,
    validate_js_pattern,
)


class TestDefaults:
    def test_minimal_config_uses_defaults(self) -> None:
        # Defaults come from the shipped wess/config/default.yaml, not from
        # hard-coded model values.
        cfg = load_config(None, {"target_url": "https://example.com"})
        assert cfg.timeout_seconds == 30
        assert cfg.request_delay_ms == 500
        assert cfg.headless is True
        assert cfg.active is False
        assert cfg.output_dir == Path("./reports")
        assert cfg.user_agent == "Wess-Audit-Tool/0.1 (+https://github.com/example/wess)"
        assert cfg.secrets.entropy_threshold == 4.0
        assert cfg.secrets.entropy_min_length == 16
        assert cfg.network.capture_body_preview_bytes == 4096
        assert cfg.walker.max_depth == 8
        assert cfg.walker.max_properties_per_level == 500
        assert cfg.walker.skip_prototypes is True
        assert cfg.walker.follow_iframes is True
        assert cfg.walker.follow_shadow_dom is True
        assert cfg.network.fingerprint_headers == [
            "Server",
            "X-Powered-By",
            "X-AspNet-Version",
            "X-AspNetMvc-Version",
            "X-Php-Version",
            "X-OWA-Version",
            "X-Generator",
            "X-Jenkins",
            "MicrosoftSharePointTeamServices",
            "Liferay-Portal",
            "X-CF-Powered-By",
            "X-Turbo-Powered-By",
        ]
        assert cfg.network.suspicious_paths == [
            "/\\.env",
            "/\\.git",
            "/\\.svn",
            "/\\.hg",
            "/admin",
            "/wp-admin",
            "/wp-login",
            "/wp-content",
            "/xmlrpc\\.php",
            "/administrator",
            "/phpmyadmin",
            "/phpinfo",
            "/config\\.php",
            "/actuator",
            "/swagger",
            "/debug",
            "/server-status",
            "/server-info",
            "/\\.ssh",
            "/\\.aws",
            "/\\.npmrc",
            "/\\.git-credentials",
            "/\\.netrc",
            "/\\.htpasswd",
            "/\\.dockerenv",
            "/secrets\\.(yml|yaml|json)",
            "/credentials\\.json",
            "/key\\.pem",
            "/server\\.key",
            "/private\\.key",
            "/\\.env\\.(bak|old|local|production|development|dist)",
            "/manager/html",
            "/host-manager",
            "/web-console",
            "/invoker",
            "/solr",
            "/jolokia",
            "/h2-console",
            "/nacos",
            "/otrs",
            "/nagios",
            "/zabbix",
            "/jenkins",
            "/hudson",
            "/teamcity",
            "/glpi",
            "/moodle",
            "/wiki/",
            "/dokuwiki",
            "/typo3",
            "/index\\.php/admin",
            "/owa",
            "/autodiscover",
            "/cpanel",
            "/webmail",
            "/webmin",
            "/pma",
            "/adminer",
            "/mysql",
            "/kibana",
            "/grafana",
            "/jira",
            "/confluence",
            "/axis2",
            "/druid",
            "/cgi-bin",
            "/graphql",
            "/metrics",
            "/_cat/",
            "/heapdump",
            "/api-docs",
            "/_profiler",
            "/telescope",
            "/login\\.action",
            "/php\\.ini",
            "/install\\.php",
            "/wp-json",
            "/configuration\\.php",
            "/WEB-INF",
            "/composer\\.json",
            "/package\\.json",
            "/web\\.config",
            "/vendor/composer",
            "/phpunit\\.phar",
            "/\\.bash_history",
            "/\\.mysql_history",
            "/\\.kube",
            "/\\.terraform\\.tfstate",
            "/\\.DS_Store",
            "/\\.vscode",
            "/\\.htaccess",
            "/\\.docker/config",
            "/id_rsa",
            "/database\\.sqlite",
            "/backup\\.(sql|tar\\.gz|tar\\.bz2|zip|7z)",
            "/dump\\.sql",
        ]
        assert cfg.secrets.key_patterns == ["(?i)(password|passwd|pwd|api[_-]?key|secret|token|auth)"]
        assert cfg.secrets.value_patterns == [
            "-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH) )?PRIVATE KEY-----",
            "(?i)aws_access_key_id\\s*[:=]\\s*['\"]?[A-Z0-9]{20}",
            "(?i)aws_secret_access_key\\s*[:=]\\s*['\"]?[A-Za-z0-9/+=]{40}",
            "sk-[A-Za-z0-9]{32,}",
            "ghp_[A-Za-z0-9]{36}",
            "AKIA[A-Z0-9]{16}",
        ]
        assert cfg.secrets.exclusions == []

    def test_default_patterns_are_js_valid(self) -> None:
        secrets = load_config(None, {"target_url": "https://example.com"}).secrets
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

    def test_missing_file_without_path_uses_shipped_defaults(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com"})
        assert cfg.target_url == "https://example.com"
        assert cfg.timeout_seconds == 30
        assert len(cfg.secrets.value_patterns) == 6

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

    def test_missing_default_yaml_raises(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(config_mod, "DEFAULT_CONFIG_PATH", tmp_path / "nonexistent.yaml")
        with pytest.raises(ConfigError, match="Default config file not found"):
            load_config(None, {"target_url": "https://example.com"})

    def test_default_yaml_missing_top_level_field_raises(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        import yaml

        data = yaml.safe_load(config_mod.DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
        del data["timeout_seconds"]
        p = tmp_path / "partial.yaml"
        p.write_text(yaml.safe_dump(data))
        monkeypatch.setattr(config_mod, "DEFAULT_CONFIG_PATH", p)
        with pytest.raises(ConfigError, match="timeout_seconds"):
            load_config(None, {"target_url": "https://example.com"})

    def test_default_yaml_missing_nested_field_raises(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        import yaml

        data = yaml.safe_load(config_mod.DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
        del data["secrets"]["entropy_threshold"]
        p = tmp_path / "partial.yaml"
        p.write_text(yaml.safe_dump(data))
        monkeypatch.setattr(config_mod, "DEFAULT_CONFIG_PATH", p)
        with pytest.raises(ConfigError, match="entropy_threshold"):
            load_config(None, {"target_url": "https://example.com"})

    def test_default_yaml_missing_section_raises(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        import yaml

        data = yaml.safe_load(config_mod.DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
        del data["network"]
        p = tmp_path / "partial.yaml"
        p.write_text(yaml.safe_dump(data))
        monkeypatch.setattr(config_mod, "DEFAULT_CONFIG_PATH", p)
        with pytest.raises(ConfigError, match="network"):
            load_config(None, {"target_url": "https://example.com"})

    def test_default_yaml_unknown_field_raises(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        import yaml

        data = yaml.safe_load(config_mod.DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
        data["bogus_field"] = 42
        p = tmp_path / "partial.yaml"
        p.write_text(yaml.safe_dump(data))
        monkeypatch.setattr(config_mod, "DEFAULT_CONFIG_PATH", p)
        with pytest.raises(ConfigError, match="bogus_field"):
            load_config(None, {"target_url": "https://example.com"})

    def test_default_yaml_unknown_nested_field_raises(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        import yaml

        data = yaml.safe_load(config_mod.DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
        data["walker"]["bogus_nested"] = True
        p = tmp_path / "partial.yaml"
        p.write_text(yaml.safe_dump(data))
        monkeypatch.setattr(config_mod, "DEFAULT_CONFIG_PATH", p)
        with pytest.raises(ConfigError, match="bogus_nested"):
            load_config(None, {"target_url": "https://example.com"})

    def test_load_config_lists_all_violations(self, tmp_path: Path) -> None:
        p = tmp_path / "bad.yaml"
        p.write_text(
            "timeout_seconds: -1\nwalker:\n  max_depth: 99\nsecrets:\n  entropy_threshold: 12\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError) as exc:
            load_config(p, {"target_url": "https://example.com"})
        msg = str(exc.value)
        assert "Config validation failed" in msg
        assert "timeout_seconds" in msg
        assert "max_depth" in msg
        assert "entropy_threshold" in msg


class TestValidateConfig:
    def test_valid_config_returns_no_violations(self) -> None:
        data = load_config(None, {"target_url": "https://example.com"}).model_dump(mode="json")
        assert validate_config(data) == []

    def test_multiple_violations_all_reported(self) -> None:
        data = load_config(None, {"target_url": "https://example.com"}).model_dump(mode="json")
        data["timeout_seconds"] = -1
        data["walker"]["max_depth"] = 99
        data["secrets"]["entropy_threshold"] = 12
        data["secrets"]["key_patterns"] = [r"(?P<name>x)"]
        violations = validate_config(data)
        assert len(violations) == 4
        joined = "\n".join(violations)
        assert "timeout_seconds" in joined
        assert "max_depth" in joined
        assert "entropy_threshold" in joined
        assert "key_patterns" in joined

    def test_target_url_must_be_http_absolute(self) -> None:
        data = load_config(None, {"target_url": "https://example.com"}).model_dump(mode="json")
        data["target_url"] = "ftp://example.com"
        violations = validate_config(data)
        assert len(violations) == 1
        assert "target_url" in violations[0]
        assert "absolute http(s) URL" in violations[0]

    def test_target_url_without_scheme_rejected(self) -> None:
        data = load_config(None, {"target_url": "https://example.com"}).model_dump(mode="json")
        data["target_url"] = "example.com"
        violations = validate_config(data)
        assert len(violations) == 1
        assert "target_url" in violations[0]

    def test_target_url_http_ok(self) -> None:
        data = load_config(None, {"target_url": "https://example.com"}).model_dump(mode="json")
        data["target_url"] = "http://127.0.0.1:8000/page"
        assert validate_config(data) == []


class TestConfigToYaml:
    def test_round_trip(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com", "timeout_seconds": 9})
        text = config_to_yaml(cfg)
        assert "target_url: https://example.com" in text
        assert "timeout_seconds: 9" in text
        # parseable YAML
        import yaml

        data = yaml.safe_load(text)
        assert data["target_url"] == "https://example.com"
        assert data["walker"]["max_depth"] == 8

    def test_network_section_serialized(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com"})
        text = config_to_yaml(cfg)
        assert "fingerprint_headers" in text
        assert "capture_body_preview_bytes: 4096" in text
