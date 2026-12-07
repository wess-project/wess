"""Unit tests for config models, YAML loading, and JS pattern validation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from wess.cli.app import config_to_yaml
from wess.config.defaults import (
    DEFAULT_CONFIG_PATH,
    ConfigError,
    load_default_config_data,
    set_dotted,
    validate_data,
)
from wess.config.loading import load_config
from wess.config.models import (
    CacheConfig,
    CliScanSettings,
    CliSettings,
    CliSyncCacheSettings,
    GithubFeedSettings,
    NetworkConfig,
    NvdFeedSettings,
    OsvFeedSettings,
    RiskMapping,
    ScanConfig,
    SecretPatterns,
    SectionModel,
    StorageConfig,
    SyncFeedSettings,
    WalkerConfig,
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
        assert cfg.secrets.placeholder_patterns == [
            "^AKIAIOSFODNN7EXAMPLE$",
            "^wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY$",
        ]

    def test_default_patterns_are_js_valid(self) -> None:
        secrets = load_config(None, {"target_url": "https://example.com"}).secrets
        for field in ("key_patterns", "value_patterns", "placeholder_patterns", "exclusions"):
            for pattern in getattr(secrets, field):
                validate_js_pattern(pattern, field)  # must not raise


class TestValidation:
    def test_target_url_defaults_to_empty(self) -> None:
        # The shipped default ships target_url: "" (the scan command, not the
        # model, requires a URL); any non-empty value must be absolute http(s).
        cfg = load_config(None)
        assert cfg.target_url == ""
        with pytest.raises(ConfigError, match="absolute http"):
            load_config(None, {"target_url": "not-a-url"})

    def test_timeout_must_be_positive(self) -> None:
        with pytest.raises(ConfigError):
            load_config(None, {"target_url": "https://x", "timeout_seconds": 0})

    def test_max_depth_bounds(self) -> None:
        with pytest.raises(ConfigError, match="max_depth"):
            WalkerConfig._from_default_config({"max_depth": 0})
        with pytest.raises(ConfigError, match="max_depth"):
            WalkerConfig._from_default_config({"max_depth": 33})

    def test_extra_fields_rejected(self) -> None:
        with pytest.raises(ConfigError, match="bogus_field"):
            load_config(None, {"bogus_field": 1})

    def test_storage_surfaces_ship_all_shipped(self) -> None:
        storage = StorageConfig._from_default_config()
        assert storage.enabled is True
        assert storage.surfaces == [
            "cookies",
            "web_storage",
            "indexeddb",
            "cache",
            "opfs",
            "service_worker",
            "push",
            "posture",
            "quota",
            "beacon",
            "cross_tab",
            "postmessage",
        ]
        assert storage.posture_enabled is True
        assert storage.quota_enabled is True
        assert storage.quota_usage_threshold == 0.5
        assert storage.cookie_check_flags is True
        assert storage.cookie_max_lifetime_days == 365
        assert storage.lazy_probe_enabled is True
        assert storage.lazy_probe_settle_ms == 1000

    def test_cookie_max_lifetime_days_must_be_positive(self) -> None:
        with pytest.raises(ConfigError, match="cookie_max_lifetime_days"):
            StorageConfig._from_default_config({"cookie_max_lifetime_days": 0})

    def test_lazy_probe_settle_ms_must_be_non_negative(self) -> None:
        # 0 = re-probe immediately after the snapshot; a negative delay is rejected.
        assert StorageConfig._from_default_config({"lazy_probe_settle_ms": 0}).lazy_probe_settle_ms == 0
        with pytest.raises(ConfigError, match="lazy_probe_settle_ms"):
            StorageConfig._from_default_config({"lazy_probe_settle_ms": -1})

    def test_quota_usage_threshold_bounds(self) -> None:
        # 0 = report the usage inventory on every scan; 1 = report only a
        # fully used quota.
        assert StorageConfig._from_default_config({"quota_usage_threshold": 0}).quota_usage_threshold == 0
        assert StorageConfig._from_default_config({"quota_usage_threshold": 1}).quota_usage_threshold == 1
        with pytest.raises(ConfigError, match="quota_usage_threshold"):
            StorageConfig._from_default_config({"quota_usage_threshold": 1.5})
        with pytest.raises(ConfigError, match="quota_usage_threshold"):
            StorageConfig._from_default_config({"quota_usage_threshold": -0.1})

    def test_storage_unknown_surface_rejected(self) -> None:
        # Later phases widen STORAGE_SURFACES; a --config may not name a
        # surface the shipped audit cannot run.
        with pytest.raises(ConfigError, match="surfaces"):
            StorageConfig._from_default_config({"surfaces": ["quota_probe"]})
        with pytest.raises(ConfigError, match=r"storage\.surfaces"):
            load_config(None, {"target_url": "https://x", "storage": {"surfaces": ["cache_api"]}})

    def test_python_named_group_rejected(self) -> None:
        with pytest.raises(ConfigError, match=r"Python-only named groups"):
            SecretPatterns._from_default_config({"key_patterns": [r"(?P<name>x)"]})

    def test_python_flag_ms_rejected(self) -> None:
        with pytest.raises(ConfigError, match=r"\(\?m\)"):
            SecretPatterns._from_default_config({"value_patterns": [r"(?m)foo"]})

    def test_python_flag_s_rejected(self) -> None:
        with pytest.raises(ConfigError, match=r"\(\?s\)"):
            SecretPatterns._from_default_config({"value_patterns": [r"(?s)foo"]})

    def test_python_flag_x_rejected(self) -> None:
        with pytest.raises(ConfigError, match=r"\(\?x\)"):
            SecretPatterns._from_default_config({"exclusions": [r"(?x)foo"]})

    def test_case_insensitive_flag_allowed(self) -> None:
        pats = SecretPatterns._from_default_config({"key_patterns": [r"(?i)password"]})
        assert pats.key_patterns == [r"(?i)password"]

    def test_js_named_group_allowed(self) -> None:
        pats = SecretPatterns._from_default_config({"key_patterns": [r"(?<name>x)"]})
        assert pats.key_patterns == [r"(?<name>x)"]

    def test_invalid_regex_rejected(self) -> None:
        with pytest.raises(ConfigError):
            SecretPatterns._from_default_config({"key_patterns": [r"(unclosed"]})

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

    def test_missing_target_url_stays_empty(self, tmp_path: Path) -> None:
        # show-config has no URL argument; the shipped empty target_url just
        # stays empty (only the scan command requires one).
        p = tmp_path / "no-url.yaml"
        p.write_text("timeout_seconds: 5\n")
        cfg = load_config(p)
        assert cfg.target_url == ""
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

    def test_shipped_default_yaml_as_file_is_the_base_layer(self) -> None:
        # Passing the shipped default.yaml as --config restates the base layer, so
        # the loader skips the redundant file read; the result must equal the
        # no-file load exactly.
        from_file = load_config(DEFAULT_CONFIG_PATH, {"target_url": "https://example.com"})
        assert from_file == load_config(None, {"target_url": "https://example.com"})

    def test_missing_default_yaml_raises(self, redirect_default_config, tmp_path: Path) -> None:
        redirect_default_config(tmp_path / "nonexistent.yaml")
        with pytest.raises(ConfigError, match="Default config file not found"):
            load_config(None, {"target_url": "https://example.com"})

    def test_default_yaml_missing_top_level_field_raises(self, write_default_config) -> None:
        data = load_default_config_data()
        del data["timeout_seconds"]
        write_default_config(data)
        with pytest.raises(ConfigError, match="timeout_seconds"):
            load_config(None, {"target_url": "https://example.com"})

    def test_default_yaml_missing_nested_field_raises(self, write_default_config) -> None:
        data = load_default_config_data()
        del data["secrets"]["entropy_threshold"]
        write_default_config(data)
        with pytest.raises(ConfigError, match="entropy_threshold"):
            load_config(None, {"target_url": "https://example.com"})

    def test_default_yaml_missing_section_raises(self, write_default_config) -> None:
        data = load_default_config_data()
        del data["network"]
        write_default_config(data)
        with pytest.raises(ConfigError, match="network"):
            load_config(None, {"target_url": "https://example.com"})

    def test_default_yaml_unknown_field_raises(self, write_default_config) -> None:
        data = load_default_config_data()
        data["bogus_field"] = 42
        write_default_config(data)
        with pytest.raises(ConfigError, match="bogus_field"):
            load_config(None, {"target_url": "https://example.com"})

    def test_default_yaml_unknown_nested_field_raises(self, write_default_config) -> None:
        data = load_default_config_data()
        data["walker"]["bogus_nested"] = True
        write_default_config(data)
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
        assert "Config failed validation" in msg
        assert "timeout_seconds" in msg
        assert "max_depth" in msg
        assert "entropy_threshold" in msg


class TestSectionMergeSemantics:
    """A partial section from one source must not reset the fields it omits.

    Every source starts from ``wess/config/default.yaml`` and is merged on top
    of it field by field, so ``--max-depth 5`` cannot quietly restore the rest
    of ``walker:`` or drop the whole ``secrets:`` pattern list.
    """

    def test_walker_override_keeps_sibling_fields(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com", "walker": {"max_depth": 5}})
        assert cfg.walker.max_depth == 5
        assert cfg.walker.max_properties_per_level == 500
        assert cfg.walker.skip_prototypes is True
        assert cfg.walker.follow_shadow_dom is True

    def test_cache_override_keeps_sibling_fields(self, tmp_path: Path) -> None:
        db = tmp_path / "cache.db"
        cfg = load_config(None, {"target_url": "https://example.com", "cache": {"db_path": str(db)}})
        assert cfg.cache.db_path == db
        assert cfg.cache.sync_timeout_seconds == 60
        assert cfg.cache.sync.nvd.page_size == 2000

    def test_nested_override_keeps_parent_siblings(self) -> None:
        overrides = {
            "target_url": "https://example.com",
            "cache": {"sync": {"nvd": {"page_size": 500}}},
        }
        cfg = load_config(None, overrides)
        assert cfg.cache.sync.nvd.page_size == 500
        assert cfg.cache.sync.github.page_size == 100
        assert cfg.cache.sync_timeout_seconds == 60
        assert cfg.cache.db_path == Path("~/.wess/cve_cache.db").expanduser()

    def test_config_file_section_keeps_sibling_fields(self, tmp_path: Path) -> None:
        p = tmp_path / "cfg.yaml"
        p.write_text("target_url: https://x.com\nsecrets:\n  entropy_threshold: 4.5\n")
        cfg = load_config(p)
        assert cfg.secrets.entropy_threshold == 4.5
        assert len(cfg.secrets.value_patterns) == 6  # shipped lists survive
        assert cfg.secrets.key_patterns == ["(?i)(password|passwd|pwd|api[_-]?key|secret|token|auth)"]
        assert cfg.walker.max_depth == 8

    def test_lists_replace_rather_than_merge(self, tmp_path: Path) -> None:
        # Merging lists would make a config file unable to shrink a list.
        p = tmp_path / "cfg.yaml"
        p.write_text("target_url: https://x.com\nsecrets:\n  key_patterns:\n    - 'token'\n")
        cfg = load_config(p)
        assert cfg.secrets.key_patterns == ["token"]


class TestValidateData:
    """``validate_data`` is the one validation path; it names every violation."""

    @staticmethod
    def _data(**changes: Any) -> dict[str, Any]:
        data = load_config(None, {"target_url": "https://example.com"}).model_dump(mode="json")
        data.update(changes)
        return data

    @staticmethod
    def _violations(data: dict[str, Any]) -> list[str]:
        with pytest.raises(ConfigError) as exc:
            validate_data(data, ScanConfig, label="Config")
        assert exc.value.violations
        return exc.value.violations

    def test_valid_config_passes(self) -> None:
        cfg = validate_data(self._data(), ScanConfig, label="Config")
        assert cfg.target_url == "https://example.com"

    def test_multiple_violations_all_reported(self) -> None:
        data = self._data()
        data["timeout_seconds"] = -1
        data["walker"]["max_depth"] = 99
        data["secrets"]["entropy_threshold"] = 12
        data["secrets"]["key_patterns"] = [r"(?P<name>x)"]
        violations = self._violations(data)
        assert len(violations) == 4
        joined = "\n".join(violations)
        assert "timeout_seconds" in joined
        assert "max_depth" in joined
        assert "entropy_threshold" in joined
        assert "key_patterns" in joined

    def test_unknown_field_is_named(self) -> None:
        data = self._data()
        data["bogus_key"] = 1
        with pytest.raises(ConfigError, match="unknown fields: bogus_key"):
            validate_data(data, ScanConfig, label="Config")

    def test_missing_field_is_named(self) -> None:
        data = self._data()
        del data["secrets"]
        with pytest.raises(ConfigError, match="missing mandatory fields: secrets"):
            validate_data(data, ScanConfig, label="Config")

    def test_target_url_must_be_http_absolute(self) -> None:
        violations = self._violations(self._data(target_url="ftp://example.com"))
        assert len(violations) == 1
        assert "target_url" in violations[0]
        assert "absolute http(s) URL" in violations[0]

    def test_target_url_without_scheme_rejected(self) -> None:
        violations = self._violations(self._data(target_url="example.com"))
        assert len(violations) == 1
        assert "target_url" in violations[0]

    def test_target_url_http_ok(self) -> None:
        cfg = validate_data(self._data(target_url="http://127.0.0.1:8000/page"), ScanConfig, label="Config")
        assert cfg.target_url == "http://127.0.0.1:8000/page"


class TestCliSettings:
    """``cli:`` holds the per-command defaults; flags only layer on top of it."""

    def test_the_models_hold_no_second_copy_of_the_values(self) -> None:
        # Guard against re-introducing CLI defaults in code: every field must
        # stay required, i.e. have no default at all.
        for model in (CliSettings, CliScanSettings, CliSyncCacheSettings):
            assert all(f.is_required() for f in model.model_fields.values()), model

    def test_shipped_values(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com"})
        assert cfg.cli.scan.output_format == "console"
        assert cfg.cli.sync_cache.source == "all"
        assert cfg.cli.sync_cache.fresh is False

    def test_output_format_must_be_known(self) -> None:
        bad = {"target_url": "https://example.com", "cli": {"scan": {"output_format": "bogus"}}}
        with pytest.raises(ConfigError, match=r"cli\.scan\.output_format"):
            load_config(None, bad)

    def test_sync_source_must_be_known(self) -> None:
        bad = {"target_url": "https://example.com", "cli": {"sync_cache": {"source": "bogus"}}}
        with pytest.raises(ConfigError, match=r"cli\.sync_cache\.source"):
            load_config(None, bad)

    def test_unknown_command_is_rejected(self) -> None:
        bad = {"target_url": "https://example.com", "cli": {"bogus_command": {"x": 1}}}
        with pytest.raises(ConfigError, match="bogus_command"):
            load_config(None, bad)

    def test_single_flag_override_keeps_sibling_knobs(self) -> None:
        # The CLI builds a one-key subtree with set_dotted; the file's other
        # keys in the same subsection must survive the merge.
        overrides: dict[str, object] = {"target_url": "https://example.com"}
        set_dotted(overrides, "cli.sync_cache.source", "nvd")
        cfg = load_config(None, overrides)
        assert cfg.cli.sync_cache.source == "nvd"
        assert cfg.cli.sync_cache.fresh is False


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


#: Every section model reachable from ScanConfig, keyed by its dotted path.
SECTION_ACCESSORS = {
    "secrets": SecretPatterns,
    "network": NetworkConfig,
    "walker": WalkerConfig,
    "storage": StorageConfig,
    "cache": CacheConfig,
    "cache.sync": SyncFeedSettings,
    "cache.sync.nvd": NvdFeedSettings,
    "cache.sync.github": GithubFeedSettings,
    "cache.sync.osv": OsvFeedSettings,
    "cli": CliSettings,
    "cli.scan": CliScanSettings,
    "cli.sync_cache": CliSyncCacheSettings,
    "risk_mapping": RiskMapping,
}


class TestSectionLoadingStrategies:
    """The two section-loading strategies must agree, so neither can drift.

    ``Model._from_default_config()`` reads the shipped file alone;
    ``ScanConfig.section()`` rebuilds from the loaded, layered tree.  With
    nothing layered on they must yield the same model; with layers, only the
    tree view carries them (by design) — and it carries them exactly.
    """

    @pytest.mark.parametrize("dotted", sorted(SECTION_ACCESSORS))
    def test_accessor_matches_loaded_tree(self, dotted: str) -> None:
        cfg = load_config(None, {"target_url": "https://example.com"})
        model_cls = SECTION_ACCESSORS[dotted]
        assert model_cls._from_default_config() == cfg.section(dotted, model_cls)

    def test_section_view_carries_layered_overrides(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com", "walker": {"max_depth": 3}})
        walker = cfg.section("walker", WalkerConfig)
        assert walker.max_depth == 3
        assert walker == WalkerConfig._from_default_config({"max_depth": 3})
        assert walker != WalkerConfig._from_default_config()

    def test_section_view_equals_accessor_with_same_overrides(self) -> None:
        # A tree loaded through a --config-style override equals the accessor
        # fed the identical override: one merge semantics for both strategies.
        cfg = load_config(None, {"target_url": "https://example.com", "cache": {"sync": {"nvd": {"page_size": 7}}}})
        feed = cfg.section("cache.sync", SyncFeedSettings)
        assert feed == SyncFeedSettings._from_default_config({"nvd": {"page_size": 7}})

    def test_section_rejects_unmodelled_path(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com"})
        with pytest.raises(ConfigError, match="no model field 'bogus'"):
            cfg.section("bogus", WalkerConfig)
        with pytest.raises(ConfigError, match="no model field 'bogus'"):
            cfg.section("cache.bogus", SyncFeedSettings)

    def test_section_rejects_wrong_model_class(self) -> None:
        cfg = load_config(None, {"target_url": "https://example.com"})
        with pytest.raises(ConfigError, match="is a SyncFeedSettings, not a CacheConfig"):
            cfg.section("cache.sync", CacheConfig)

    def test_every_section_model_reachable_from_tree(self) -> None:
        # The guard table covers exactly the SectionModel subclasses.
        assert set(SECTION_ACCESSORS.values()) == set(SectionModel.__subclasses__()), (
            "a section model exists without a guard-table entry (or vice versa)"
        )
