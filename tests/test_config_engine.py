"""Tests for the engine config surface: ``wess/config/engine/``, ``EngineConfig``, and
the structural isolation that keeps engine values out of user config.

The engine config (``wess/config/engine/``) is maintainer-managed data, not
a user knob.  ``load_engine_config`` reads those files alone — no merge with the
user/default config, no ``--config`` layer, no CLI overrides — and
``ScanConfig`` forbids an ``engine`` key, so a user file naming one is a hard
error rather than a silent override.  These tests pin that isolation plus the
shipped table loading and the ``AppConfig`` composition contract.
"""

from __future__ import annotations

import pytest

from wess.config.defaults import ConfigError, load_engine_default_data
from wess.config.engine_models import AppConfig, CveMatchScore, EngineConfig, FindingScore, validate_js_pattern
from wess.config.loading import load_config, load_engine_config
from wess.config.user_models import ScanConfig


class TestEngineConfig:
    def test_shipped_engine_config_loads(self) -> None:
        # The shipped engine config is valid, standalone-loaded YAML and every section the
        # engine consumers read is populated by the shipped table.
        engine = load_engine_config()
        assert isinstance(engine, EngineConfig)
        assert engine.probe_limits.max_cache_entries > 0
        assert engine.probe_limits.max_blob_bytes > 0
        assert engine.sync.max_feed_references > 0
        assert engine.network.fingerprint_headers
        assert engine.network.header_products
        assert engine.network.suspicious_paths
        # The cookie exclusion is semantic: the cookie surface owns cookie
        # values, so the header secret scan must skip the Cookie header.
        assert "cookie" in engine.network.request_header_scan_exclusions
        assert engine.network.capture_body_preview_bytes > 0
        assert engine.network.binary_content_type_prefixes
        assert engine.network.binary_content_type_exact
        # multipart/form-data is deliberately NOT gated: the body parser
        # reads its fields; an upload stays out by the capture size cap.
        assert "multipart/form-data" not in engine.network.binary_content_type_exact
        assert engine.posture.permissions
        assert engine.posture.features
        assert engine.libraries.signatures
        assert engine.libraries.aliases
        assert engine.risk_mapping.default
        assert engine.cache.sync_timeout_seconds > 0
        assert engine.cache.sync.nvd.page_size > 0
        assert engine.cache.sync.osv.details_cap > 0

    def test_shipped_secrets_patterns(self) -> None:
        # The secret-detection table lives in the engine config now (it moved out of
        # default.yaml): the shipped values feed every matcher, so they are
        # pinned here.
        secrets = load_engine_config().secrets
        assert secrets.entropy_threshold == 4.0
        assert secrets.entropy_min_length == 16
        assert secrets.entropy_strong_margin == 1.5
        assert secrets.gated_confidence == (0.6, 0.8)
        assert secrets.opaque_confidence == (0.4, 0.6)
        assert secrets.preview_limit == 20
        assert secrets.key_patterns == ["(?i)(password|passwd|pwd|api[_-]?key|secret|token|auth)"]
        assert secrets.value_patterns == [
            "-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH) )?PRIVATE KEY-----",
            "(?i)aws_access_key_id\\s*[:=]\\s*['\"]?[A-Z0-9]{20}",
            "(?i)aws_secret_access_key\\s*[:=]\\s*['\"]?[A-Za-z0-9/+=]{40}",
            "sk-[A-Za-z0-9]{32,}",
            "sk-ant-[A-Za-z0-9_-]{80,}",
            "(?:sk|rk)_live_[A-Za-z0-9]{24,}",
            "gh[pousr]_[A-Za-z0-9]{36}",
            "github_pat_[0-9A-Za-z_]{82}",
            "AKIA[A-Z0-9]{16}",
            "AIza[0-9A-Za-z_-]{35}",
            "glpat-[0-9A-Za-z_-]{20}",
            "xox[abopres]-[0-9A-Za-z-]{10,}",
        ]
        assert secrets.placeholder_patterns == [
            "^AKIAIOSFODNN7EXAMPLE$",
            "^wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY$",
        ]
        assert secrets.exclusions == []

    def test_shipped_secret_patterns_are_js_valid(self) -> None:
        # The spliced in-browser matcher builds these with JS RegExp: a
        # Python-only pattern would break every surface mid-scan, so the
        # shipped table is held to the same rule as any pattern list.
        secrets = load_engine_config().secrets
        for field in ("key_patterns", "value_patterns", "placeholder_patterns", "exclusions"):
            for pattern in getattr(secrets, field):
                validate_js_pattern(pattern, field)  # must not raise

    def test_user_config_cannot_inject_engine(self) -> None:
        # ScanConfig is extra="forbid": an ``engine`` key in user/CLI config is
        # a hard error, so engine values are structurally not user-overridable.
        with pytest.raises(ConfigError, match="engine"):
            load_config(
                None,
                {"target_url": "https://example.com", "engine": {"sync": {"max_feed_references": 999}}},
            )

    def test_user_config_cannot_inject_secrets(self) -> None:
        # ``secrets`` is engine data: a user config naming it hits the same
        # extra="forbid" wall as an ``engine`` key — unknown field, hard
        # error, never a silent pattern override.
        with pytest.raises(ConfigError, match="secrets"):
            load_config(None, {"target_url": "https://example.com", "secrets": {"entropy_threshold": 9.0}})

    def test_engine_yaml_missing_secrets_field_raises(self, write_engine_config) -> None:
        # Parity with the user side: every secrets field is required, so a
        # field missing from the shipped table is a hard error, not a default.
        data = load_engine_default_data()
        del data["secrets"]["entropy_threshold"]
        write_engine_config(data)
        with pytest.raises(ConfigError, match="entropy_threshold"):
            load_engine_config()

    def test_shipped_confidence_bands(self) -> None:
        # The human-facing band labels and their floors are engine data:
        # the shipped table is pinned here so a silent change fails loudly.
        engine = load_engine_config()
        assert engine.confidence_bands == {"high": 0.8, "medium": 0.5, "low": 0.0}

    @pytest.mark.parametrize(
        "bands",
        [
            {},  # no band to render
            {"high": 1.5, "low": 0.0},  # floor above the score scale
            {"high": 0.8, "low": -0.1},  # floor below the score scale
            {"high": 0.8, "medium": 0.8},  # equal floors: ambiguous match
            {"": 0.5},  # blank label
        ],
        ids=["empty", "floor-above-scale", "floor-below-scale", "equal-floors", "blank-label"],
    )
    def test_invalid_confidence_bands_raise(self, bands: dict[str, float], write_engine_config) -> None:
        data = load_engine_default_data()
        data["confidence_bands"] = bands
        write_engine_config(data)
        with pytest.raises(ConfigError, match="confidence_bands"):
            load_engine_config()

    @pytest.mark.parametrize(
        "pair",
        [
            [0.9, 0.1],  # floor above ceiling
            [1.5, 1.6],  # above the 0..1 scale
            [-0.1, 0.5],  # below the 0..1 scale
        ],
        ids=["inverted", "above-scale", "below-scale"],
    )
    def test_invalid_secret_confidence_pairs_raise(self, pair: list[float], write_engine_config) -> None:
        # gated_confidence gates the secret scanner's confidence band: an
        # inverted or out-of-scale pair is a hard engine-config error,
        # never a silently clamped value.
        data = load_engine_default_data()
        data["secrets"]["gated_confidence"] = pair
        write_engine_config(data)
        with pytest.raises(ConfigError, match="gated_confidence"):
            load_engine_config()

    def test_band_order_in_file_is_irrelevant(self, write_engine_config) -> None:
        # YAML mappings are unordered — tooling may sort keys on a
        # round-trip — so any key order loads; matching is by floor, not
        # by position.
        data = load_engine_default_data()
        data["confidence_bands"] = {"low": 0.0, "medium": 0.5, "high": 0.8}
        write_engine_config(data)
        engine = load_engine_config()
        assert engine.confidence_bands == {"low": 0.0, "medium": 0.5, "high": 0.8}

    def test_engine_yaml_missing_confidence_bands_raises(self, write_engine_config) -> None:
        # The band table is part of the engine parity contract: a section
        # missing from the shipped file is a hard error, not a default.
        data = load_engine_default_data()
        del data["confidence_bands"]
        write_engine_config(data)
        with pytest.raises(ConfigError, match="confidence_bands"):
            load_engine_config()


class TestFindingScoring:
    """The fixed scoring table: one entry per probe-native finding type,
    shipped values pinned, and the same required-per-type parity the rest
    of the engine config enforces."""

    #: Every probe-native finding type the scanners emit — the vuln
    #: matcher, the cookie audit, and the scoring JS probes.  The table
    #: must name each one, or a finding ships unranked.
    PROBE_NATIVE_TYPES = frozenset(
        {
            "vuln_header",
            "cve_match",
            "cve_match_adjacent",
            "vuln_path",
            "idor_reference",
            "cookie_flags",
            "service_worker",
            "push_subscription",
            "beacon_exposure",
            "cross_tab_leak",
            "wildcard_postmessage",
            "storage_quota",
            "storage_secret",
        }
    )

    def test_table_covers_every_probe_native_type(self) -> None:
        engine = load_engine_config()
        assert set(engine.finding_scoring.model_dump()) == self.PROBE_NATIVE_TYPES

    def test_shipped_scores(self) -> None:
        # The shipped (severity, confidence) per type is engine data:
        # pinned here so a silent change fails loudly.
        scoring = load_engine_config().finding_scoring
        assert scoring.vuln_header == FindingScore(severity="info", confidence=0.8)
        assert scoring.cve_match == CveMatchScore(confidence=0.9)
        assert scoring.cve_match_adjacent == FindingScore(severity="info", confidence=0.4)
        assert scoring.vuln_path == FindingScore(severity="medium", confidence=0.7)
        assert scoring.idor_reference == FindingScore(severity="medium", confidence=0.6)
        assert scoring.cookie_flags == FindingScore(severity="medium", confidence=0.8)
        assert scoring.service_worker == FindingScore(severity="medium", confidence=0.9)
        assert scoring.push_subscription == FindingScore(severity="medium", confidence=0.9)
        assert scoring.beacon_exposure == FindingScore(severity="medium", confidence=0.9)
        assert scoring.cross_tab_leak == FindingScore(severity="medium", confidence=0.9)
        assert scoring.wildcard_postmessage == FindingScore(severity="medium", confidence=0.9)
        assert scoring.storage_quota == FindingScore(severity="info", confidence=0.9)
        assert scoring.storage_secret == FindingScore(severity="medium", confidence=0.5)

    def test_missing_entry_raises(self, write_engine_config) -> None:
        # Required per type, like risk_mapping: a probe-native type the
        # section does not name is a hard error, not an unranked finding.
        data = load_engine_default_data()
        del data["finding_scoring"]["cookie_flags"]
        write_engine_config(data)
        with pytest.raises(ConfigError, match="cookie_flags"):
            load_engine_config()

    @pytest.mark.parametrize(
        "entry",
        [
            {"severity": "catastrophic", "confidence": 0.5},  # off the canonical scale
            {"severity": "medium", "confidence": 1.5},  # above the score scale
            {"severity": "medium", "confidence": -0.1},  # below the score scale
            {"severity": "medium"},  # confidence missing
        ],
        ids=["off-scale", "confidence-above-scale", "confidence-below-scale", "confidence-missing"],
    )
    def test_invalid_score_raises(self, entry: dict, write_engine_config) -> None:
        data = load_engine_default_data()
        data["finding_scoring"]["vuln_path"] = entry
        write_engine_config(data)
        with pytest.raises(ConfigError, match="vuln_path"):
            load_engine_config()


class TestAppConfig:
    def test_composes_scan_and_engine(self) -> None:
        # The composition the application does (wess.cli.app): the
        # user-facing scan tree beside the isolated engine data, the two
        # layers never merged — user overrides land on scan only.
        app = AppConfig(
            scan=load_config(None, {"target_url": "https://example.com"}),
            engine=load_engine_config(),
        )
        assert isinstance(app.scan, ScanConfig)
        assert isinstance(app.engine, EngineConfig)
        assert app.scan.target_url == "https://example.com"
