"""Unit tests for the SecretScanner adapter (core/scanner/adapter.py)."""

from __future__ import annotations

import pytest
from helpers import make_finding

from wess.config.engine_models import RiskMapping
from wess.config.loading import load_engine_config
from wess.core.findings import (
    Finding,
    drop_below_severity,
    drop_low_confidence,
    normalize_severity,
    severity_rank,
    sort_findings,
)
from wess.core.scanner.adapter import SecretScanner
from wess.core.scanner.secret_match import RawFinding


@pytest.fixture
def scanner(risk_mapping: RiskMapping) -> SecretScanner:
    """The scanner under test, with the shipped risk mapping injected once at the boundary."""
    return SecretScanner(risk_mapping)


def make_raw(
    finding_type: str = "secret_value",
    severity: str = "high",
    confidence: float = 0.9,
    location: str = "window.apiKey",
    detail: str = "Value matches known secret format",
    value_preview: str = "AKIAIOSFODNN7EXAMPLE",
    matched_pattern: str = "AKIA[A-Z0-9]{16}",
    source: str = "js_walk",
) -> RawFinding:
    return {
        "finding_type": finding_type,
        "severity": severity,
        "confidence": confidence,
        "location": location,
        "detail": detail,
        "value_preview": value_preview,
        "matched_pattern": matched_pattern,
        "source": source,
    }


class TestSecretScanner:
    def test_converts_valid_finding(self, scanner: SecretScanner, risk_mapping: RiskMapping) -> None:
        raw = make_raw()
        findings = scanner.scan([raw])
        assert len(findings) == 1
        f = findings[0]
        assert f.finding_type == "secret_value"
        assert f.severity == "high"
        assert f.confidence == 0.9
        assert f.location == "window.apiKey"
        assert f.detail == "Value matches known secret format"
        assert f.value_preview == "AKIAIOSFODNN7EXAMPLE"
        assert f.matched_pattern == "AKIA[A-Z0-9]{16}"
        assert f.source == "js_walk"
        assert f.risk == risk_mapping.describe("secret_value")

    def test_converts_multiple_findings(self, scanner: SecretScanner) -> None:
        raws = [make_raw(), make_raw(finding_type="secret_key", severity="medium", confidence=0.5)]
        findings = scanner.scan(raws)
        assert len(findings) == 2
        assert findings[0].finding_type == "secret_value"
        assert findings[1].finding_type == "secret_key"

    def test_same_severity_sorted_by_descending_confidence(self, scanner: SecretScanner) -> None:
        raws = [
            make_raw(finding_type="secret_key", confidence=0.3),
            make_raw(finding_type="secret_value", confidence=0.9),
            make_raw(finding_type="secret_key", confidence=0.7),
        ]
        findings = scanner.scan(raws)
        assert [f.confidence for f in findings] == [0.9, 0.7, 0.3]

    def test_severity_outranks_confidence(self, scanner: SecretScanner) -> None:
        """A (low, 0.9) finding must rank below a (high, 0.7) finding."""
        raws = [
            make_raw(finding_type="secret_key", severity="low", confidence=0.9),
            make_raw(finding_type="secret_value", severity="high", confidence=0.7),
        ]
        findings = scanner.scan(raws)
        assert [(f.severity, f.confidence) for f in findings] == [("high", 0.7), ("low", 0.9)]

    def test_equal_confidence_preserves_input_order(self, scanner: SecretScanner) -> None:
        raws = [
            make_raw(finding_type="secret_key", confidence=0.5),
            make_raw(finding_type="secret_value", confidence=0.5),
        ]
        findings = scanner.scan(raws)
        assert findings[0].finding_type == "secret_key"
        assert findings[1].finding_type == "secret_value"

    def test_empty_list_returns_empty(self, scanner: SecretScanner) -> None:
        assert scanner.scan([]) == []

    def test_malformed_entry_is_skipped(self, scanner: SecretScanner) -> None:
        good = make_raw()
        bad: RawFinding = {"finding_type": "secret_value"}  # missing keys
        findings = scanner.scan([good, bad])
        assert len(findings) == 1

    def test_wrong_type_confidence_is_skipped(self, scanner: SecretScanner) -> None:
        bad = make_raw()
        bad["confidence"] = "not-a-number"  # type: ignore[assignment]
        findings = scanner.scan([bad])
        assert len(findings) == 0

    def test_finding_is_frozen(self) -> None:
        f = Finding(
            finding_type="secret_value",
            severity="high",
            confidence=0.9,
            location="x",
            detail="d",
            value_preview="v",
            matched_pattern="p",
            source="js_walk",
            risk="r",
        )
        import dataclasses

        try:
            f.severity = "low"  # type: ignore[misc]
        except dataclasses.FrozenInstanceError:
            pass
        else:
            raise AssertionError("expected FrozenInstanceError")


class TestSortFindings:
    """Ranking rules for the merged finding list (severity first, confidence second)."""

    def test_severity_dominates_confidence(self) -> None:
        findings = [
            make_finding(severity="info", confidence=1.0, location="info"),
            make_finding(severity="low", confidence=0.9, location="low"),
            make_finding(severity="medium", confidence=0.95, location="medium"),
            make_finding(severity="critical", confidence=0.1, location="critical"),
            make_finding(severity="high", confidence=0.7, location="high"),
        ]
        sort_findings(findings)
        assert [f.location for f in findings] == ["critical", "high", "medium", "low", "info"]

    def test_confidence_breaks_severity_ties(self) -> None:
        findings = [
            make_finding(severity="high", confidence=0.4, location="low-conf"),
            make_finding(severity="high", confidence=0.95, location="high-conf"),
        ]
        sort_findings(findings)
        assert [f.location for f in findings] == ["high-conf", "low-conf"]

    def test_unknown_severity_sorts_last(self) -> None:
        findings = [
            make_finding(severity="nonsense", confidence=1.0, location="unknown"),
            make_finding(severity="info", confidence=0.1, location="info"),
        ]
        sort_findings(findings)
        assert [f.location for f in findings] == ["info", "unknown"]

    def test_ties_keep_input_order(self) -> None:
        findings = [
            make_finding(severity="medium", confidence=0.6, location="first"),
            make_finding(severity="medium", confidence=0.6, location="second"),
        ]
        sort_findings(findings)
        assert [f.location for f in findings] == ["first", "second"]

    def test_severity_rank_is_ordered(self) -> None:
        ranks = [severity_rank(s) for s in ("critical", "high", "medium", "low", "info")]
        assert ranks == sorted(ranks)
        assert severity_rank("unknown") > severity_rank("info")

    def test_rank_ignores_label_case(self) -> None:
        assert severity_rank("HIGH") == severity_rank("high")
        assert severity_rank("MEDIUM") == severity_rank("medium")

    def test_mixed_case_severities_interleave(self) -> None:
        # Regression: CVE-cache findings carry the feed's uppercase label
        # ("HIGH") while the scanners emit lowercase ones; the HIGH finding
        # must not sink below the MEDIUM/LOW rows.
        findings = [
            make_finding(severity="MEDIUM", confidence=0.9, location="medium"),
            make_finding(severity="LOW", confidence=0.9, location="low"),
            make_finding(severity="HIGH", confidence=0.9, location="high"),
        ]
        sort_findings(findings)
        assert [f.location for f in findings] == ["high", "medium", "low"]


class TestDropLowConfidence:
    """The report filter behind scan --min-confidence (cli.scan.min_confidence)."""

    def test_threshold_zero_keeps_everything(self) -> None:
        findings = [make_finding(severity="info", confidence=0.3), make_finding(severity="high", confidence=0.9)]
        assert drop_low_confidence(findings, 0.0) == findings

    def test_findings_below_the_threshold_are_dropped(self) -> None:
        findings = [
            make_finding(severity="high", confidence=0.9, location="keep"),
            make_finding(severity="medium", confidence=0.5, location="drop"),
        ]
        assert [f.location for f in drop_low_confidence(findings, 0.6)] == ["keep"]

    def test_threshold_is_inclusive(self) -> None:
        findings = [make_finding(severity="medium", confidence=0.6)]
        assert len(drop_low_confidence(findings, 0.6)) == 1

    def test_threshold_above_every_confidence_drops_all(self) -> None:
        # The config allows thresholds up to 1.0 but the engine never emits
        # it: a 1.0 threshold empties the report.
        findings = [
            make_finding(confidence=0.9),
            make_finding(confidence=0.5),
            make_finding(confidence=0.3),
        ]
        assert drop_low_confidence(findings, 1.0) == []


class TestDropBelowSeverity:
    """The report filter behind scan --min-severity (cli.scan.min_severity)."""

    def test_lowest_level_keeps_everything(self) -> None:
        findings = [make_finding(severity="info", confidence=0.3), make_finding(severity="critical", confidence=0.9)]
        assert drop_below_severity(findings, "info") == findings

    def test_findings_below_the_level_are_dropped(self) -> None:
        findings = [
            make_finding(severity="critical", confidence=0.9, location="keep"),
            make_finding(severity="high", confidence=0.3, location="keep"),
            make_finding(severity="medium", confidence=0.9, location="drop"),
        ]
        assert [f.location for f in drop_below_severity(findings, "high")] == ["keep", "keep"]

    def test_level_is_inclusive(self) -> None:
        findings = [make_finding(severity="medium", confidence=0.6)]
        assert len(drop_below_severity(findings, "medium")) == 1

    def test_the_two_report_filters_compose(self) -> None:
        # --min-confidence and --min-severity apply together: a finding
        # survives only when it clears BOTH bars.  Each side must drop what
        # the other would keep, and the filter order cannot matter.
        findings = [
            make_finding(severity="high", confidence=0.9, location="both"),
            make_finding(severity="high", confidence=0.3, location="confidence-drops"),
            make_finding(severity="info", confidence=0.9, location="severity-drops"),
            make_finding(severity="info", confidence=0.3, location="neither"),
        ]
        confidence_first = drop_below_severity(drop_low_confidence(findings, 0.5), "high")
        severity_first = drop_low_confidence(drop_below_severity(findings, "high"), 0.5)
        assert [f.location for f in confidence_first] == ["both"]
        assert [f.location for f in severity_first] == ["both"]


class TestNormalizeSeverity:
    """CVE-cache severity labels mapped onto the canonical report scale."""

    def test_canonical_labels_are_lowercased(self) -> None:
        assert normalize_severity("HIGH") == "high"
        assert normalize_severity("Critical") == "critical"
        assert normalize_severity(" medium ") == "medium"

    def test_feed_synonyms_map_onto_canonical_labels(self) -> None:
        # GitHub Advisory calls medium "MODERATE"; NVD has an "INFORMATIONAL" tier.
        assert normalize_severity("MODERATE") == "medium"
        assert normalize_severity("moderate") == "medium"
        assert normalize_severity("INFORMATIONAL") == "info"

    def test_blank_and_unscored_labels_are_not_severities(self) -> None:
        assert normalize_severity(None) is None
        assert normalize_severity("") is None
        assert normalize_severity("   ") is None
        assert normalize_severity("UNKNOWN") is None
        assert normalize_severity("NONE") is None
        assert normalize_severity("nonsense") is None

    def test_scanner_orders_cache_and_scanner_labels(self) -> None:
        # A cache-sourced "HIGH" CVE finding outranks a scanner "medium" at equal confidence.
        findings = [
            make_finding(severity="medium", confidence=0.9, location="scanner"),
            make_finding(severity="HIGH", confidence=0.9, location="cache"),
        ]
        sort_findings(findings)
        assert [f.location for f in findings] == ["cache", "scanner"]


class TestRiskMapping:
    def test_the_shipped_file_holds_every_risk_text(self) -> None:
        # the model holds no second copy of the values: the ``risk_mapping``
        # section of the engine config is the only source
        assert all(f.is_required() for f in RiskMapping.model_fields.values())

    def test_default_key_describes_unnamed_finding_types(self) -> None:
        mapping = load_engine_config().risk_mapping
        assert mapping.describe("not_a_finding_type") == mapping.default
        assert mapping.default

    def test_known_types_have_distinct_risks(self, risk_mapping: RiskMapping) -> None:
        key_risk = risk_mapping.describe("secret_key")
        value_risk = risk_mapping.describe("secret_value")
        assert key_risk
        assert value_risk
        assert key_risk != value_risk

    def test_scanner_applies_mapping_per_type(self, scanner: SecretScanner, risk_mapping: RiskMapping) -> None:
        raws = [
            make_raw(finding_type="secret_key", severity="medium", confidence=0.5),
            make_raw(finding_type="secret_value", confidence=0.9),
        ]
        findings = scanner.scan(raws)
        assert {f.risk for f in findings} == {
            risk_mapping.describe("secret_key"),
            risk_mapping.describe("secret_value"),
        }

    def test_unknown_type_gets_default_risk(self, scanner: SecretScanner, risk_mapping: RiskMapping) -> None:
        raw = make_raw(finding_type="future_type")
        findings = scanner.scan([raw])
        assert len(findings) == 1
        # Unknown types land on the mapping file's `default` entry, not a
        # hardcoded string in this module.
        assert findings[0].risk == risk_mapping.default
        assert findings[0].risk != risk_mapping.describe("secret_value")
