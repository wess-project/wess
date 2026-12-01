"""Unit tests for the SecretScanner adapter (core/scanner/secret.py)."""

from __future__ import annotations

from wess.core.scanner.secret import (
    Finding,
    SecretScanner,
    normalize_severity,
    risk_for,
    severity_rank,
    sort_findings,
)


def make_raw(
    finding_type: str = "secret_value",
    severity: str = "high",
    confidence: float = 0.9,
    location: str = "window.apiKey",
    detail: str = "Value matches known secret format",
    value_preview: str = "AKIAIOSFODNN7EXAMPLE",
    matched_pattern: str = "AKIA[A-Z0-9]{16}",
    source: str = "js_walk",
) -> dict[str, object]:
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
    def test_converts_valid_finding(self) -> None:
        raw = make_raw()
        findings = SecretScanner().scan([raw])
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
        assert f.risk == risk_for("secret_value")

    def test_converts_multiple_findings(self) -> None:
        raws = [make_raw(), make_raw(finding_type="secret_key", severity="medium", confidence=0.5)]
        findings = SecretScanner().scan(raws)
        assert len(findings) == 2
        assert findings[0].finding_type == "secret_value"
        assert findings[1].finding_type == "secret_key"

    def test_same_severity_sorted_by_descending_confidence(self) -> None:
        raws = [
            make_raw(finding_type="secret_key", confidence=0.3),
            make_raw(finding_type="secret_value", confidence=0.9),
            make_raw(finding_type="secret_key", confidence=0.7),
        ]
        findings = SecretScanner().scan(raws)
        assert [f.confidence for f in findings] == [0.9, 0.7, 0.3]

    def test_severity_outranks_confidence(self) -> None:
        """A (low, 0.9) finding must rank below a (high, 0.7) finding."""
        raws = [
            make_raw(finding_type="secret_key", severity="low", confidence=0.9),
            make_raw(finding_type="secret_value", severity="high", confidence=0.7),
        ]
        findings = SecretScanner().scan(raws)
        assert [(f.severity, f.confidence) for f in findings] == [("high", 0.7), ("low", 0.9)]

    def test_equal_confidence_preserves_input_order(self) -> None:
        raws = [
            make_raw(finding_type="secret_key", confidence=0.5),
            make_raw(finding_type="secret_value", confidence=0.5),
        ]
        findings = SecretScanner().scan(raws)
        assert findings[0].finding_type == "secret_key"
        assert findings[1].finding_type == "secret_value"

    def test_empty_list_returns_empty(self) -> None:
        assert SecretScanner().scan([]) == []

    def test_malformed_entry_is_skipped(self) -> None:
        good = make_raw()
        bad = {"finding_type": "secret_value"}  # missing keys
        findings = SecretScanner().scan([good, bad])
        assert len(findings) == 1

    def test_wrong_type_confidence_is_skipped(self) -> None:
        bad = make_raw()
        bad["confidence"] = "not-a-number"  # type: ignore[assignment]
        findings = SecretScanner().scan([bad])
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

    @staticmethod
    def make_finding(severity: str, confidence: float, location: str = "loc") -> Finding:
        return Finding(
            finding_type="secret_value",
            severity=severity,
            confidence=confidence,
            location=location,
            detail="d",
            value_preview="v",
            matched_pattern="p",
            source="js_walk",
            risk="r",
        )

    def test_severity_dominates_confidence(self) -> None:
        findings = [
            self.make_finding("info", 1.0, "info"),
            self.make_finding("low", 0.9, "low"),
            self.make_finding("medium", 0.95, "medium"),
            self.make_finding("critical", 0.1, "critical"),
            self.make_finding("high", 0.7, "high"),
        ]
        sort_findings(findings)
        assert [f.location for f in findings] == ["critical", "high", "medium", "low", "info"]

    def test_confidence_breaks_severity_ties(self) -> None:
        findings = [
            self.make_finding("high", 0.4, "low-conf"),
            self.make_finding("high", 0.95, "high-conf"),
        ]
        sort_findings(findings)
        assert [f.location for f in findings] == ["high-conf", "low-conf"]

    def test_unknown_severity_sorts_last(self) -> None:
        findings = [
            self.make_finding("nonsense", 1.0, "unknown"),
            self.make_finding("info", 0.1, "info"),
        ]
        sort_findings(findings)
        assert [f.location for f in findings] == ["info", "unknown"]

    def test_ties_keep_input_order(self) -> None:
        findings = [
            self.make_finding("medium", 0.6, "first"),
            self.make_finding("medium", 0.6, "second"),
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
            self.make_finding("MEDIUM", 0.9, "medium"),
            self.make_finding("LOW", 0.9, "low"),
            self.make_finding("HIGH", 0.9, "high"),
        ]
        sort_findings(findings)
        assert [f.location for f in findings] == ["high", "medium", "low"]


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
            TestSortFindings.make_finding("medium", 0.9, "scanner"),
            TestSortFindings.make_finding("HIGH", 0.9, "cache"),
        ]
        sort_findings(findings)
        assert [f.location for f in findings] == ["cache", "scanner"]


class TestRiskMapping:
    def test_known_types_have_distinct_risks(self) -> None:
        key_risk = risk_for("secret_key")
        value_risk = risk_for("secret_value")
        assert key_risk
        assert value_risk
        assert key_risk != value_risk

    def test_scanner_applies_mapping_per_type(self) -> None:
        raws = [
            make_raw(finding_type="secret_key", severity="medium", confidence=0.5),
            make_raw(finding_type="secret_value", confidence=0.9),
        ]
        findings = SecretScanner().scan(raws)
        assert {f.risk for f in findings} == {risk_for("secret_key"), risk_for("secret_value")}

    def test_unknown_type_gets_fallback_risk(self) -> None:
        raw = make_raw(finding_type="future_type")
        findings = SecretScanner().scan([raw])
        assert len(findings) == 1
        assert findings[0].risk  # non-empty
        assert findings[0].risk != risk_for("secret_value")
