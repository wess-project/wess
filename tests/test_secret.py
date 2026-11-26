"""Unit tests for the SecretScanner adapter (core/scanner/secret.py)."""

from __future__ import annotations

from wess.core.scanner.secret import Finding, SecretScanner, risk_for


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

    def test_results_sorted_by_descending_confidence(self) -> None:
        raws = [
            make_raw(finding_type="secret_key", confidence=0.3),
            make_raw(finding_type="secret_value", confidence=0.9),
            make_raw(finding_type="secret_key", confidence=0.7),
        ]
        findings = SecretScanner().scan(raws)
        assert [f.confidence for f in findings] == [0.9, 0.7, 0.3]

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
