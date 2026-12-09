"""Unit tests for the slim posture model (wess/core/scanner/posture.py)."""

from __future__ import annotations

from wess.core.scanner.posture import POSTURE_FINDING_TYPE, PostureFinding, build_posture_findings


class TestBuildPostureFindings:
    def test_builds_models(self) -> None:
        raw: list[dict[str, object]] = [
            {"location": "permission:camera", "detail": "Permission 'camera' is granted to this origin"}
        ]
        out = build_posture_findings(raw)
        assert out == [
            PostureFinding(
                finding_type=POSTURE_FINDING_TYPE,
                location="permission:camera",
                detail="Permission 'camera' is granted to this origin",
            )
        ]

    def test_model_is_slim(self) -> None:
        # The posture model carries no detection metadata: no severity,
        # confidence, risk text, value preview, references, or CVE attributes.
        out = build_posture_findings([{"location": "security-context", "detail": "insecure"}])
        attrs = ("severity", "confidence", "risk", "value_preview", "matched_pattern", "source", "references", "cve")
        for attr in attrs:
            assert not hasattr(out[0], attr), attr

    def test_extra_wire_fields_are_ignored(self) -> None:
        raw: list[dict[str, object]] = [
            {"location": "permission:camera", "detail": "granted", "severity": "info", "confidence": 0.9}
        ]
        out = build_posture_findings(raw)
        assert out[0].finding_type == POSTURE_FINDING_TYPE
        assert not hasattr(out[0], "severity")

    def test_probe_order_preserved(self) -> None:
        raw: list[dict[str, object]] = [
            {"location": "permission:camera", "detail": "a"},
            {"location": "feature-policy:usb", "detail": "b"},
            {"location": "security-context", "detail": "c"},
        ]
        out = build_posture_findings(raw)
        assert [f.location for f in out] == ["permission:camera", "feature-policy:usb", "security-context"]

    def test_malformed_entries_skipped(self) -> None:
        raw: list[dict[str, object]] = [
            {"detail": "no location"},
            {"location": "permission:camera"},  # missing detail
            {"location": "permission:camera", "detail": "ok"},
        ]
        out = build_posture_findings(raw)
        assert [f.detail for f in out] == ["ok"]

    def test_empty_input(self) -> None:
        assert build_posture_findings([]) == []
