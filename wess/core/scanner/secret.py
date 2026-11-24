"""Secret scanner adapter: converts in-browser JS finding dicts into Finding dataclasses.

The regex + entropy matching runs in the browser (see secret_matcher.js);
this module is a thin adapter for the report generator.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    """A single security finding produced by the scan."""

    finding_type: str  # "secret_key" | "secret_value" | "vuln_header" | "vuln_path" | "cve_match"
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    confidence: float  # 0.0 - 1.0
    location: str  # JS path or URL
    detail: str  # human-readable description
    value_preview: str  # truncated (<=80 chars), never full secret
    matched_pattern: str  # which pattern fired
    source: str  # "js_walk" | "network" | "interaction"


class SecretScanner:
    """Thin adapter: converts in-browser JS finding dicts into Finding dataclasses."""

    def scan(self, raw_findings: list[dict[str, object]]) -> list[Finding]:
        """Convert raw JS finding dicts into Finding dataclasses.

        Malformed entries (missing keys, wrong types) are skipped rather
        than crashing the report — a single bad finding must not lose the
        rest of the scan.

        Results are sorted by descending confidence (highest first).
        """
        findings: list[Finding] = []
        for raw in raw_findings:
            try:
                findings.append(
                    Finding(
                        finding_type=str(raw["finding_type"]),
                        severity=str(raw["severity"]),
                        confidence=float(raw["confidence"]),  # type: ignore[arg-type]
                        location=str(raw["location"]),
                        detail=str(raw["detail"]),
                        value_preview=str(raw["value_preview"]),
                        matched_pattern=str(raw["matched_pattern"]),
                        source=str(raw["source"]),
                    )
                )
            except (KeyError, TypeError, ValueError):
                continue
        findings.sort(key=lambda f: f.confidence, reverse=True)
        return findings


__all__ = ["Finding", "SecretScanner"]
