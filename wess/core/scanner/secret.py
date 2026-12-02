"""Secret scanner adapter: converts in-browser JS finding dicts into Finding dataclasses.

The regex + entropy matching runs in the browser (see secret_matcher.js);
this module is a thin adapter for the report generator.

Each finding is enriched with a ``risk`` description looked up from
``wess/config/risk_mapping.json`` by ``finding_type``. The mapping file is
a flat JSON object (finding_type -> risk text) so it stays simple to read
and extend; unknown finding types fall back to a generic description.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from wess.core.cve import CveDetail
from wess.utils.logging import get_logger

log = get_logger("secret")

_RISK_MAPPING_PATH = Path(__file__).parent.parent.parent / "config" / "risk_mapping.json"

#: Severity ranking used to order findings: lower rank = more severe.
#: Severities are canonical (lowercase); see :func:`normalize_severity`.
_SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

#: Upstream feed spellings that mean a canonical severity under another name.
_SEVERITY_ALIASES: dict[str, str] = {"moderate": "medium", "informational": "info"}

_FALLBACK_RISK = "A security finding was detected; review the detail and location for context."


@lru_cache(maxsize=1)
def _load_risk_mapping() -> dict[str, str]:
    """Load the finding-type -> risk description mapping (cached)."""
    try:
        data = json.loads(_RISK_MAPPING_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        log.warning("risk mapping unavailable (%s); using fallback risk descriptions: %s", type(e).__name__, e)
        return {}
    return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


def risk_for(finding_type: str) -> str:
    """Return the risk description for a finding type (fallback for unknown types)."""
    return _load_risk_mapping().get(finding_type, _FALLBACK_RISK)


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
    risk: str  # what the risk related to this finding is (from risk_mapping.json)
    references: tuple[str, ...] = ()  # source URLs backing the finding (NVD / GitHub Advisory)
    cve: CveDetail | None = None  # structured CVE cache data backing a cve_match finding


def normalize_severity(severity: str | None) -> str | None:
    """Map a severity label onto the canonical scale, case-insensitively.

    The CVE cache stores the label the feed published (NVD ``baseSeverity``,
    GitHub Advisory ``severity``), so labels arrive as ``HIGH`` or ``MODERATE``
    while the scanners emit ``high`` / ``medium``. Returns ``None`` for blank or
    unrecognised labels (``""``, ``"UNKNOWN"``) so callers fall back to their own
    default instead of ranking an unrecognised label as a severity.
    """
    if not severity:
        return None
    key = severity.strip().lower()
    if key in _SEVERITY_ORDER:
        return key
    return _SEVERITY_ALIASES.get(key)


def severity_rank(severity: str) -> int:
    """Return the sort rank for a severity (0 = most severe); unknown severities rank last.

    Case-insensitive: ``"HIGH"`` and ``"high"`` rank alike.
    """
    canonical = normalize_severity(severity)
    if canonical is None:
        return len(_SEVERITY_ORDER)
    return _SEVERITY_ORDER[canonical]


def _finding_sort_key(finding: Finding) -> tuple[int, float]:
    """Sort key: severity first (most severe first), then confidence (highest first)."""
    return (severity_rank(finding.severity), -finding.confidence)


def sort_findings(findings: list[Finding]) -> None:
    """Sort findings in place by descending (severity, confidence).

    A higher-severity finding always outranks a lower-severity one, whatever
    their confidences: ``(high, 0.7)`` comes before ``(low, 0.9)``. Within one
    severity level the higher confidence wins. The sort is stable, so findings
    equal on both keys keep their input order.
    """
    findings.sort(key=_finding_sort_key)


class SecretScanner:
    """Thin adapter: converts in-browser JS finding dicts into Finding dataclasses."""

    def scan(self, raw_findings: list[dict[str, object]]) -> list[Finding]:
        """Convert raw JS finding dicts into Finding dataclasses.

        Malformed entries (missing keys, wrong types) are skipped rather
        than crashing the report — a single bad finding must not lose the
        rest of the scan.

        The ``risk`` field is derived from the finding type via the risk
        mapping file; it is not read from the raw dict.

        Results are sorted by descending (severity, confidence): the most
        severe findings come first, and within one severity level the highest
        confidence wins (see :func:`sort_findings`).
        """
        findings: list[Finding] = []
        for raw in raw_findings:
            try:
                finding_type = str(raw["finding_type"])
                findings.append(
                    Finding(
                        finding_type=finding_type,
                        severity=str(raw["severity"]),
                        confidence=float(raw["confidence"]),  # type: ignore[arg-type]
                        location=str(raw["location"]),
                        detail=str(raw["detail"]),
                        value_preview=str(raw["value_preview"]),
                        matched_pattern=str(raw["matched_pattern"]),
                        source=str(raw["source"]),
                        risk=risk_for(finding_type),
                    )
                )
            except (KeyError, TypeError, ValueError) as e:
                log.debug("skipping malformed finding entry %r: %s", raw, e)
                continue
        sort_findings(findings)
        return findings


__all__ = ["Finding", "SecretScanner", "normalize_severity", "risk_for", "severity_rank", "sort_findings"]
