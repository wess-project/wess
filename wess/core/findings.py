"""The finding shape every scanner produces, and its report-ordering helpers.

:class:`Finding` is the one currency the whole pipeline trades in: the
scanners (secret matching, vulnerability correlation, storage audit,
library inventory) each emit it, and the report layer sorts, filters and
renders it.  It lives here — beside the CVE model it carries, below the
scanner package — so no scanner has to import another scanner's module for
the shared shape.

The helpers order and filter a list of findings for the report: severity
dominates the ranking (a higher-severity finding always outranks a
lower-severity one, whatever their confidences), confidence orders findings
within one severity level, and the two ``drop_*`` filters are the report's
``--min-confidence`` / ``--min-severity`` knobs.
"""

from __future__ import annotations

from dataclasses import dataclass

from wess.config.vocabulary import SEVERITY_LEVELS
from wess.core.cve import CveDetail

#: Severity ranking used to order findings: lower rank = more severe.  Derived
#: from the canonical scale (``SEVERITY_LEVELS``, declared in
#: ``wess.config.vocabulary`` so ``--min-severity`` validates against the
#: same set); severities are canonical (lowercase), see :func:`normalize_severity`.
_SEVERITY_ORDER: dict[str, int] = {level: rank for rank, level in enumerate(SEVERITY_LEVELS)}

#: Upstream feed spellings that mean a canonical severity under another name.
_SEVERITY_ALIASES: dict[str, str] = {"moderate": "medium", "informational": "info"}


@dataclass(frozen=True)
class Finding:
    """A single security finding produced by the scan."""

    # e.g. secret_value, token_analysis, cookie_flags, storage_secret, cve_match, vuln_path
    finding_type: str
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    confidence: float  # 0.0 - 1.0
    location: str  # JS path, URL, or "cookie:<name>"
    detail: str  # human-readable description
    value_preview: str  # truncated to preview_limit, never full secret
    matched_pattern: str  # which pattern fired
    source: str  # "js_walk" | "network" | "storage" | "library"
    risk: str  # what the risk related to this finding is (from the injected RiskMapping)
    references: tuple[str, ...] = ()  # source URLs backing the finding (NVD / GitHub Advisory)
    cve: CveDetail | None = None  # structured CVE cache data backing a cve_match finding
    third_party: bool = False  # True when the finding's location points at a domain other than the scan target's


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


def drop_low_confidence(findings: list[Finding], min_confidence: float) -> list[Finding]:
    """Drop findings whose confidence is below *min_confidence*.

    The report filter behind ``scan --min-confidence`` (config
    ``cli.scan.min_confidence``): a threshold of 0 keeps everything.
    Confidence only orders findings within a severity level — dropping
    never re-ranks what remains.
    """
    if min_confidence <= 0:
        return findings
    return [f for f in findings if f.confidence >= min_confidence]


def drop_below_severity(findings: list[Finding], min_severity: str) -> list[Finding]:
    """Drop findings whose severity ranks below *min_severity*.

    The report filter behind ``scan --min-severity`` (config
    ``cli.scan.min_severity``): the lowest level (``info``) keeps everything.
    Severity dominates the report's ranking — dropping never re-ranks what
    remains.  The scale is fixed, and config validation rejects an
    unrecognised level before a scan starts, so only canonical levels arrive.
    """
    floor = severity_rank(min_severity)
    return [f for f in findings if severity_rank(f.severity) <= floor]
