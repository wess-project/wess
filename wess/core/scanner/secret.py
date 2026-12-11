"""Secret scanner adapter: converts in-browser JS finding dicts into Finding dataclasses.

The regex + entropy matching runs in the browser (see secret_matcher.js);
this module is a thin adapter for the report generator.

Each finding is enriched with a ``risk`` description from the
:class:`wess.config.models.RiskMapping` the caller injects: the CLI takes it
from the loaded engine config (the ``risk_mapping`` section of
``engine.yaml``, ``engine.risk_mapping``) and passes it in. The mapping is a
flat finding type -> risk text model plus a ``default`` entry for finding
types it does not list; it is validated with the engine config, so a missing
or empty entry is a hard error rather than a silent fallback.
"""

from __future__ import annotations

from dataclasses import dataclass

from wess.config.models import SEVERITY_LEVELS, RiskMapping
from wess.core.cve import CveDetail
from wess.utils.logging import get_logger

log = get_logger("secret")

#: Severity ranking used to order findings: lower rank = more severe.  Derived
#: from the canonical scale (``SEVERITY_LEVELS``, declared in the config model
#: so ``--min-severity`` validates against the same vocabulary); severities are
#: canonical (lowercase), see :func:`normalize_severity`.
_SEVERITY_ORDER: dict[str, int] = {level: rank for rank, level in enumerate(SEVERITY_LEVELS)}

#: Upstream feed spellings that mean a canonical severity under another name.
_SEVERITY_ALIASES: dict[str, str] = {"moderate": "medium", "informational": "info"}


@dataclass(frozen=True)
class Finding:
    """A single security finding produced by the scan."""

    # secret_* | vuln_header/vuln_path/cve_match | storage_secret/cookie_flags
    finding_type: str
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    confidence: float  # 0.0 - 1.0
    location: str  # JS path, URL, or "cookie:<name>"
    detail: str  # human-readable description
    value_preview: str  # truncated (<=80 chars), never full secret
    matched_pattern: str  # which pattern fired
    source: str  # "js_walk" | "network" | "storage" | "interaction" | "library"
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


class SecretScanner:
    """Thin adapter: converts in-browser JS finding dicts into Finding dataclasses.

    *risk_mapping* supplies every finding's ``risk`` text (the CLI loads the
    shipped file once, up front), so :meth:`scan` never touches the filesystem.
    """

    def __init__(self, risk_mapping: RiskMapping) -> None:
        self._risk_mapping = risk_mapping

    def scan(self, raw_findings: list[dict[str, object]]) -> list[Finding]:
        """Convert raw JS finding dicts into Finding dataclasses.

        Malformed entries (missing keys, wrong types) are skipped rather
        than crashing the report — a single bad finding must not lose the
        rest of the scan.

        The ``risk`` field is looked up by finding type in the injected
        mapping; it is not read from the raw dict.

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
                        risk=self._risk_mapping.describe(finding_type),
                    )
                )
            except (KeyError, TypeError, ValueError) as e:
                log.debug("skipping malformed finding entry %r: %s", raw, e)
                continue
        sort_findings(findings)
        return findings


__all__ = [
    "Finding",
    "SecretScanner",
    "drop_below_severity",
    "drop_low_confidence",
    "normalize_severity",
    "severity_rank",
    "sort_findings",
]
