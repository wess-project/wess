"""Secret scanner adapter: converts in-browser JS finding dicts into Finding dataclasses.

The regex + entropy matching runs in the browser (see secret_matcher.js);
this module is a thin adapter for the report generator.

Each finding is enriched with a ``risk`` description from the
:class:`wess.config.engine_models.RiskMapping` the caller injects: the CLI takes it
from the loaded engine config (the ``risk_mapping`` section of
``wess/config/engine/risk_mapping.yaml``, ``engine.risk_mapping``) and passes it in. The mapping is a
flat finding type -> risk text model plus a ``default`` entry for finding
types it does not list; it is validated with the engine config, so a missing
or empty entry is a hard error rather than a silent fallback.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wess.config.engine_models import RiskMapping
from wess.core.findings import Finding, sort_findings
from wess.core.scanner.secret_match import RawFinding
from wess.utils.logging import get_logger

log = get_logger("secret")


class SecretScanner:
    """Thin adapter: converts in-browser JS finding dicts into Finding dataclasses.

    *risk_mapping* supplies every finding's ``risk`` text (the CLI loads the
    shipped file once, up front), so :meth:`scan` never touches the filesystem.
    """

    def __init__(self, risk_mapping: RiskMapping) -> None:
        self._risk_mapping = risk_mapping

    def scan(self, raw_findings: list[RawFinding]) -> list[Finding]:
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
            # The declared wire shape, but the values came from the
            # browser: coerce defensively; the except below skips entries
            # coercion cannot rescue.
            entry: Mapping[str, Any] = raw
            try:
                finding_type = str(entry["finding_type"])
                findings.append(
                    Finding(
                        finding_type=finding_type,
                        severity=str(entry["severity"]),
                        confidence=float(entry["confidence"]),
                        location=str(entry["location"]),
                        detail=str(entry["detail"]),
                        value_preview=str(entry["value_preview"]),
                        matched_pattern=str(entry["matched_pattern"]),
                        source=str(entry["source"]),
                        risk=self._risk_mapping.describe(finding_type),
                    )
                )
            except (KeyError, TypeError, ValueError) as e:
                # A dropped entry is a silently lost finding — surface it at
                # WARNING (the default level), not DEBUG.
                log.warning("skipping malformed finding entry %r: %s", raw, e)
                continue
        sort_findings(findings)
        return findings


__all__ = [
    "SecretScanner",
]
