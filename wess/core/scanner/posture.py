"""Posture findings: the slim model for security-posture observations.

The Posture probe reports deterministic browser state — a permission
granted to the origin, a feature the document's policy blocks, an
insecure context — not inferences, so posture observations carry none
of the detection metadata a vulnerability or secret finding needs: no
severity, confidence, risk text, value preview, references, or CVE
data.  A :class:`PostureFinding` is just its type, location, and detail.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from wess.core.scanner.secret_match import RawFinding
from wess.utils.logging import get_logger

log = get_logger("posture")

#: The finding type every posture observation carries.
POSTURE_FINDING_TYPE = "permission_posture"


@dataclass(frozen=True)
class PostureFinding:
    """One security-posture observation from the Posture probe.

    Deliberately slim: the probe's raw wire dicts carry only location
    and detail; the finding type is this module's constant, so nothing
    else needs to cross the IPC boundary.
    """

    finding_type: str  #: always :data:`POSTURE_FINDING_TYPE`
    location: str  #: Location string in the grammar of :mod:`wess.core.locations`
    detail: str  #: human-readable description of the observed state


def build_posture_findings(raw_findings: list[RawFinding]) -> list[PostureFinding]:
    """Convert Posture probe wire dicts into :class:`PostureFinding` models.

    Posture entries fill only ``location`` and ``detail`` of the wire
    shape (its ``total=False``); observations carry no severity or
    confidence, so there is nothing to rank them by.  Malformed entries
    (missing keys, wrong types) are skipped rather than crashing the
    report — a single bad observation must not lose the rest of the
    scan.  Probe order is preserved.
    """
    findings: list[PostureFinding] = []
    for raw in raw_findings:
        # The declared wire shape, but the values came from the browser:
        # coerce defensively; the except below skips what it cannot rescue.
        entry: Mapping[str, Any] = raw
        try:
            findings.append(
                PostureFinding(
                    finding_type=POSTURE_FINDING_TYPE,
                    location=str(entry["location"]),
                    detail=str(entry["detail"]),
                )
            )
        except (KeyError, TypeError, ValueError) as e:
            # A dropped entry is a silently lost posture finding — surface it
            # at WARNING (the default level), not DEBUG.
            log.warning("skipping malformed posture entry %r: %s", raw, e)
            continue
    return findings


__all__ = ["POSTURE_FINDING_TYPE", "PostureFinding", "build_posture_findings"]
