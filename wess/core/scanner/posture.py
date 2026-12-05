"""Posture findings: the slim model for security-posture observations.

The Posture probe reports deterministic browser state — a permission
granted to the origin, a feature the document's policy blocks, an
insecure context — not inferences, so posture observations carry none
of the detection metadata a vulnerability or secret finding needs: no
severity, confidence, risk text, value preview, references, or CVE
data.  A :class:`PostureFinding` is just its type, location, and detail.
"""

from __future__ import annotations

from dataclasses import dataclass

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
    location: str  #: ``permission:<name>``, ``feature-policy:<feature>``, or ``security-context``
    detail: str  #: human-readable description of the observed state


def build_posture_findings(raw_findings: list[dict[str, object]]) -> list[PostureFinding]:
    """Convert Posture probe wire dicts into :class:`PostureFinding` models.

    Malformed entries (missing keys, wrong types) are skipped rather
    than crashing the report — a single bad observation must not lose
    the rest of the scan.  Probe order is preserved: observations carry
    no severity or confidence, so there is nothing to rank them by.
    """
    findings: list[PostureFinding] = []
    for raw in raw_findings:
        try:
            findings.append(
                PostureFinding(
                    finding_type=POSTURE_FINDING_TYPE,
                    location=str(raw["location"]),
                    detail=str(raw["detail"]),
                )
            )
        except (KeyError, TypeError, ValueError) as e:
            log.debug("skipping malformed posture entry %r: %s", raw, e)
            continue
    return findings


__all__ = ["POSTURE_FINDING_TYPE", "PostureFinding", "build_posture_findings"]
