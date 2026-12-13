"""Cross-engine parity for the secret-matching scoring contract.

The in-browser ``secret_matcher.js`` and the Python ``secret_match.py``
mirror each other tier for tier, and every report ranks, folds, and filters
on the ``(severity, confidence)`` pair they emit.  This test runs both
engines over one corpus with the shipped config and asserts the scoring
fields agree — a change to one side that the other does not mirror fails
here instead of leaking into reports.

The corpus covers every tier: the key-name tier, the value-format tier, the
placeholder demotion, both entropy tiers at both buckets, the encoded-view
path, and the JWT signals.  Detail wording is pinned separately by each
side's own suite; this test owns the scoring contract only.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import Any

import pytest
from helpers import (
    AKIA,
    CLEAN_TOKEN,
    ENCODED_SECRET,
    EXPIRED_TOKEN,
    HIGH_ENTROPY,
    NONE_TOKEN,
    SENSITIVE_TOKEN,
    make_secrets,
)

from wess.core.scanner.secret_match import RawFinding, SecretMatch, SecretMatcher, patterns_payload

HARNESS = Path(__file__).parent / "node" / "dump_matcher_findings.js"

#: The wire shape both engines emit: the eight :class:`RawFinding` keys.
RAW_KEYS = sorted(RawFinding.__annotations__)

#: Fields the Python mirror's :class:`SecretMatch` leaves to the frame
#: boundary: the walker fills them per record, the JS matcher fills them
#: inline with empty/static values.
FRAME_FIELDS = {"location", "source"}

#: 50 distinct characters: H ≈ 5.64, at or above the shipped threshold +
#: strong margin — the strong entropy bucket on both tiers.
STRONG = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr012345"

#: The shipped AKIA example key, base64url-wrapped: the value tier must
#: fire on the decoded view while the raw blob reads as an opaque token.
B64_BLOB = base64.urlsafe_b64encode(ENCODED_SECRET.encode()).rstrip(b"=").decode()

#: One case per tier, mirroring the corpus the node-side suites exercise.
MATCH_CASES: list[tuple[str, str]] = [
    ("apiKey", "short"),  # key-name tier
    ("aws_cred", AKIA),  # value-format tier
    ("apiKey", "AKIAIOSFODNN7EXAMPLE"),  # placeholder demotion
    ("auth_token", HIGH_ENTROPY),  # gated entropy, weak bucket
    ("auth_token", STRONG),  # gated entropy, strong bucket
    ("buildId", HIGH_ENTROPY),  # opaque entropy, weak bucket
    ("buildId", STRONG),  # opaque entropy, strong bucket
    ("data", ENCODED_SECRET),  # value tier on the raw value
    ("data", B64_BLOB),  # value tier via the base64 view
]

JWT_CASES = [NONE_TOKEN, EXPIRED_TOKEN, SENSITIVE_TOKEN, CLEAN_TOKEN]

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _run_harness(tmp_path: Path) -> dict[str, Any]:
    cases = {
        "config": patterns_payload(make_secrets()),
        "matchCases": MATCH_CASES,
        "jwtCases": JWT_CASES,
    }
    cases_path = tmp_path / "cases.json"
    cases_path.write_text(json.dumps(cases))
    proc = subprocess.run(  # nosec B603 B607
        ["node", str(HARNESS), str(cases_path)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"harness failed: {proc.stderr}"
    result: dict[str, Any] = json.loads(proc.stdout)
    return result


def _scoring(matches) -> list[tuple[str, str, float]]:
    """The comparable projection: (finding_type, severity, confidence)."""
    return sorted((m.finding_type, m.severity, m.confidence) for m in matches)


class TestMatcherParity:
    def test_match_scoring_agrees_across_engines(self, tmp_path: Path) -> None:
        dumped = _run_harness(tmp_path)
        matcher = SecretMatcher(make_secrets())
        for (key, value), js_case in zip(MATCH_CASES, dumped["match"], strict=True):
            py = _scoring(matcher.match(key, value))
            js = sorted((t, s, c) for t, s, c in js_case["scoring"])
            assert py == js, f"{key!r} = {value!r}: python {py} != js {js}"
            if js_case["keys"]:  # cases with no findings dump no keys
                assert js_case["keys"] == RAW_KEYS, f"{key!r} = {value!r}: js keys {js_case['keys']}"

    def test_jwt_scoring_agrees_across_engines(self, tmp_path: Path) -> None:
        dumped = _run_harness(tmp_path)
        matcher = SecretMatcher(make_secrets())
        for value, js_case in zip(JWT_CASES, dumped["jwt"], strict=True):
            py = _scoring(matcher.analyze_jwt(value))
            js = sorted((t, s, c) for t, s, c in js_case["scoring"])
            assert py == js, f"jwt {value[:24]}...: python {py} != js {js}"
            if js_case["keys"]:  # clean tokens produce no findings
                assert js_case["keys"] == RAW_KEYS, f"jwt {value[:24]}...: js keys {js_case['keys']}"

    def test_python_mirror_fields_are_the_wire_shape_minus_frame_fields(self) -> None:
        """The Python scoring tier is the wire shape less the frame fields."""
        mirror = {f.name for f in dataclasses.fields(SecretMatch)}
        assert mirror <= set(RAW_KEYS)
        assert set(RAW_KEYS) - mirror == FRAME_FIELDS
