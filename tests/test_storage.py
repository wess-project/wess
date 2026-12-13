"""Unit tests for the raw-finding → Finding conversion of storage-shaped
findings (through the shared ``SecretScanner`` adapter) and the JWT token
analysis (the ``analyze_jwt`` Python mirror).

The cookie audit and collectors live in ``test_storage_cookies.py`` and the
in-browser probe assets in ``test_storage_probes.py``.  The shared matching
engine has its own suite: ``test_secret_match.py``.
"""

from __future__ import annotations

from helpers import (
    CLEAN_TOKEN,
    EXPIRED_TOKEN,
    NONE_TOKEN,
    SENSITIVE_TOKEN,
    b64url,
    make_secrets,
)

from wess.config.engine_models import RiskMapping
from wess.core.findings import Finding
from wess.core.scanner.adapter import SecretScanner
from wess.core.scanner.secret_match import RawFinding, SecretMatcher


class TestStorageFindingConversion:
    """The one adapter (``SecretScanner``) over storage-shaped raw findings:
    the storage pipeline no longer has a wrapper of its own, so these pin the
    conversion the storage findings actually travel through."""

    def _raw(self, finding_type: str, severity: str, confidence: float) -> RawFinding:
        return {
            "finding_type": finding_type,
            "severity": severity,
            "confidence": confidence,
            "location": "cookie:auth_token",
            "detail": "d",
            "value_preview": "v",
            "matched_pattern": "p",
            "source": "storage",
        }

    def test_storage_findings_get_their_risk_texts(self, risk_mapping: RiskMapping) -> None:
        findings = SecretScanner(risk_mapping).scan(
            [self._raw("storage_secret", "high", 0.9), self._raw("cookie_flags", "medium", 0.8)]
        )
        assert [f.finding_type for f in findings] == ["storage_secret", "cookie_flags"]  # severity-sorted
        assert {f.risk for f in findings} == {
            risk_mapping.describe("storage_secret"),
            risk_mapping.describe("cookie_flags"),
        }
        assert findings[0].risk != risk_mapping.describe("secret_value")  # own texts, not the JS-walk ones

    def test_source_survives_conversion(self, risk_mapping: RiskMapping) -> None:
        findings = SecretScanner(risk_mapping).scan([self._raw("cookie_flags", "medium", 0.8)])
        assert findings[0].source == "storage"

    def test_malformed_entry_is_skipped(self, risk_mapping: RiskMapping) -> None:
        good = self._raw("cookie_flags", "medium", 0.8)
        findings: list[Finding] = SecretScanner(risk_mapping).scan([good, {"finding_type": "cookie_flags"}])
        assert len(findings) == 1

    def test_shipped_risk_texts_cover_storage_types(self, risk_mapping: RiskMapping) -> None:
        assert risk_mapping.storage_secret
        assert risk_mapping.cookie_flags
        assert risk_mapping.storage_quota


class TestJwtAnalysis:
    """The Python engine must mirror ``analyzeJwt`` in ``secret_matcher.js``."""

    def test_alg_none(self) -> None:
        secrets = make_secrets()
        matches = SecretMatcher(secrets).analyze_jwt(NONE_TOKEN)
        assert [(m.finding_type, m.severity, m.confidence) for m in matches] == [("token_analysis", "high", 0.9)]
        assert matches[0].matched_pattern == "jwt_alg_none"
        assert matches[0].detail == "Decoded JWT: alg=none"
        assert matches[0].value_preview == NONE_TOKEN[: secrets.preview_limit]

    def test_expired(self) -> None:
        matches = SecretMatcher(make_secrets()).analyze_jwt(EXPIRED_TOKEN, now=1700000000.0)
        assert [(m.severity, m.confidence, m.matched_pattern) for m in matches] == [("medium", 0.7, "jwt_expired")]
        assert matches[0].detail == "Decoded JWT: expired (exp=1600000000)"

    def test_sensitive_claims(self) -> None:
        matches = SecretMatcher(make_secrets()).analyze_jwt(SENSITIVE_TOKEN, now=1700000000.0)
        assert matches[0].matched_pattern == "jwt_sensitive_claims"
        assert matches[0].detail == "Decoded JWT: sensitive claims (api_key, password)"

    def test_clean_token_stays_silent(self) -> None:
        assert SecretMatcher(make_secrets()).analyze_jwt(CLEAN_TOKEN, now=1700000000.0) == []

    def test_unparseable_header_is_skipped(self) -> None:
        # The token matches the shape and decodes to textual text, but the
        # header is not JSON: the token yields no match.
        matcher = SecretMatcher(make_secrets())
        assert matcher.analyze_jwt("bm90IGpzb24h.eyJhbGciOiJIUzI1NiJ9.c2ln") == []

    def test_garbage_no_alg_and_bad_payloads_are_skipped(self) -> None:
        matcher = SecretMatcher(make_secrets())
        assert matcher.analyze_jwt("aaaaaaaaAAAAAAAA.bbb.ccc") == []
        assert matcher.analyze_jwt(b64url({"typ": "JWT"}) + "." + b64url({"sub": "1", "exp": 1600000000}) + ".c2ln") == []
        assert matcher.analyze_jwt(b64url([1, 2]) + "." + b64url({"sub": "1"}) + ".c2ln") == []
        assert matcher.analyze_jwt(b64url({"alg": "none"}) + "." + b64url([1, 2]) + ".c2ln") == []
        assert matcher.analyze_jwt(b64url({"alg": "HS256"}) + "." + b64url({"sub": "1", "exp": "1600000000"}) + ".c2ln") == []

    def test_bearer_embed_dedupe_and_cap(self) -> None:
        matcher = SecretMatcher(make_secrets())
        assert len(matcher.analyze_jwt("Bearer " + NONE_TOKEN)) == 1
        assert len(matcher.analyze_jwt(NONE_TOKEN + " " + NONE_TOKEN)) == 1
        many = " ".join(b64url({"alg": "none", "i": i}) + "." + b64url({"sub": str(i)}) + "." for i in range(40))
        assert len(matcher.analyze_jwt(many)) == 32

    def test_exclusion_on_the_raw_value_wins(self) -> None:
        matcher = SecretMatcher(make_secrets(exclusions=["fixture-exclude"]))
        assert matcher.analyze_jwt("fixture-exclude " + NONE_TOKEN) == []
