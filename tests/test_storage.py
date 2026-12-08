"""Unit tests for the client-side storage audit (cookies + Web Storage + IndexedDB +
Cache API + OPFS + Posture + Quota inventory).

Covers the Python secret matcher mirror (``secret_match.py``), the pure
cookie audit (``audit_cookies`` on plain dicts), the script-cookie
(``document.cookie`` / ``cookieStore``) and ``Set-Cookie`` collectors, the
``StorageScanner`` adapter, the in-browser Web Storage / IndexedDB /
Cache API / OPFS / Service Worker / Push / Posture / Quota inventory / Escape probe
assets, and the JWT token analysis (the ``analyze_jwt`` mirror and its cookie-audit wiring).
"""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from wess.config.defaults import engine_section_model
from wess.config.loading import load_engine_config
from wess.config.models import RiskMapping, SecretPatterns, StorageConfig
from wess.core.network import NetworkRecord
from wess.core.scanner import storage as storage_mod
from wess.core.scanner.secret import Finding
from wess.core.scanner.secret_match import PREVIEW_LIMIT, SecretMatcher
from wess.core.scanner.storage import (
    _LAZY_MUTATION_NOTE,
    _LAZY_WRITE_NOTE,
    ESCAPE_SURFACES,
    SetCookieObservations,
    StorageScanner,
    _origin_of,
    _run_frame_probe,
    audit_cookies,
    build_cache_probe_script,
    build_escapes_init_script,
    build_escapes_probe_script,
    build_indexeddb_probe_script,
    build_opfs_probe_script,
    build_posture_probe_script,
    build_quota_probe_script,
    build_storage_probe_script,
    build_sw_probe_script,
    diff_lazy_findings,
    escape_probe_enabled,
    inspect_set_cookie_headers,
    probe_cache_api,
    probe_escapes,
    probe_inventory,
    probe_lazy_storage,
    probe_opfs,
    probe_posture,
    probe_push,
    probe_service_worker,
    script_cookie_names,
)

#: Shipped engine config; the probe-wiring tests inject its bounds and the
#: posture probe its name lists (the pinned cap assertions match these).
_ENGINE = load_engine_config()

#: 40 distinct-ish chars: Shannon entropy ~4.82 > the shipped 4.0 threshold.
HIGH_ENTROPY = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0"
#: Matches the shipped AKIA value pattern; entropy ~3.35 < 4.0 (no entropy
#: tier).  Not the shipped AWS example key — that exact value is a
#: placeholder (secrets.placeholder_patterns) and would be demoted.
AKIA = "AKIATESTKEYFORUNITTEST"
#: Known-format secret; base64/percent/JSON wrappers exercise the normalization views.
ENCODED_SECRET = "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"


def b64url(obj: Any) -> str:
    """Base64url without padding — the JWT segment encoding."""
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


#: JWT canaries mirroring the node-side tests: unsigned, expired, sensitive
#: claims, and a clean (signed, future exp) token that must stay silent.
NONE_TOKEN = b64url({"alg": "none", "typ": "JWT"}) + "." + b64url({"sub": "1234567890"}) + "."
EXPIRED_TOKEN = b64url({"alg": "HS256", "typ": "JWT"}) + "." + b64url({"sub": "123", "exp": 1600000000}) + ".c2ln"
SENSITIVE_TOKEN = (
    b64url({"alg": "HS256", "typ": "JWT"}) + "." + b64url({"sub": "123", "api_key": "x", "password": "y"}) + ".c2ln"
)
CLEAN_TOKEN = b64url({"alg": "HS256", "typ": "JWT"}) + "." + b64url({"sub": "123", "exp": 4102444800}) + ".c2ln"


def make_secrets(**overrides: Any) -> SecretPatterns:
    return engine_section_model("secrets", SecretPatterns, overrides=overrides)


def make_storage(**overrides: Any) -> StorageConfig:
    return StorageConfig._from_default_config(overrides)


def cookie(name: str, value: str, **flags: Any) -> dict[str, Any]:
    """One Playwright ``context.cookies()`` entry with sane Chromium defaults."""
    return {"name": name, "value": value, "domain": ".example.com", "path": "/", "sameSite": "Lax", **flags}


def audit(
    cookies: list[dict[str, Any]],
    *,
    js_names: list[str] | None = None,
    server_set: list[str] | None = None,
    samesite_absent: list[str] | None = None,
    url: str = "http://example.com",
    storage_cfg: StorageConfig | None = None,
    secret_cfg: SecretPatterns | None = None,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Run the audit; by default the script view sees every cookie (nothing is HttpOnly)."""
    names = js_names if js_names is not None else [str(c.get("name", "")) for c in cookies]
    observations = SetCookieObservations(
        seen=frozenset(server_set or ()), samesite_absent=frozenset(samesite_absent or ())
    )
    return audit_cookies(
        cookies, names, observations, url, storage_cfg or make_storage(), secret_cfg or make_secrets(), now
    )


class TestSecretMatcher:
    """The Python engine must mirror secret_matcher.js tiers and wording."""

    def test_key_tier(self) -> None:
        matches = SecretMatcher(make_secrets()).match("apiKey", "short")
        assert [(m.finding_type, m.severity, m.confidence) for m in matches] == [("secret_key", "medium", 0.5)]
        # (?i) prefix is consumed as a flag, like the JS matcher: the
        # reported pattern is the source without it, matching mixed case.
        assert matches[0].matched_pattern == "(password|passwd|pwd|api[_-]?key|secret|token|auth)"
        assert matches[0].detail == "Key 'apiKey' matches secret pattern"
        assert SecretMatcher(make_secrets()).key_matches("API_TOKEN")

    def test_value_tier(self) -> None:
        matches = SecretMatcher(make_secrets()).match("aws_cred", AKIA)
        assert ("secret_value", "high", 0.9) in [(m.finding_type, m.severity, m.confidence) for m in matches]
        assert "AKIA[A-Z0-9]{16}" in [m.matched_pattern for m in matches]

    def test_placeholder_value_is_demoted(self) -> None:
        # The shipped AWS example key: demoted to secret_placeholder
        # (info, 0.3) — the value tier never fires on it.
        matches = SecretMatcher(make_secrets()).match("apiKey", "AKIAIOSFODNN7EXAMPLE")
        assert [(m.finding_type, m.severity, m.confidence) for m in matches if m.finding_type != "secret_key"] == [
            ("secret_placeholder", "info", 0.3)
        ]
        # The key-name tier still fires: the field exists even though the
        # value is a documented dummy.
        assert any(m.finding_type == "secret_key" for m in matches)
        ph = next(m for m in matches if m.finding_type == "secret_placeholder")
        assert ph.matched_pattern == "^AKIAIOSFODNN7EXAMPLE$"

    def test_placeholder_skips_the_entropy_tiers(self) -> None:
        # The 40-char AWS example secret is high-entropy (~4.66) under a
        # credential-like key: the placeholder guard keeps it out of the
        # gated entropy tier too.
        matches = SecretMatcher(make_secrets()).match("password", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
        assert not any(m.matched_pattern in ("entropy", "entropy_opaque") for m in matches)
        assert any(m.finding_type == "secret_placeholder" for m in matches)

    def test_placeholder_is_exact_only(self) -> None:
        # Anchored patterns: a longer value containing the example still
        # fires the value tier — only the exact string is a placeholder.
        matches = SecretMatcher(make_secrets()).match("foo", "prefix-AKIAIOSFODNN7EXAMPLE")
        assert ("secret_value", "high", 0.9) in [(m.finding_type, m.severity, m.confidence) for m in matches]
        assert not any(m.finding_type == "secret_placeholder" for m in matches)

    def test_entropy_tier_needs_secret_key(self) -> None:
        matcher = SecretMatcher(make_secrets())
        hits = [m for m in matcher.match("auth_token", HIGH_ENTROPY) if m.matched_pattern == "entropy"]
        assert [(m.severity, m.confidence) for m in hits] == [("high", 0.6)]
        assert "H=4.82" in hits[0].detail

    def test_opaque_entropy_tier_for_non_secret_key(self) -> None:
        # High entropy under a non-credential key: the opaque tier reports
        # it at medium/0.4 instead of staying silent (the old gated-only
        # behavior missed opaque tokens like session ids).
        matches = SecretMatcher(make_secrets()).match("buildId", HIGH_ENTROPY)
        assert [(m.finding_type, m.severity, m.confidence, m.matched_pattern) for m in matches] == [
            ("secret_value", "medium", 0.4, "entropy_opaque")
        ]
        assert "Opaque high-entropy value" in matches[0].detail
        assert "H=4.82" in matches[0].detail

    def test_entropy_tier_skips_non_token_shaped_values(self) -> None:
        # A URL is long enough to qualify but not token-shaped: the opaque
        # tier stays quiet so page chrome never fires.
        url = "https://" + "aB3xK9mP2qR7" * 3
        assert SecretMatcher(make_secrets()).match("buildId", url) == []

    def test_entropy_confidence_scales_with_h(self) -> None:
        # 50 distinct characters: H ≈ 5.64 — at or above threshold + 1.5,
        # the strong bucket.  The gated tier takes its ceiling; the opaque
        # tier takes its own ceiling.
        strong = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr012345"
        matcher = SecretMatcher(make_secrets())
        gated = [m for m in matcher.match("auth_token", strong) if m.matched_pattern == "entropy"]
        assert [(m.severity, m.confidence) for m in gated] == [("high", 0.8)]
        opaque = [m for m in matcher.match("buildId", strong) if m.matched_pattern == "entropy_opaque"]
        assert [(m.severity, m.confidence) for m in opaque] == [("medium", 0.6)]

    def test_encoded_secret_found_via_base64_view(self) -> None:
        blob = base64.urlsafe_b64encode(ENCODED_SECRET.encode()).rstrip(b"=").decode()
        matches = SecretMatcher(make_secrets()).match("data", blob)
        assert ("secret_value", "high", 0.9) in [(m.finding_type, m.severity, m.confidence) for m in matches]
        sk = [m for m in matches if m.matched_pattern == "sk-[A-Za-z0-9]{32,}"]
        assert sk[0].value_preview == ENCODED_SECRET  # the decoded view, not the blob
        # The raw blob is itself opaque high entropy: a second, medium finding.
        assert ("secret_value", "medium", 0.4, "entropy_opaque") in [
            (m.finding_type, m.severity, m.confidence, m.matched_pattern) for m in matches
        ]

    def test_encoded_secret_found_via_percent_view(self) -> None:
        matches = SecretMatcher(make_secrets()).match("data", "sk-Zx9%51w7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz")
        assert ("secret_value", "high", 0.9) in [(m.finding_type, m.severity, m.confidence) for m in matches]

    def test_encoded_secret_found_via_json_views(self) -> None:
        blob = base64.urlsafe_b64encode(ENCODED_SECRET.encode()).rstrip(b"=").decode()
        # A JSON string wrapping a base64 blob (two decode rounds) and a JSON
        # object whose leaf is the blob.
        for value in (json.dumps(blob), json.dumps({"k": blob})):
            matches = SecretMatcher(make_secrets()).match("data", value)
            assert ("secret_value", "high", 0.9) in [(m.finding_type, m.severity, m.confidence) for m in matches]

    def test_malformed_percent_escape_is_not_decoded(self) -> None:
        # Mirrors decodeURIComponent's all-or-nothing throw: one bad escape
        # kills the whole view instead of half-decoding.
        assert SecretMatcher(make_secrets()).match("data", "sk-%zzZx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz") == []

    def test_exclusion_sees_raw_value_only(self) -> None:
        # Exclusions test the raw value: the base64 blob is suppressed even
        # though its decoded view would match.
        blob = base64.urlsafe_b64encode(ENCODED_SECRET.encode()).rstrip(b"=").decode()
        assert SecretMatcher(make_secrets(exclusions=["c2st"])).match("data", blob) == []

    def test_short_value_is_never_entropy_flagged(self) -> None:
        matches = SecretMatcher(make_secrets()).match("token", "aX9")
        assert [m for m in matches if m.matched_pattern == "entropy"] == []

    def test_exclusions_win(self) -> None:
        matcher = SecretMatcher(make_secrets(exclusions=["placeholder"]))
        assert matcher.match("apiKey", "placeholder-value") == []
        assert matcher.match("apiKey-placeholder", "x") == []

    def test_preview_is_capped(self) -> None:
        matches = SecretMatcher(make_secrets()).match("token", "t" * (PREVIEW_LIMIT + 220))
        assert all(len(m.value_preview) == PREVIEW_LIMIT for m in matches)

    def test_key_matches_gates_httponly_check(self) -> None:
        matcher = SecretMatcher(make_secrets())
        assert matcher.key_matches("session_token")
        assert not matcher.key_matches("user_pref")

    def test_javascript_only_pattern_is_skipped_not_fatal(self) -> None:
        # (?<name>) is valid JS the config validator passes through but
        # Python's re cannot compile: the matcher skips it instead of
        # crashing the audit.
        matcher = SecretMatcher(make_secrets(key_patterns=["(?<grp>token)"]))
        assert matcher.key_matches("token") is False
        assert matcher.match("token", "x") == []

    def test_entropy_matches_jshandler_computation(self) -> None:
        # -sum(p*log2(p)): four distinct chars -> exactly 2 bits/char;
        # below min_length the matcher returns 0.
        assert SecretMatcher.entropy("abcd", 1) == pytest.approx(2.0)
        assert SecretMatcher.entropy("abcd", 16) == 0.0


def make_record(headers: list[dict[str, str]]) -> NetworkRecord:
    return NetworkRecord(
        request_id="req-0001",
        method="GET",
        url="http://example.com/",
        resource_type="document",
        request_headers={},
        response_status=200,
        response_headers={},
        response_header_list=headers,
        response_body_preview="",
        timestamp_ms=0.0,
        initiator_type="parser",
    )


class TestInspectSetCookieHeaders:
    def test_extracts_names_and_samesite_presence(self) -> None:
        record = make_record(
            [
                {"name": "set-cookie", "value": "session=abc; Path=/; HttpOnly"},
                {"name": "set-cookie", "value": "theme = dark ; Path=/; SameSite=Lax"},
                {"name": "server", "value": "Apache/2.4.49"},
            ]
        )
        obs = inspect_set_cookie_headers([record])
        assert obs.seen == frozenset({"session", "theme"})
        # session never sent SameSite; theme sent it explicitly.
        assert obs.samesite_absent == frozenset({"session"})

    def test_multiple_records_and_header_case(self) -> None:
        r1 = make_record([{"name": "Set-Cookie", "value": "a=1"}])
        r2 = make_record(
            [
                {"name": "set-cookie", "value": "=novalue"},
                {"name": "set-cookie", "value": "b=2; Secure; samesite=none"},
            ]
        )
        obs = inspect_set_cookie_headers([r1, r2])
        assert obs.seen == frozenset({"a", "b"})
        # Attribute names are case-insensitive; the value-less entry is skipped.
        assert obs.samesite_absent == frozenset({"a"})

    def test_samesite_text_in_value_is_not_the_attribute(self) -> None:
        record = make_record([{"name": "set-cookie", "value": "data=SameSite=x; note=SameSite=none; Path=/"}])
        obs = inspect_set_cookie_headers([record])
        assert obs.seen == frozenset({"data"})
        # Only attributes after the name/value pair count, case-insensitively.
        assert obs.samesite_absent == frozenset({"data"})

    def test_any_line_with_samesite_counts_for_the_name(self) -> None:
        record = make_record(
            [
                {"name": "set-cookie", "value": "a=1; Path=/"},
                {"name": "set-cookie", "value": "a=2; Path=/; SameSite=Strict"},
            ]
        )
        obs = inspect_set_cookie_headers([record])
        assert obs.seen == frozenset({"a"})
        assert obs.samesite_absent == frozenset()


class TestAuditCookiesSecrets:
    """The secrets engine applied to cookie names/values -> storage_secret."""

    def test_high_entropy_token_cookie(self) -> None:
        findings = audit([cookie("auth_token", HIGH_ENTROPY)])
        secrets = [f for f in findings if f["finding_type"] == "storage_secret"]
        # Credential-like name: key tier plus entropy tier, flags after.
        assert [(f["severity"], f["confidence"]) for f in secrets] == [("medium", 0.5), ("high", 0.6)]
        assert [f["matched_pattern"] for f in findings if f["finding_type"] == "cookie_flags"] == ["missing_httponly"]
        secret = secrets[1]
        assert secret["location"] == "cookie:auth_token"
        assert secret["value_preview"] == HIGH_ENTROPY
        assert secret["source"] == "storage"

    def test_opaque_cookie_reported(self) -> None:
        # High entropy under a non-credential cookie name: the opaque tier
        # reports it; no cookie_flags (the name is not credential-like).
        findings = audit([cookie("session_id", HIGH_ENTROPY)])
        assert [(f["finding_type"], f["severity"], f["confidence"], f["matched_pattern"]) for f in findings] == [
            ("storage_secret", "medium", 0.4, "entropy_opaque")
        ]
        assert findings[0]["location"] == "cookie:session_id"
        assert findings[0]["value_preview"] == HIGH_ENTROPY

    def test_placeholder_cookie_keeps_the_placeholder_type(self) -> None:
        # The key tier rewrites to storage_secret; the demoted placeholder
        # keeps secret_placeholder (the token_analysis rule): the
        # semantics outrank the channel.
        findings = audit([cookie("api_key", "AKIAIOSFODNN7EXAMPLE")])
        by_type: dict[str, list[dict[str, Any]]] = {}
        for f in findings:
            by_type.setdefault(f["finding_type"], []).append(f)
        assert len(by_type["storage_secret"]) == 1
        assert by_type["storage_secret"][0]["severity"] == "medium"
        ph = by_type["secret_placeholder"][0]
        assert (ph["severity"], ph["confidence"]) == ("info", 0.3)
        assert ph["matched_pattern"] == "^AKIAIOSFODNN7EXAMPLE$"

    def test_encoded_secret_cookie(self) -> None:
        # A base64-wrapped secret in a cookie: the value tier fires on the
        # decoded view; the raw blob also trips the opaque tier.
        blob = base64.urlsafe_b64encode(ENCODED_SECRET.encode()).rstrip(b"=").decode()
        findings = [f for f in audit([cookie("session_ref", blob)]) if f["finding_type"] == "storage_secret"]
        assert [(f["severity"], f["confidence"], f["matched_pattern"]) for f in findings] == [
            ("high", 0.9, "sk-[A-Za-z0-9]{32,}"),
            ("medium", 0.4, "entropy_opaque"),
        ]
        assert findings[0]["value_preview"] == ENCODED_SECRET
        assert findings[0]["location"] == "cookie:session_ref"

    def test_known_format_value(self) -> None:
        findings = [f for f in audit([cookie("api_key", AKIA)]) if f["finding_type"] == "storage_secret"]
        assert {f["matched_pattern"] for f in findings} == {
            "(password|passwd|pwd|api[_-]?key|secret|token|auth)",
            "AKIA[A-Z0-9]{16}",
        }
        assert max(f["confidence"] for f in findings) == 0.9

    def test_boring_cookie_yields_nothing(self) -> None:
        assert audit([cookie("prefs", "light")]) == []

    def test_httponly_cookie_still_matched(self) -> None:
        # HttpOnly hides the cookie from document.cookie, not from the audit:
        # context.cookies() hands it over with its flags.
        findings = audit([cookie("api_key", AKIA, httpOnly=True)], js_names=[])
        secrets = [f for f in findings if f["finding_type"] == "storage_secret"]
        assert max(f["confidence"] for f in secrets) == 0.9
        assert [f for f in findings if f["finding_type"] == "cookie_flags"] == []

    def test_exclusion_config_suppresses_secrets_not_flags(self) -> None:
        # Exclusions silence the secret tiers; flag hygiene is independent
        # of the secrets engine and stays reported.
        findings = audit(
            [cookie("auth_token", "placeholder-" + HIGH_ENTROPY)], secret_cfg=make_secrets(exclusions=["placeholder"])
        )
        assert {f["finding_type"] for f in findings} == {"cookie_flags"}


class TestAuditCookiesFlags:
    """HttpOnly / Secure / SameSite hygiene -> cookie_flags."""

    def test_script_readable_credential_cookie_flagged(self) -> None:
        findings = audit([cookie("session_token", "abc123")])
        flags = [f for f in findings if f["finding_type"] == "cookie_flags"]
        assert [f["matched_pattern"] for f in flags] == ["missing_httponly"]
        assert flags[0]["severity"] == "medium" and flags[0]["confidence"] == 0.8
        assert flags[0]["value_preview"] == ""
        assert "readable by page scripts" in flags[0]["detail"]

    def test_httponly_credential_cookie_not_flagged(self) -> None:
        findings = audit([cookie("session_token", "abc123", httpOnly=True)], js_names=[])
        assert [f for f in findings if f["finding_type"] == "cookie_flags"] == []

    def test_httponly_cookie_visible_in_document_cookie_is_flagged(self) -> None:
        # Jar inconsistency: flagged HttpOnly yet scripts read it anyway.
        findings = audit([cookie("session_token", "abc123", httpOnly=True)], js_names=["session_token"])
        assert [f["matched_pattern"] for f in findings if f["finding_type"] == "cookie_flags"] == ["missing_httponly"]

    def test_non_credential_name_never_needs_httponly(self) -> None:
        findings = audit([cookie("ui_theme", "dark")])
        assert findings == []

    def test_secure_check_only_on_https_targets(self) -> None:
        on_https = audit([cookie("prefs", "light")], url="https://example.com")
        assert [f["matched_pattern"] for f in on_https] == ["missing_secure"]
        assert [f["matched_pattern"] for f in on_https if f["finding_type"] == "cookie_flags"] == ["missing_secure"]

        secure_ok = audit([cookie("prefs", "light", secure=True)], url="https://example.com")
        assert secure_ok == []

        on_http = audit([cookie("prefs", "light")], url="http://example.com")
        assert on_http == []

    def test_samesite_none_flagged(self) -> None:
        none_site = audit([cookie("prefs", "light", sameSite="None", secure=True)], url="https://example.com")
        assert [f["matched_pattern"] for f in none_site] == ["samesite_none"]

    def test_missing_samesite_from_header_absence(self) -> None:
        # Chromium normalizes attribute-less cookies to Lax in the jar, so
        # the observable signal is the captured Set-Cookie header never
        # carrying SameSite — samesite_absent carries exactly that.
        missing = audit(
            [cookie("prefs", "light")], server_set=["prefs"], samesite_absent=["prefs"], url="http://example.com"
        )
        flags = [f for f in missing if f["finding_type"] == "cookie_flags"]
        assert [f["matched_pattern"] for f in flags] == ["missing_samesite"]
        assert flags[0]["detail"] == "Cookie 'prefs' (.example.com/) has no SameSite attribute (server-set)"

    def test_samesite_lax_is_quiet(self) -> None:
        # Jar Lax with the attribute explicitly sent — or a script-set
        # cookie, whose attributes are unobservable — is nothing to report.
        assert audit([cookie("prefs", "light")], url="http://example.com") == []

    def test_cookie_check_flags_off_keeps_secrets(self) -> None:
        findings = audit([cookie("auth_token", HIGH_ENTROPY)], storage_cfg=make_storage(cookie_check_flags=False))
        assert {f["finding_type"] for f in findings} == {"storage_secret"}


class TestAuditCookiesScopeAndState:
    """Domain breadth, expiry, CHIPS partitioning, prefix misuse, SameSite=None combos."""

    def test_broad_domain_flagged_for_subdomain_target(self) -> None:
        findings = audit([cookie("prefs", "light", domain=".example.com")], url="http://app.example.com")
        assert [f["matched_pattern"] for f in findings] == ["broad_domain"]

    def test_broad_domain_quiet_when_domain_equals_host(self) -> None:
        assert audit([cookie("prefs", "light", domain=".example.com")]) == []

    def test_broad_domain_quiet_for_single_label_domain(self) -> None:
        findings = audit([cookie("prefs", "light", domain="intranet")], url="http://host.intranet")
        assert findings == []

    def test_long_expiry_flagged_over_threshold(self) -> None:
        now = 1_800_000_000.0
        findings = audit([cookie("prefs", "light", expires=now + 400 * 86400)], now=now)
        assert [f["matched_pattern"] for f in findings] == ["long_expiry"]
        assert "over the 365-day limit" in findings[0]["detail"]

    def test_session_cookie_never_flagged_for_expiry(self) -> None:
        assert audit([cookie("prefs", "light", expires=-1)]) == []

    def test_expiry_at_threshold_is_quiet(self) -> None:
        # Strictly-over: exactly 365 days of remaining life is fine.
        now = 1_800_000_000.0
        assert audit([cookie("prefs", "light", expires=now + 365 * 86400)], now=now) == []

    def test_partitioned_cookie_flagged(self) -> None:
        findings = audit([cookie("prefs", "light", partitionKey="https://other.example")])
        assert [f["matched_pattern"] for f in findings] == ["chips_partitioned"]
        assert "top-level site https://other.example" in findings[0]["detail"]

    def test_unpartitioned_cookie_quiet(self) -> None:
        assert audit([cookie("prefs", "light", partitionKey=None)]) == []

    def test_samesite_none_insecure_flagged(self) -> None:
        findings = audit([cookie("prefs", "light", sameSite="None", secure=False)], url="http://example.com")
        assert [f["matched_pattern"] for f in findings] == ["samesite_none_insecure"]

    def test_host_prefix_violations_flagged(self) -> None:
        findings = audit(
            [cookie("__Host-prefs", "light", secure=False, domain="example.com", path="/app")],
            url="http://example.com",
        )
        assert [f["matched_pattern"] for f in findings] == ["host_prefix_misuse"]
        detail = findings[0]["detail"]
        assert "missing Secure" in detail
        assert "Path must be /" in detail
        assert "Domain attribute" not in detail

    def test_host_prefix_domain_attribute_flagged(self) -> None:
        findings = audit(
            [cookie("__Host-prefs", "light", secure=True, domain=".example.com")], url="https://example.com"
        )
        assert [f["matched_pattern"] for f in findings] == ["host_prefix_misuse"]
        assert "Domain attribute present" in findings[0]["detail"]

    def test_well_formed_host_prefix_quiet(self) -> None:
        assert audit([cookie("__Host-prefs", "light", secure=True, domain="example.com")]) == []

    def test_secure_prefix_missing_secure_flagged(self) -> None:
        findings = audit(
            [cookie("__Secure-prefs", "light", secure=False, domain="example.com")], url="http://example.com"
        )
        assert [f["matched_pattern"] for f in findings] == ["secure_prefix_misuse"]

    def test_secure_prefix_with_secure_quiet(self) -> None:
        assert audit([cookie("__Secure-prefs", "light", secure=True, domain="example.com")]) == []

    def test_flags_off_skips_scope_and_state_checks(self) -> None:
        now = 1_800_000_000.0
        findings = audit(
            [
                cookie("prefs", "light", domain=".example.com", expires=now + 400 * 86400),
                cookie("__Host-prefs", "light", secure=False, path="/app"),
            ],
            url="http://app.example.com",
            now=now,
            storage_cfg=make_storage(cookie_check_flags=False),
        )
        assert findings == []


class TestAuditCookiesProvenance:
    def test_server_set_versus_script_set(self) -> None:
        findings = audit(
            [cookie("session_token", "abc123", httpOnly=True), cookie("auth_token", HIGH_ENTROPY)],
            js_names=["auth_token"],
            server_set=["session_token"],
        )
        httponly = [f for f in findings if f["matched_pattern"] == "missing_httponly"]
        # Only the script-set cookie is script-readable -> only it is flagged;
        # and the server-set cookie's secret finding names its provenance.
        assert [f["detail"] for f in httponly] == [
            "Credential-like cookie 'auth_token' (.example.com/) is readable by page scripts "
            "(missing HttpOnly) (script-set)"
        ]
        secrets = {f["location"]: f["detail"] for f in findings if f["finding_type"] == "storage_secret"}
        assert secrets["cookie:session_token"].endswith("(server-set)")
        assert secrets["cookie:auth_token"].endswith("(script-set)")

    def test_cookieless_input_is_clean(self) -> None:
        assert audit([]) == []
        assert audit([{"value": "no name"}]) == []


class TestScriptCookieNames:
    async def test_returns_names_from_evaluation(self) -> None:
        page = AsyncMock()
        page.evaluate = AsyncMock(return_value=["a", "b"])
        assert await script_cookie_names(page) == ["a", "b"]
        page.evaluate.assert_awaited_once()

    async def test_evaluation_failure_degrades_to_empty(self) -> None:
        page = AsyncMock()
        page.evaluate = AsyncMock(side_effect=RuntimeError("closed"))
        assert await script_cookie_names(page) == []

    async def test_non_list_result_degrades_to_empty(self) -> None:
        page = AsyncMock()
        page.evaluate = AsyncMock(return_value=None)
        assert await script_cookie_names(page) == []


class TestStorageScanner:
    def _raw(self, finding_type: str, severity: str, confidence: float) -> dict[str, object]:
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
        findings = StorageScanner(risk_mapping).scan(
            [self._raw("storage_secret", "high", 0.9), self._raw("cookie_flags", "medium", 0.8)]
        )
        assert [f.finding_type for f in findings] == ["storage_secret", "cookie_flags"]  # severity-sorted
        assert {f.risk for f in findings} == {
            risk_mapping.describe("storage_secret"),
            risk_mapping.describe("cookie_flags"),
        }
        assert findings[0].risk != risk_mapping.describe("secret_value")  # own texts, not the JS-walk ones

    def test_source_survives_conversion(self, risk_mapping: RiskMapping) -> None:
        findings = StorageScanner(risk_mapping).scan([self._raw("cookie_flags", "medium", 0.8)])
        assert findings[0].source == "storage"

    def test_malformed_entry_is_skipped(self, risk_mapping: RiskMapping) -> None:
        good = self._raw("cookie_flags", "medium", 0.8)
        findings: list[Finding] = StorageScanner(risk_mapping).scan([good, {"finding_type": "cookie_flags"}])
        assert len(findings) == 1

    def test_shipped_risk_texts_cover_storage_types(self, risk_mapping: RiskMapping) -> None:
        assert risk_mapping.storage_secret and risk_mapping.cookie_flags and risk_mapping.storage_quota


class TestWebStorageProbe:
    """The in-browser probe asset: splice contract, origin labeling, conversion."""

    def test_probe_script_splices_matcher(self) -> None:
        script = build_storage_probe_script()
        assert "function entropy" in script
        assert "buildMatcher" in script
        assert "module.exports" not in script
        assert "__MATCHER_BODY__" not in script
        assert "localStorage" in script and "sessionStorage" in script

    def test_origin_of_normalizes_http_origins(self) -> None:
        assert _origin_of("http://example.com:8080/a/b?c=d") == "http://example.com:8080"
        assert _origin_of("https://example.com/x") == "https://example.com"

    def test_origin_of_passes_opaque_urls_through(self) -> None:
        assert _origin_of("about:blank") == "about:blank"
        assert _origin_of("data:text/html,hi") == "data:text/html,hi"

    def test_probe_findings_convert_with_storage_risk(self, risk_mapping: RiskMapping) -> None:
        # The probe runner remaps the matcher's walker-shaped types to
        # storage_secret before StorageScanner sees them (the risk mapping
        # keys off the type), exactly like the cookie path.
        raw = {
            "finding_type": "storage_secret",
            "severity": "high",
            "confidence": 0.9,
            "location": "localStorage:apiKey",
            "detail": "Value matches known secret format",
            "value_preview": AKIA,
            "matched_pattern": "AKIA[A-Z0-9]{16}",
            "source": "storage",
        }
        findings = StorageScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "storage_secret"
        assert findings[0].location == "localStorage:apiKey"
        assert findings[0].source == "storage"
        assert findings[0].risk == risk_mapping.describe("storage_secret")


class TestIndexedDbProbe:
    """The in-browser IndexedDB probe asset: splice contract, conversion."""

    def test_probe_script_splices_matcher(self) -> None:
        script = build_indexeddb_probe_script()
        assert "function entropy" in script
        assert "buildMatcher" in script
        assert "module.exports" not in script
        assert "__MATCHER_BODY__" not in script
        assert "indexedDB.databases" in script
        assert "openCursor" in script

    def test_probe_findings_convert_with_storage_risk(self, risk_mapping: RiskMapping) -> None:
        # The probe runner remaps the matcher's walker-shaped types to
        # storage_secret before StorageScanner sees them (the risk mapping
        # keys off the type), exactly like the Web Storage path.
        raw = {
            "finding_type": "storage_secret",
            "severity": "high",
            "confidence": 0.9,
            "location": "indexeddb:appdb/sessions/u1/token",
            "detail": "Value matches known secret format",
            "value_preview": AKIA,
            "matched_pattern": "AKIA[A-Z0-9]{16}",
            "source": "storage",
        }
        findings = StorageScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "storage_secret"
        assert findings[0].location == "indexeddb:appdb/sessions/u1/token"
        assert findings[0].source == "storage"
        assert findings[0].risk == risk_mapping.describe("storage_secret")


class TestCacheProbe:
    """The in-browser Cache API probe asset: splice contract, conversion, runner wiring."""

    def test_probe_script_splices_matcher(self) -> None:
        script = build_cache_probe_script()
        assert "function entropy" in script
        assert "buildMatcher" in script
        assert "module.exports" not in script
        assert "__MATCHER_BODY__" not in script
        assert "caches.keys" in script
        # The keys-first contract (never a blind matchAll) is a behavior,
        # verified in tests/node/cache_probe.test.js.

    def test_vuln_path_finding_converts_with_network_risk(self, risk_mapping: RiskMapping) -> None:
        # The suspicious-path check emits the network layer's vuln_path
        # type directly; the runner passes probe-native types through, so
        # the risk mapping keys off vuln_path, not storage_secret.
        raw = {
            "finding_type": "vuln_path",
            "severity": "medium",
            "confidence": 0.7,
            "location": "cache:wess-fixture/https://app.example/wp-admin/config",
            "detail": "Cached request URL matched suspicious path pattern /wp-admin",
            "value_preview": "/wp-admin/config",
            "matched_pattern": "/wp-admin",
            "source": "storage",
        }
        findings = StorageScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "vuln_path"
        assert findings[0].source == "storage"
        assert findings[0].risk == risk_mapping.describe("vuln_path")

    async def test_runner_remaps_only_walker_types(self) -> None:
        # secret_value is remapped to storage_secret; the probe-native
        # vuln_path passes through untouched.
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(
            return_value={
                "findings": [
                    {"finding_type": "secret_value", "location": "cache:x/y?api_key", "detail": "d"},
                    {"finding_type": "vuln_path", "location": "cache:x/z", "detail": "d"},
                ],
                "stats": {"x": 2},
                "truncated": {},
            }
        )
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        findings = await _run_frame_probe(page, "script", "{}", "Cache API")
        assert [f["finding_type"] for f in findings] == ["storage_secret", "vuln_path"]

    async def test_probe_cache_api_wires_args(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [], "stats": {}, "truncated": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        network_cfg = _ENGINE.network
        await probe_cache_api(page, make_secrets(), network_cfg, _ENGINE.probe_limits)
        # The runner hands the frame "({script})({args})": peel the exact
        # script prefix off, then parse the JSON args object.
        prefix = "(" + build_cache_probe_script() + ")("
        handed = frame.evaluate.await_args.args[0]
        assert handed.startswith(prefix)
        args = json.loads(handed[len(prefix) : -1])
        assert args["maxEntriesPerCache"] == 256
        assert args["maxBodyBytes"] == 8192
        assert args["suspiciousPaths"] == list(network_cfg.suspicious_paths)
        assert "keyPatterns" in args["patterns"]


class TestOpfsProbe:
    """The in-browser OPFS probe asset: splice contract and runner wiring.

    The probe's behavior — the capped recursive walk, the text-ish gate,
    the byte-cap slice — is verified against a fake OPFS in
    tests/node/opfs_probe.test.js; here the splice contract and the
    Python-side argument wiring are pinned.
    """

    def test_probe_script_splices_matcher(self) -> None:
        script = build_opfs_probe_script()
        assert "function entropy" in script
        assert "buildMatcher" in script
        assert "module.exports" not in script
        assert "__MATCHER_BODY__" not in script
        assert "getDirectory" in script

    async def test_probe_opfs_wires_args(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [], "stats": {}, "truncated": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        await probe_opfs(page, make_secrets(), _ENGINE.probe_limits)
        # The runner hands the frame "({script})({args})": peel the exact
        # script prefix off, then parse the JSON args object.
        prefix = "(" + build_opfs_probe_script() + ")("
        handed = frame.evaluate.await_args.args[0]
        assert handed.startswith(prefix)
        args = json.loads(handed[len(prefix) : -1])
        assert args["maxEntries"] == 256
        assert args["maxDepth"] == 4
        assert args["maxFileBytes"] == 8192
        assert "keyPatterns" in args["patterns"]


class TestSwProbe:
    """The in-browser Service Worker + Push probe: splice contract and runner wiring.

    The probe's behavior — the registration enumeration, the script fetch
    and value-only match, the controller flag, the subscription report —
    is verified against a fake service worker API in
    tests/node/sw_probe.test.js; here the splice contract and the
    Python-side argument wiring are pinned.
    """

    def test_probe_script_splices_matcher(self) -> None:
        script = build_sw_probe_script()
        assert "function entropy" in script
        assert "buildMatcher" in script
        assert "module.exports" not in script
        assert "__MATCHER_BODY__" not in script
        assert "getRegistrations" in script

    async def test_runner_passes_sw_and_push_types_through(self) -> None:
        # service_worker and push_subscription are probe-native: the
        # runner remaps only the walker's secret_key/secret_value types.
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(
            return_value={
                "findings": [
                    {"finding_type": "secret_value", "location": "sw:https://app.example/sw.js", "detail": "d"},
                    {"finding_type": "service_worker", "location": "sw:https://app.example/", "detail": "d"},
                    {"finding_type": "push_subscription", "location": "push:endpoint", "detail": "d"},
                ],
                "stats": {"registrations": 1},
                "truncated": {},
            }
        )
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        findings = await _run_frame_probe(page, "script", "{}", "Service Worker")
        assert [f["finding_type"] for f in findings] == ["storage_secret", "service_worker", "push_subscription"]

    async def test_sw_finding_converts_with_own_risk(self, risk_mapping: RiskMapping) -> None:
        raw = {
            "finding_type": "service_worker",
            "severity": "medium",
            "confidence": 0.9,
            "location": "sw:https://app.example/",
            "detail": "Service worker registration enumerated (scope https://app.example/)",
            "value_preview": "https://app.example/sw.js",
            "matched_pattern": "registration",
            "source": "storage",
        }
        findings = StorageScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "service_worker"
        assert findings[0].source == "storage"
        assert findings[0].risk == risk_mapping.describe("service_worker")

    async def test_push_finding_converts_with_own_risk(self, risk_mapping: RiskMapping) -> None:
        raw = {
            "finding_type": "push_subscription",
            "severity": "medium",
            "confidence": 0.9,
            "location": "push:endpoint",
            "detail": "Push subscription endpoint exposed (scope https://app.example/); applicationServerKey absent",
            "value_preview": "https://push.example/send/token123",
            "matched_pattern": "endpoint",
            "source": "storage",
        }
        findings = StorageScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "push_subscription"
        assert findings[0].source == "storage"
        assert findings[0].risk == risk_mapping.describe("push_subscription")

    async def test_probe_service_worker_wires_args(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [], "stats": {}, "truncated": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        await probe_service_worker(page, make_secrets(), _ENGINE.probe_limits)
        # The runner hands the frame "({script})({args})": peel the exact
        # script prefix off, then parse the JSON args object.
        prefix = "(" + build_sw_probe_script() + ")("
        handed = frame.evaluate.await_args.args[0]
        assert handed.startswith(prefix)
        args = json.loads(handed[len(prefix) : -1])
        assert args["maxRegistrations"] == 16
        assert args["maxScriptBytes"] == 262144
        assert args["scanServiceWorker"] is True
        assert args["scanPush"] is False
        assert "keyPatterns" in args["patterns"]

    async def test_probe_push_wires_args(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [], "stats": {}, "truncated": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        await probe_push(page, make_secrets(), _ENGINE.probe_limits)
        prefix = "(" + build_sw_probe_script() + ")("
        handed = frame.evaluate.await_args.args[0]
        assert handed.startswith(prefix)
        args = json.loads(handed[len(prefix) : -1])
        assert args["maxRegistrations"] == 16
        assert args["maxScriptBytes"] == 262144
        assert args["scanServiceWorker"] is False
        assert args["scanPush"] is True
        assert "keyPatterns" in args["patterns"]


class TestJwtAnalysis:
    """The Python engine must mirror ``analyzeJwt`` in ``secret_matcher.js``."""

    def test_alg_none(self) -> None:
        matches = SecretMatcher(make_secrets()).analyze_jwt(NONE_TOKEN)
        assert [(m.finding_type, m.severity, m.confidence) for m in matches] == [("token_analysis", "high", 0.9)]
        assert matches[0].matched_pattern == "jwt_alg_none"
        assert matches[0].detail == "Decoded JWT: alg=none"
        assert matches[0].value_preview == NONE_TOKEN[:PREVIEW_LIMIT]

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

    def test_garbage_no_alg_and_bad_payloads_are_skipped(self) -> None:
        matcher = SecretMatcher(make_secrets())
        assert matcher.analyze_jwt("aaaaaaaaAAAAAAAA.bbb.ccc") == []
        assert (
            matcher.analyze_jwt(b64url({"typ": "JWT"}) + "." + b64url({"sub": "1", "exp": 1600000000}) + ".c2ln") == []
        )
        assert matcher.analyze_jwt(b64url([1, 2]) + "." + b64url({"sub": "1"}) + ".c2ln") == []
        assert matcher.analyze_jwt(b64url({"alg": "none"}) + "." + b64url([1, 2]) + ".c2ln") == []
        assert (
            matcher.analyze_jwt(b64url({"alg": "HS256"}) + "." + b64url({"sub": "1", "exp": "1600000000"}) + ".c2ln")
            == []
        )

    def test_bearer_embed_dedupe_and_cap(self) -> None:
        matcher = SecretMatcher(make_secrets())
        assert len(matcher.analyze_jwt("Bearer " + NONE_TOKEN)) == 1
        assert len(matcher.analyze_jwt(NONE_TOKEN + " " + NONE_TOKEN)) == 1
        many = " ".join(b64url({"alg": "none", "i": i}) + "." + b64url({"sub": str(i)}) + "." for i in range(40))
        assert len(matcher.analyze_jwt(many)) == 32

    def test_exclusion_on_the_raw_value_wins(self) -> None:
        matcher = SecretMatcher(make_secrets(exclusions=["fixture-exclude"]))
        assert matcher.analyze_jwt("fixture-exclude " + NONE_TOKEN) == []


class TestCookieTokenAnalysis:
    """A JWT cookie value is decoded by the cookie audit (Python side)."""

    def test_alg_none_cookie_reported_with_provenance(self) -> None:
        findings = audit([cookie("jwt_cookie", NONE_TOKEN)])
        token_findings = [f for f in findings if f["finding_type"] == "token_analysis"]
        assert len(token_findings) == 1
        f = token_findings[0]
        assert f["location"] == "cookie:jwt_cookie"
        assert f["severity"] == "high"
        assert f["matched_pattern"] == "jwt_alg_none"
        assert f["detail"] == "Decoded JWT: alg=none (script-set)"
        assert f["value_preview"] == NONE_TOKEN[:PREVIEW_LIMIT]

    def test_server_set_provenance(self) -> None:
        findings = audit([cookie("jwt_cookie", NONE_TOKEN)], server_set=["jwt_cookie"])
        token_findings = [f for f in findings if f["finding_type"] == "token_analysis"]
        assert token_findings[0]["detail"] == "Decoded JWT: alg=none (server-set)"

    def test_expired_cookie_with_injected_clock(self) -> None:
        findings = audit([cookie("sess", EXPIRED_TOKEN)], now=1700000000.0)
        token_findings = [f for f in findings if f["finding_type"] == "token_analysis"]
        assert len(token_findings) == 1
        assert token_findings[0]["matched_pattern"] == "jwt_expired"
        assert token_findings[0]["severity"] == "medium"

    def test_clean_cookie_stays_silent(self) -> None:
        findings = audit([cookie("sess", CLEAN_TOKEN)], now=1700000000.0)
        assert [f for f in findings if f["finding_type"] == "token_analysis"] == []


class TestPostureProbe:
    """The Posture probe: no matcher splice, pass-through findings, wired args."""

    def test_probe_script_has_no_matcher_splice(self) -> None:
        script = build_posture_probe_script()
        assert "__MATCHER_BODY__" not in script
        assert not script.endswith(";")
        assert "permissions.query" in script
        assert "allowsFeature" in script

    async def test_probe_posture_wires_args(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [], "stats": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        await probe_posture(page, _ENGINE.posture)
        handed = frame.evaluate.await_args.args[0]
        expected = json.dumps(
            {"permissions": list(_ENGINE.posture.permissions), "features": list(_ENGINE.posture.features)}
        )
        assert handed == "(" + build_posture_probe_script() + ")(" + expected + ")"

    async def test_posture_findings_pass_through_untouched(self) -> None:
        raw = {
            "location": "permission:camera",
            "detail": "Permission 'camera' is granted to this origin",
        }
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [raw], "stats": {"permissions": 6, "features": 6}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        out = await probe_posture(page, _ENGINE.posture)
        assert out[0]["location"] == "permission:camera"
        assert out[0]["detail"] == "Permission 'camera' is granted to this origin"


class TestQuotaInventoryProbe:
    """The quota/persistence inventory probe: no matcher splice, full-shape
    findings, wired args, and the per-origin persisted map."""

    def _frame(self, url: str, result: dict[str, Any]) -> AsyncMock:
        frame = AsyncMock()
        frame.url = url
        frame.evaluate = AsyncMock(return_value=result)
        return frame

    def test_probe_script_has_no_matcher_splice(self) -> None:
        script = build_quota_probe_script()
        assert "__MATCHER_BODY__" not in script
        assert not script.endswith(";")
        assert "storage.estimate" in script
        assert "storage.persisted" in script

    async def test_probe_inventory_wires_args(self) -> None:
        frame = self._frame("http://127.0.0.1:8000/main", {"findings": [], "stats": {}, "persisted": False})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        await probe_inventory(page, 0.5)
        handed = frame.evaluate.await_args.args[0]
        assert handed == "(" + build_quota_probe_script() + ")(" + json.dumps({"usage_threshold": 0.5}) + ")"

    async def test_persisted_map_tracks_every_origin(self) -> None:
        main = self._frame("http://127.0.0.1:8000/main", {"findings": [], "stats": {}, "persisted": True})
        child = self._frame("http://other.example/widget", {"findings": [], "stats": {}, "persisted": False})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [main, child]
        out = await probe_inventory(page, 0.5)
        assert out.persisted == {"http://127.0.0.1:8000": True, "http://other.example": False}
        assert out.main_origin == "http://127.0.0.1:8000"

    async def test_same_origin_frames_are_probed_once(self) -> None:
        first = self._frame("http://127.0.0.1:8000/a", {"findings": [], "stats": {}, "persisted": True})
        twin = self._frame("http://127.0.0.1:8000/b", {"findings": [], "stats": {}, "persisted": True})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [first, twin]
        out = await probe_inventory(page, 0.5)
        assert first.evaluate.await_count == 1
        assert twin.evaluate.await_count == 0
        assert out.persisted == {"http://127.0.0.1:8000": True}

    async def test_findings_pass_through_with_origin_suffix(self) -> None:
        raw = {
            "finding_type": "storage_quota",
            "severity": "info",
            "confidence": 0.9,
            "location": "quota:usage",
            "detail": "Storage usage 60 of 100 bytes (60.0%) is at or above the configured threshold of 50.0%",
            "value_preview": "usage=60 quota=100",
            "matched_pattern": "usage_threshold",
            "source": "storage",
        }
        frame = self._frame("http://other.example/widget", {"findings": [raw], "stats": {}, "persisted": False})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        out = await probe_inventory(page, 0.5)
        assert out.findings[0]["location"] == "quota:usage@http://other.example"
        assert out.findings[0]["finding_type"] == "storage_quota"

    async def test_scanner_injects_the_quota_risk_text(self, risk_mapping: RiskMapping) -> None:
        raw = {
            "finding_type": "storage_quota",
            "severity": "info",
            "confidence": 0.9,
            "location": "quota:usage",
            "detail": "Storage usage 60 of 100 bytes (60.0%) is at or above the configured threshold of 50.0%",
            "value_preview": "usage=60 quota=100",
            "matched_pattern": "usage_threshold",
            "source": "storage",
        }
        findings = StorageScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "storage_quota"
        assert findings[0].severity == "info"
        assert findings[0].risk == risk_mapping.describe("storage_quota")


class TestLazyProbe:
    """The lazy/SPA second-probe pass: settle, per-surface re-probe gating,
    and the snapshot diff."""

    def test_diff_skips_what_the_snapshot_already_reported(self) -> None:
        raw = {
            "finding_type": "storage_secret",
            "severity": "high",
            "confidence": 0.9,
            "location": "localStorage:apiKey",
            "detail": "Value matches known secret format",
            "value_preview": AKIA,
            "matched_pattern": "AKIA[A-Z0-9]{16}",
            "source": "storage",
        }
        # The same observation twice is not a finding.
        assert diff_lazy_findings([raw], [dict(raw)]) == []

    def test_diff_reports_a_new_write_with_the_write_note(self) -> None:
        second = {
            "finding_type": "storage_secret",
            "severity": "high",
            "confidence": 0.7,
            "location": "sessionStorage:refresh_token",
            "detail": "Key 'refresh_token' matches secret pattern",
            "value_preview": HIGH_ENTROPY,
            "matched_pattern": "(password|passwd|pwd|api[_-]?key|secret|token|auth)",
            "source": "storage",
        }
        out = diff_lazy_findings([], [second])
        assert len(out) == 1
        assert out[0]["detail"].endswith(_LAZY_WRITE_NOTE)
        # Everything else is preserved, and the input is not mutated.
        assert out[0]["location"] == "sessionStorage:refresh_token"
        assert out[0]["value_preview"] == HIGH_ENTROPY
        assert second["detail"] == "Key 'refresh_token' matches secret pattern"

    def test_diff_reports_a_value_mutation_with_the_mutation_note(self) -> None:
        first = {
            "finding_type": "storage_secret",
            "severity": "high",
            "confidence": 0.7,
            "location": "localStorage:session_token",
            "detail": "High-entropy value under a credential-like key",
            "value_preview": HIGH_ENTROPY,
            "matched_pattern": "entropy",
            "source": "storage",
        }
        second = dict(first, detail="Value matches known secret format", value_preview="sk-" + HIGH_ENTROPY[:31])
        out = diff_lazy_findings([first], [second])
        assert len(out) == 1
        # Known location, new value: a mutation, not a fresh write.
        assert out[0]["detail"].endswith(_LAZY_MUTATION_NOTE)
        assert out[0]["value_preview"] == "sk-" + HIGH_ENTROPY[:31]

    def test_diff_distinguishes_value_less_findings_by_pattern(self) -> None:
        # Two cookie_flags checks at one cookie: the snapshot reported the
        # HttpOnly one; the second pass's new Secure check is a separate
        # observation (the flags changed), not a skip — value_preview is ""
        # for both, so matched_pattern is what tells them apart.
        httponly = {
            "finding_type": "cookie_flags",
            "severity": "medium",
            "confidence": 0.8,
            "location": "cookie:auth_token",
            "detail": "Cookie 'auth_token' is readable by page scripts",
            "value_preview": "",
            "matched_pattern": "missing_httponly",
            "source": "storage",
        }
        secure = dict(
            httponly, detail="Cookie 'auth_token' is missing the Secure flag", matched_pattern="missing_secure"
        )
        out = diff_lazy_findings([httponly], [httponly, secure])
        assert len(out) == 1
        assert out[0]["matched_pattern"] == "missing_secure"
        assert out[0]["detail"].endswith(_LAZY_MUTATION_NOTE)

    def test_diff_output_converts_with_the_storage_risk(self, risk_mapping: RiskMapping) -> None:
        raw = {
            "finding_type": "storage_secret",
            "severity": "high",
            "confidence": 0.7,
            "location": "sessionStorage:refresh_token",
            "detail": "d",
            "value_preview": HIGH_ENTROPY,
            "matched_pattern": "entropy",
            "source": "storage",
        }
        out = diff_lazy_findings([], [raw])
        findings = StorageScanner(risk_mapping).scan(out)
        assert len(findings) == 1
        assert findings[0].finding_type == "storage_secret"
        assert findings[0].risk == risk_mapping.describe("storage_secret")
        assert findings[0].detail.endswith(_LAZY_WRITE_NOTE)

    async def test_probe_lazy_storage_settles_then_reprobes_enabled_surfaces(self, monkeypatch: Any) -> None:
        sleeps: list[float] = []

        async def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)

        monkeypatch.setattr(storage_mod, "asyncio", SimpleNamespace(sleep=fake_sleep))
        ws = AsyncMock(return_value=[])
        idb = AsyncMock(return_value=[])
        cache = AsyncMock(return_value=[])
        opfs = AsyncMock(return_value=[])
        monkeypatch.setattr(storage_mod, "probe_web_storage", ws)
        monkeypatch.setattr(storage_mod, "probe_indexeddb", idb)
        monkeypatch.setattr(storage_mod, "probe_cache_api", cache)
        monkeypatch.setattr(storage_mod, "probe_opfs", opfs)
        cfg = make_storage(surfaces=["web_storage", "opfs"], lazy_probe_settle_ms=3000)
        out = await probe_lazy_storage(AsyncMock(), make_secrets(), _ENGINE.network, cfg, _ENGINE.probe_limits)
        assert out == []
        # The settle delay is waited, then only the enabled surfaces re-probe.
        assert sleeps == [3.0]
        assert ws.await_count == 1
        assert opfs.await_count == 1
        assert idb.await_count == 0
        assert cache.await_count == 0

    async def test_probe_lazy_storage_zero_settle_skips_the_wait(self, monkeypatch: Any) -> None:
        sleeps: list[float] = []

        async def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)

        monkeypatch.setattr(storage_mod, "asyncio", SimpleNamespace(sleep=fake_sleep))
        monkeypatch.setattr(storage_mod, "probe_web_storage", AsyncMock(return_value=[]))
        monkeypatch.setattr(storage_mod, "probe_indexeddb", AsyncMock(return_value=[]))
        monkeypatch.setattr(storage_mod, "probe_cache_api", AsyncMock(return_value=[]))
        monkeypatch.setattr(storage_mod, "probe_opfs", AsyncMock(return_value=[]))
        cfg = make_storage(lazy_probe_settle_ms=0)
        await probe_lazy_storage(AsyncMock(), make_secrets(), _ENGINE.network, cfg, _ENGINE.probe_limits)
        assert sleeps == []


class TestEscapeSurfaces:
    """The escape surfaces (beacon / cross_tab / postmessage): instrumentation
    gating, probe wiring, and the runner's pass-through of the probe-native
    escape types.

    The probe's behavior — the recording shapes, the query/payload/entry
    matching, the observations, the caps — is verified against a fake page
    environment in tests/node/escapes_probe.test.js; here the gating, the
    splice contract, and the Python-side wiring are pinned.
    """

    def test_escape_probe_enabled_gates_on_surfaces(self) -> None:
        assert escape_probe_enabled(make_storage(surfaces=["beacon"])) is True
        assert escape_probe_enabled(make_storage(surfaces=["cross_tab"])) is True
        assert escape_probe_enabled(make_storage(surfaces=["postmessage"])) is True
        assert escape_probe_enabled(make_storage(surfaces=["cookies", "quota"])) is False
        assert escape_probe_enabled(make_storage(surfaces=[])) is False

    def test_build_escapes_init_script_is_read_straight(self) -> None:
        script = build_escapes_init_script(_ENGINE.probe_limits)
        # No matcher splice (it matches nothing) and no arrow-function
        # wrapping (Playwright evaluates it as a program): the asset is the
        # IIFE program as shipped, guard included.
        assert "buildMatcher" not in script
        assert "__wessEscapes" in script
        assert "(() => {" in script
        assert script.endswith("})();")

    async def test_probe_escapes_wires_args(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [], "stats": {}, "truncated": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        cfg = make_storage(surfaces=["beacon", "postmessage"])
        await probe_escapes(page, make_secrets(), cfg, _ENGINE.probe_limits)
        # The runner hands the frame "({script})({args})": peel the exact
        # script prefix off, then parse the JSON args object.
        prefix = "(" + build_escapes_probe_script() + ")("
        handed = frame.evaluate.await_args.args[0]
        assert handed.startswith(prefix)
        args = json.loads(handed[len(prefix) : -1])
        assert args["maxBlobBytes"] == _ENGINE.probe_limits.max_blob_bytes
        assert args["scanBeacon"] is True
        assert args["scanCrossTab"] is False
        assert args["scanPostMessage"] is True
        assert "patterns" in args

    async def test_runner_passes_escape_types_through(self) -> None:
        # The escape types are probe-native: they pass through the runner
        # untouched (only the walker types are remapped), and foreign
        # frames carry the @<origin> suffix.
        main_frame = AsyncMock()
        main_frame.url = "http://127.0.0.1:8000/main"
        main_frame.evaluate = AsyncMock(
            return_value={
                "findings": [
                    {"finding_type": "beacon_exposure", "location": "beacon:https://app.example/x", "detail": "d"},
                    {"finding_type": "token_analysis", "location": "postmessage:*", "detail": "d"},
                ],
                "stats": {},
                "truncated": {},
            }
        )
        child_frame = AsyncMock()
        child_frame.url = "https://cdn.example/widget"
        child_frame.evaluate = AsyncMock(
            return_value={
                "findings": [{"finding_type": "secret_value", "location": "broadcast:sync", "detail": "d"}],
                "stats": {},
                "truncated": {},
            }
        )
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [main_frame, child_frame]
        findings = await probe_escapes(
            page, make_secrets(), make_storage(surfaces=list(ESCAPE_SURFACES)), _ENGINE.probe_limits
        )
        assert [f["finding_type"] for f in findings] == ["beacon_exposure", "token_analysis", "storage_secret"]
        assert findings[2]["location"] == "broadcast:sync@https://cdn.example"

    def test_scanner_converts_escape_findings(self, risk_mapping: RiskMapping) -> None:
        raw = {
            "finding_type": "beacon_exposure",
            "severity": "high",
            "confidence": 0.9,
            "location": "beacon:https://app.example/collect?api_key",
            "detail": "Value matches known secret format",
            "value_preview": AKIA,
            "matched_pattern": "AKIA[A-Z0-9]{16}",
            "source": "storage",
        }
        findings = StorageScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "beacon_exposure"
        assert findings[0].risk == risk_mapping.describe("beacon_exposure")
