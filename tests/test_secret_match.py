"""Unit tests for the cross-surface secret matching engine (``secret_match.py``).

The Python matcher must mirror the tiers and wording of the in-browser
``secret_matcher.js`` (exercised by ``tests/node/secret_matcher.test.js``);
the cookie-audit wiring that consumes the matcher lives in ``test_storage_cookies.py``.
"""

from __future__ import annotations

import base64
import json

import pytest
from helpers import AKIA, ENCODED_SECRET, EXPIRED_TOKEN, HIGH_ENTROPY, NONE_TOKEN, b64url, make_secrets

from wess.core.scanner.secret_match import (
    MAX_VIEWS,
    SecretMatcher,
    _collect_json_leaves,
    _json_views,
    _normalized_views,
    _percent_decode,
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

    def test_vendor_value_patterns_are_detected(self) -> None:
        # Representative fakes for the shipped vendor value patterns, built
        # programmatically so no literal secret-looking string lands in the
        # source (gitleaks-clean, like the shadow.html fixture).  The key is
        # not credential-shaped and the values are low-entropy (repeated
        # filler), so only the value-format tier fires — each on its own
        # pattern.  The GitHub cases pin the ghp_/gho_/... family generalisation
        # and the fine-grained github_pat_ addition.
        matcher = SecretMatcher(make_secrets())
        samples = [
            ("AIza" + "K" * 35, "AIza[0-9A-Za-z_-]{35}"),  # Google API key
            ("sk_live_" + "K" * 24, "(?:sk|rk)_live_[A-Za-z0-9]{24,}"),  # Stripe live secret
            ("rk_live_" + "K" * 24, "(?:sk|rk)_live_[A-Za-z0-9]{24,}"),  # Stripe live restricted
            ("sk-ant-api03-" + "K" * 93, "sk-ant-[A-Za-z0-9_-]{80,}"),  # Anthropic
            ("ghp_" + "K" * 36, "gh[pousr]_[A-Za-z0-9]{36}"),  # GitHub classic PAT
            ("gho_" + "K" * 36, "gh[pousr]_[A-Za-z0-9]{36}"),  # GitHub OAuth token
            ("github_pat_" + "K" * 82, "github_pat_[0-9A-Za-z_]{82}"),  # GitHub fine-grained
            ("glpat-" + "K" * 20, "glpat-[0-9A-Za-z_-]{20}"),  # GitLab PAT
            ("xoxb-" + "K" * 12, "xox[abopres]-[0-9A-Za-z-]{10,}"),  # Slack bot token
        ]
        for value, pattern in samples:
            matches = matcher.match("data", value)
            tiers = [(m.finding_type, m.severity, m.confidence) for m in matches]
            assert ("secret_value", "high", 0.9) in tiers, f"value tier did not fire for {pattern!r}"
            assert pattern in [m.matched_pattern for m in matches], f"{value[:10]!r}... reported the wrong pattern"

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
        # 50 distinct characters: H ≈ 5.64 — at or above threshold + margin,
        # the strong bucket.  The gated tier takes its ceiling; the opaque
        # tier takes its own ceiling.
        secrets = make_secrets()
        strong = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr012345"
        matcher = SecretMatcher(secrets)
        gated = [m for m in matcher.match("auth_token", strong) if m.matched_pattern == "entropy"]
        assert [(m.severity, m.confidence) for m in gated] == [("high", secrets.gated_confidence[1])]
        opaque = [m for m in matcher.match("buildId", strong) if m.matched_pattern == "entropy_opaque"]
        assert [(m.severity, m.confidence) for m in opaque] == [("medium", secrets.opaque_confidence[1])]

    def test_entropy_bucket_boundary_is_inclusive(self) -> None:
        # At exactly threshold + margin the tier takes its ceiling; a hair
        # below takes the floor.  The bucket gradient is the one confidence
        # signal computed from evidence (H), so its boundary semantics are
        # part of the scoring contract.
        secrets = make_secrets()
        matcher = SecretMatcher(secrets)
        at = secrets.entropy_threshold + secrets.entropy_strong_margin
        g_floor, g_ceiling = secrets.gated_confidence
        o_floor, o_ceiling = secrets.opaque_confidence
        assert matcher._entropy_confidence(at, gated=True) == g_ceiling
        assert matcher._entropy_confidence(at - 1e-9, gated=True) == g_floor
        assert matcher._entropy_confidence(at, gated=False) == o_ceiling
        assert matcher._entropy_confidence(at - 1e-9, gated=False) == o_floor

    def test_encoded_secret_found_via_base64_view(self) -> None:
        blob = base64.urlsafe_b64encode(ENCODED_SECRET.encode()).rstrip(b"=").decode()
        matches = SecretMatcher(make_secrets()).match("data", blob)
        assert ("secret_value", "high", 0.9) in [(m.finding_type, m.severity, m.confidence) for m in matches]
        sk = [m for m in matches if m.matched_pattern == "sk-[A-Za-z0-9]{32,}"]
        assert sk[0].value_preview == ENCODED_SECRET[: make_secrets().preview_limit]  # the decoded view, not the blob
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
        secrets = make_secrets()
        matches = SecretMatcher(secrets).match("token", "t" * (secrets.preview_limit + 220))
        assert all(len(m.value_preview) == secrets.preview_limit for m in matches)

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


class TestDecodePaths:
    """Direct unit tests for the view-decode helpers: percent, JSON,
    base64, and the rounded breadth-first set."""

    def test_percent_decode_returns_none_for_truncated_escape(self) -> None:
        # A truncated multi-byte escape raises inside unquote(errors="strict").
        assert _percent_decode("%C3") is None
        assert _percent_decode("%E2%82") is None

    def test_json_views_reject_non_json_constants(self) -> None:
        assert _json_views('{"a": NaN}') == []
        assert _json_views('{"a": Infinity}') == []

    def test_json_views_returns_nothing_for_invalid_json(self) -> None:
        assert _json_views("{invalid") == []

    def test_json_leaves_honour_the_depth_limit(self) -> None:
        # A string more than JSON_LEAF_DEPTH levels below the root is dropped.
        node = {"a": {"b": {"c": {"d": "x"}}}}
        assert _collect_json_leaves(node) == []

    def test_json_leaves_collect_strings_below_the_limit(self) -> None:
        # ...but leaves at the depth limit are kept.
        node = {"a": {"b": {"c": "x"}}}
        assert _collect_json_leaves(node) == ["x"]

    def test_json_leaves_walk_lists(self) -> None:
        assert _collect_json_leaves({"list": ["a", "b"]}) == ["a", "b"]

    def test_json_leaves_skip_non_string_nodes(self) -> None:
        # Scalars (numbers, booleans, null) contribute nothing.
        assert _collect_json_leaves({"a": 42, "b": [1, "c"]}) == ["c"]

    def test_normalized_views_are_capped_at_max_views(self) -> None:
        leaves = [f'"v{i}"' for i in range(20)]
        value = "[" + ",".join(leaves) + "]"
        views = _normalized_views(value)
        assert len(views) == MAX_VIEWS
        assert value in views

    def test_normalized_views_deduplicate_repeated_leaves(self) -> None:
        value = '["dup", "dup"]'
        views = _normalized_views(value)
        assert views == [value, "dup"]


class TestContainsDecodableJwt:
    """The decode-gate predicate the request scans skip on."""

    CLEAN = b64url({"alg": "HS256", "typ": "JWT"}) + "." + b64url({"sub": "1", "exp": 4102444800}) + ".sig"

    def test_decodable_tokens_are_owned_by_the_token_tier(self) -> None:
        matcher = SecretMatcher(make_secrets())
        assert matcher.contains_decodable_jwt(EXPIRED_TOKEN)
        assert matcher.contains_decodable_jwt(NONE_TOKEN)
        # A clean token carries no signal — the gate still passes, so the
        # token tier owns it and the generic tiers stay suppressed.
        assert matcher.contains_decodable_jwt(self.CLEAN)
        assert matcher.contains_decodable_jwt("Bearer " + EXPIRED_TOKEN)

    def test_malformed_lookalikes_are_not_owned(self) -> None:
        matcher = SecretMatcher(make_secrets())
        # Payload that doesn't decode to JSON.
        assert not matcher.contains_decodable_jwt(b64url({"alg": "HS256"}) + ".not-json.sig")
        # Header that doesn't decode to JSON at all — never a JWT.
        assert not matcher.contains_decodable_jwt("AAAAAAAA.BBBBBBBB.CCCCCCCC")
        # Header without alg.
        assert not matcher.contains_decodable_jwt(b64url({"typ": "JWT"}) + "." + b64url({"sub": "1"}) + ".sig")
        # Not JWT-shaped.
        assert not matcher.contains_decodable_jwt("sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz")
