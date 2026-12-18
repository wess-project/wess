"""Unit tests for the pure cookie audit: ``Set-Cookie`` header collection,
the secrets engine over cookie names/values, flag hygiene (HttpOnly / Secure /
SameSite), scope-and-state checks, provenance, the ``document.cookie`` /
``cookieStore`` collector, and JWT-cookie decoding.

The raw-finding → Finding conversion (the shared ``SecretScanner`` adapter,
over storage-shaped findings) lives in ``test_storage.py`` and the in-browser
probe assets in ``test_storage_probes.py``; the shared matching engine has its
own suite: ``test_secret_match.py``.
"""

from __future__ import annotations

import base64
from unittest.mock import AsyncMock

from helpers import (
    AKIA,
    CLEAN_TOKEN,
    ENCODED_SECRET,
    EXPIRED_TOKEN,
    HIGH_ENTROPY,
    NONE_TOKEN,
    audit,
    cookie,
    make_secrets,
    make_storage,
)
from helpers import (
    make_record as make_record_base,
)
from playwright.async_api import Error

from wess.core.network import NetworkRecord
from wess.core.scanner.secret_match import RawFinding
from wess.core.scanner.storage import inspect_set_cookie_headers, script_cookie_names


def make_record(headers: list[dict[str, str]]) -> NetworkRecord:
    """One ``NetworkRecord`` whose response carries exactly *headers*."""
    return make_record_base(response_header_list=headers)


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
        assert secret["value_preview"] == HIGH_ENTROPY[: make_secrets().preview_limit]
        assert secret["source"] == "storage"

    def test_opaque_cookie_reported(self) -> None:
        # High entropy under a non-credential cookie name: the opaque tier
        # reports it; no cookie_flags (the name is not credential-like).
        findings = audit([cookie("session_id", HIGH_ENTROPY)])
        assert [(f["finding_type"], f["severity"], f["confidence"], f["matched_pattern"]) for f in findings] == [
            ("storage_secret", "medium", 0.4, "entropy_opaque")
        ]
        assert findings[0]["location"] == "cookie:session_id"
        assert findings[0]["value_preview"] == HIGH_ENTROPY[: make_secrets().preview_limit]

    def test_placeholder_cookie_keeps_the_placeholder_type(self) -> None:
        # The key tier rewrites to storage_secret; the demoted placeholder
        # keeps secret_placeholder (the token_analysis rule): the
        # semantics outrank the channel.
        findings = audit([cookie("api_key", "AKIAIOSFODNN7EXAMPLE")])
        by_type: dict[str, list[RawFinding]] = {}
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
        assert findings[0]["value_preview"] == ENCODED_SECRET[: make_secrets().preview_limit]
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
        assert flags[0]["severity"] == "medium"
        assert flags[0]["confidence"] == 0.8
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
        missing = audit([cookie("prefs", "light")], server_set=["prefs"], samesite_absent=["prefs"], url="http://example.com")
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
        findings = audit([cookie("__Host-prefs", "light", secure=True, domain=".example.com")], url="https://example.com")
        assert [f["matched_pattern"] for f in findings] == ["host_prefix_misuse"]
        assert "Domain attribute present" in findings[0]["detail"]

    def test_well_formed_host_prefix_quiet(self) -> None:
        assert audit([cookie("__Host-prefs", "light", secure=True, domain="example.com")]) == []

    def test_secure_prefix_missing_secure_flagged(self) -> None:
        findings = audit([cookie("__Secure-prefs", "light", secure=False, domain="example.com")], url="http://example.com")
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
            "Credential-like cookie 'auth_token' (.example.com/) is readable by page scripts (missing HttpOnly) (script-set)"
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
        page.evaluate = AsyncMock(side_effect=Error("closed"))
        assert await script_cookie_names(page) == []

    async def test_non_list_result_degrades_to_empty(self) -> None:
        page = AsyncMock()
        page.evaluate = AsyncMock(return_value=None)
        assert await script_cookie_names(page) == []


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
        assert f["value_preview"] == NONE_TOKEN[: make_secrets().preview_limit]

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
