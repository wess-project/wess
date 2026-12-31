"""Unit tests for the cross-surface post-processing (Phase 7 + Phase 8).

Covers value-hash dedup across storage surfaces (``dedup_findings``),
storage↔network header correlation (``correlate_findings``), JWT analysis of
captured request headers (``analyze_network_tokens``), request-URL query
parameter matching (``scan_url_query_params``), request-header secret
matching (``scan_request_headers``), request-body secret matching
(``scan_request_bodies``), and the persistence severity elevation
(``elevate_persistent_storage_secrets``).
"""

from __future__ import annotations

from typing import Any

from helpers import (
    EXPIRED_TOKEN,
    NONE_TOKEN,
    make_secrets,
)
from helpers import (
    make_finding as make_finding_base,
)
from helpers import (
    make_record as make_record_base,
)

from wess.config.engine_models import RiskMapping
from wess.core.findings import Finding
from wess.core.network import NetworkRecord
from wess.core.scanner.adapter import SecretScanner
from wess.core.scanner.postprocess import (
    analyze_network_tokens,
    correlate_findings,
    dedup_findings,
    elevate_persistent_storage_secrets,
    mark_third_party_findings,
    scan_request_bodies,
    scan_request_headers,
    scan_url_query_params,
)
from wess.core.scanner.secret_match import RawFinding, SecretMatcher


def make_finding(**overrides: Any) -> Finding:
    fields: dict[str, Any] = {
        "finding_type": "token_analysis",
        "severity": "medium",
        "confidence": 0.7,
        "location": "localStorage:jwt",
        "detail": "Decoded JWT: expired (exp=1600000000)",
        "value_preview": "tok-preview",
        "matched_pattern": "jwt_expired",
        "source": "storage",
        "risk": "risk text",
    }
    fields.update(overrides)
    return make_finding_base(**fields)


def make_record(
    request_headers: dict[str, str], url: str = "http://example.com/", request_body_preview: str = ""
) -> NetworkRecord:
    return make_record_base(url=url, request_headers=request_headers, request_body_preview=request_body_preview)


class TestDedupFindings:
    """Same value on several surfaces collapses to its best-evidenced member."""

    def test_same_preview_merges_most_severe_kept(self) -> None:
        low = make_finding(finding_type="storage_secret", severity="low", location="localStorage:a")
        high = make_finding(finding_type="storage_secret", severity="high", location="cookie:b")
        out = dedup_findings([low, high])
        assert len(out) == 1
        assert out[0].severity == "high"
        assert out[0].detail == "Decoded JWT: expired (exp=1600000000) (also reported at: localStorage:a)"

    def test_group_emitted_at_first_appearance(self) -> None:
        first = make_finding(severity="low", location="localStorage:a")
        second = make_finding(severity="high", location="cookie:b")
        out = dedup_findings([first, second])
        assert len(out) == 1
        assert out[0].location == "cookie:b"

    def test_tie_keeps_first_seen(self) -> None:
        a = make_finding(severity="medium", location="localStorage:a")
        b = make_finding(severity="medium", location="cookie:b")
        out = dedup_findings([a, b])
        assert len(out) == 1
        assert out[0].location == "localStorage:a"
        assert out[0].detail.endswith("(also reported at: cookie:b)")

    def test_three_way_group_lists_sorted_locations(self) -> None:
        findings = [
            make_finding(severity="medium", location="z:last"),
            make_finding(severity="medium", location="a:first"),
            make_finding(severity="medium", location="m:middle"),
        ]
        out = dedup_findings(findings)
        assert len(out) == 1
        assert out[0].detail.endswith("(also reported at: a:first, m:middle)")

    def test_different_types_do_not_merge(self) -> None:
        storage = make_finding(finding_type="storage_secret")
        token = make_finding(finding_type="token_analysis")
        assert len(dedup_findings([storage, token])) == 2

    def test_empty_preview_is_not_a_value_key(self) -> None:
        a = make_finding(value_preview="")
        b = make_finding(value_preview="", location="cookie:b")
        assert len(dedup_findings([a, b])) == 2

    def test_escape_findings_fold_within_type(self) -> None:
        # A beacon payload and a wildcard postMessage carrying the same
        # value: different escape types keep their own findings; the same
        # type at two escape locations folds like any value group.
        beacon = make_finding(finding_type="beacon_exposure", value_preview="tok", location="beacon:https://a/x")
        wild = make_finding(finding_type="wildcard_postmessage", value_preview="tok", location="postmessage:*")
        assert len(dedup_findings([beacon, wild])) == 2
        beacon2 = make_finding(finding_type="beacon_exposure", value_preview="tok", location="beacon:https://a/y")
        out = dedup_findings([beacon, beacon2])
        assert len(out) == 1
        assert out[0].detail.endswith("(also reported at: beacon:https://a/y)")

    def test_escape_observations_pass_through(self) -> None:
        # The deterministic observations (a channel used, a listener
        # attached) carry no value preview: they pass through untouched.
        obs = make_finding(finding_type="cross_tab_leak", value_preview="", location="broadcast:sync")
        assert dedup_findings([obs]) == [obs]

    def test_valueless_types_pass_through(self) -> None:
        flags = make_finding(finding_type="cookie_flags", value_preview="", location="cookie:sess")
        out = dedup_findings([flags])
        assert out == [flags]

    def test_empty_input(self) -> None:
        assert dedup_findings([]) == []

    def test_folded_group_inherits_third_party_flag(self) -> None:
        # The keeper is first-party, but the same value was also seen on a
        # third-party surface: the merged finding involves a third-party domain.
        keeper = make_finding(severity="high")
        other = make_finding(severity="medium", location="localStorage:jwt@https://cdn.example", third_party=True)
        out = dedup_findings([keeper, other])
        assert len(out) == 1
        assert out[0].third_party is True

    def test_group_without_third_party_member_stays_false(self) -> None:
        keeper = make_finding(severity="high")
        other = make_finding(severity="medium", location="localStorage:other")
        out = dedup_findings([keeper, other])
        assert len(out) == 1
        assert out[0].third_party is False

    def test_confidence_tiebreak_picks_the_better_evidenced_member(self) -> None:
        # Equal severity: the higher-confidence member is the keeper — a
        # format-tier hit (0.9) must not lose to an entropy-tier hit (0.7)
        # just because the entropy one was captured first.
        weak = make_finding(finding_type="storage_secret", severity="high", confidence=0.7, location="a:first")
        strong = make_finding(finding_type="storage_secret", severity="high", confidence=0.9, location="cookie:b")
        out = dedup_findings([weak, strong])
        assert len(out) == 1
        assert out[0].location == "cookie:b"
        assert out[0].confidence == 0.9
        assert out[0].detail.endswith("(also reported at: a:first)")

    def test_folded_confidence_is_the_group_max(self) -> None:
        # The keeper is the most severe member, but the folded confidence is
        # the group's highest: every member describes the same value, so the
        # strongest single observation stands for all of them.
        critical = make_finding(finding_type="storage_secret", severity="critical", confidence=0.5, location="a:first")
        high = make_finding(finding_type="storage_secret", severity="high", confidence=0.9, location="cookie:b")
        out = dedup_findings([critical, high])
        assert len(out) == 1
        assert out[0].severity == "critical"
        assert out[0].location == "a:first"
        assert out[0].confidence == 0.9


class TestCorrelateFindings:
    """A stored preview that rides a captured request header is annotated."""

    def test_preview_in_request_header_annotates(self) -> None:
        finding = make_finding()
        records = [make_record({"authorization": "Bearer " + finding.value_preview})]
        out = correlate_findings([finding], records)
        assert out[0].detail.endswith(" (value also observed in a captured authorization request header)")

    def test_beacon_preview_in_request_header_annotates(self) -> None:
        # An escape finding's preview rides a captured request header like
        # any value-carrying type: the annotation names the header.
        finding = make_finding(finding_type="beacon_exposure", value_preview="tok-preview")
        records = [make_record({"authorization": "Bearer tok-preview"})]
        out = correlate_findings([finding], records)
        assert out[0].detail.endswith(" (value also observed in a captured authorization request header)")

    def test_cookie_finding_skips_the_cookie_header(self) -> None:
        finding = make_finding(location="cookie:jwt", value_preview="tok-preview")
        records = [make_record({"cookie": "jwt=tok-preview"})]
        out = correlate_findings([finding], records)
        assert out[0].detail == finding.detail

    def test_cookie_finding_still_checks_authorization(self) -> None:
        finding = make_finding(location="cookie:jwt", value_preview="tok-preview")
        records = [make_record({"authorization": "Bearer tok-preview"})]
        out = correlate_findings([finding], records)
        assert out[0].detail.endswith(" (value also observed in a captured authorization request header)")

    def test_no_hit_leaves_detail_untouched(self) -> None:
        finding = make_finding()
        records = [make_record({"authorization": "Bearer something-else"})]
        out = correlate_findings([finding], records)
        assert out[0].detail == finding.detail

    def test_first_hit_in_capture_order_wins(self) -> None:
        finding = make_finding()
        records = [
            make_record({"x-api-key": "tok-preview"}),
            make_record({"authorization": "Bearer tok-preview"}),
        ]
        out = correlate_findings([finding], records)
        assert out[0].detail.endswith(" (value also observed in a captured x-api-key request header)")

    def test_valueless_types_pass_through(self) -> None:
        flags = make_finding(finding_type="cookie_flags", value_preview="", location="cookie:sess")
        records = [make_record({"cookie": ""})]
        out = correlate_findings([flags], records)
        assert out == [flags]

    def test_empty_records(self) -> None:
        finding = make_finding()
        assert correlate_findings([finding], [])[0].detail == finding.detail


class TestAnalyzeNetworkTokens:
    """Captured request headers are decoded for JWT-shaped values."""

    def test_bearer_token_finds_at_network_authorization(self) -> None:
        records = [make_record({"authorization": "Bearer " + NONE_TOKEN})]
        findings = analyze_network_tokens(records, SecretMatcher(make_secrets()), now=1700000000.0)
        assert len(findings) == 1
        f = findings[0]
        assert f["finding_type"] == "token_analysis"
        assert f["location"] == "network:authorization"
        assert f["source"] == "network"
        assert f["severity"] == "high"
        assert f["matched_pattern"] == "jwt_alg_none"
        assert "risk" not in f

    def test_expired_token_with_injected_clock(self) -> None:
        records = [make_record({"authorization": "Bearer " + EXPIRED_TOKEN})]
        findings = analyze_network_tokens(records, SecretMatcher(make_secrets()), now=1700000000.0)
        assert findings[0]["matched_pattern"] == "jwt_expired"
        assert findings[0]["severity"] == "medium"

    def test_same_token_same_header_across_records_reported_once(self) -> None:
        records = [
            make_record({"authorization": "Bearer " + NONE_TOKEN}),
            make_record({"authorization": "Bearer " + NONE_TOKEN}),
        ]
        findings = analyze_network_tokens(records, SecretMatcher(make_secrets()), now=1700000000.0)
        assert len(findings) == 1

    def test_different_headers_keep_own_findings(self) -> None:
        records = [make_record({"authorization": "Bearer " + NONE_TOKEN, "x-api-key": "Bearer " + NONE_TOKEN})]
        findings = analyze_network_tokens(records, SecretMatcher(make_secrets()), now=1700000000.0)
        assert {f["location"] for f in findings} == {"network:authorization", "network:x-api-key"}

    def test_plain_header_value_finds_nothing(self) -> None:
        records = [make_record({"authorization": "Bearer sk-not-a-jwt"})]
        assert analyze_network_tokens(records, SecretMatcher(make_secrets()), now=1700000000.0) == []

    def test_scanner_injects_the_risk_text(self, risk_mapping: RiskMapping) -> None:
        records = [make_record({"authorization": "Bearer " + NONE_TOKEN})]
        raw = analyze_network_tokens(records, SecretMatcher(make_secrets()), now=1700000000.0)
        findings = SecretScanner(risk_mapping).scan(raw)
        assert len(findings) == 1
        assert findings[0].finding_type == "token_analysis"
        assert findings[0].risk == risk_mapping.token_analysis
        assert findings[0].location == "network:authorization"


class TestScanUrlQueryParams:
    """Captured request-URL query parameters run through the secret matcher."""

    AKIA = "AKIATESTKEYFORUNITTEST"  # not the demoted AWS example value
    SK = "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"
    OPAQUE = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0"  # H ~4.8 > 4.0

    def scan(self, urls: list[str], **overrides: Any) -> list[RawFinding]:
        records = [make_record({}, url=u) for u in urls]
        return scan_url_query_params(records, SecretMatcher(make_secrets(**overrides)), now=1700000000.0)

    def test_key_and_value_tiers_fire_on_one_parameter(self) -> None:
        out = self.scan(["http://example.com/track?api_key=" + self.AKIA])
        # Key tier (api_key) + value tier (AKIA shape), both the URL type.
        assert len(out) == 2
        assert all(f["finding_type"] == "url_secret" for f in out)
        assert {f["severity"] for f in out} == {"medium", "high"}
        assert all(f["location"] == "http://example.com/track?api_key" for f in out)
        assert all(f["source"] == "network" for f in out)

    def test_jwt_parameter_keeps_token_analysis(self) -> None:
        out = self.scan(["http://example.com/api/session?jwt=" + EXPIRED_TOKEN])
        assert len(out) == 1
        assert out[0]["finding_type"] == "token_analysis"
        assert out[0]["matched_pattern"] == "jwt_expired"
        assert out[0]["location"] == "http://example.com/api/session?jwt"

    def test_placeholder_parameter_keeps_the_placeholder_type(self) -> None:
        # The key tier still rewrites to the URL type; the demoted
        # placeholder keeps secret_placeholder — the semantics outrank
        # the channel it rode (the token_analysis rule).
        out = self.scan(["http://example.com/track?api_key=AKIAIOSFODNN7EXAMPLE"])
        by_type: dict[str, list[RawFinding]] = {}
        for f in out:
            by_type.setdefault(f["finding_type"], []).append(f)
        assert len(by_type["url_secret"]) == 1
        assert by_type["url_secret"][0]["severity"] == "medium"
        ph = by_type["secret_placeholder"][0]
        assert (ph["severity"], ph["confidence"]) == ("info", 0.3)
        assert ph["matched_pattern"] == "^AKIAIOSFODNN7EXAMPLE$"

    def test_opaque_tier_fires_under_a_plain_key(self) -> None:
        out = self.scan(["http://example.com/x?id=" + self.OPAQUE])
        assert len(out) == 1
        assert out[0]["finding_type"] == "url_secret"
        assert out[0]["matched_pattern"] == "entropy_opaque"
        assert out[0]["value_preview"] == self.OPAQUE[: make_secrets().preview_limit]

    def test_blank_value_still_fires_the_key_tier(self) -> None:
        out = self.scan(["http://example.com/x?api_key="])
        assert len(out) == 1
        assert out[0]["finding_type"] == "url_secret"
        assert out[0]["severity"] == "medium"
        assert out[0]["value_preview"] == ""

    def test_duplicate_parameters_match_individually(self) -> None:
        out = self.scan(["http://example.com/x?api_key=" + self.AKIA + "&api_key=" + self.SK])
        cap = make_secrets().preview_limit
        values = {f["value_preview"] for f in out if f["severity"] == "high"}
        assert values == {self.AKIA[:cap], self.SK[:cap]}

    def test_location_carries_the_parameter_name_not_values(self) -> None:
        out = self.scan(["http://example.com/p?a=1&token=" + self.AKIA])
        assert {f["location"] for f in out} == {"http://example.com/p?token"}
        assert all(self.AKIA not in f["location"] for f in out)

    def test_non_http_records_are_skipped(self) -> None:
        assert self.scan(["data:text/plain,x?api_key=" + self.AKIA]) == []
        assert self.scan(["blob:http://example.com/x?api_key=" + self.AKIA]) == []

    def test_records_without_a_query_are_skipped(self) -> None:
        assert self.scan(["http://example.com/p", "http://example.com/p#frag"]) == []

    def test_dedup_folds_the_same_parameter_across_urls(self, risk_mapping: RiskMapping) -> None:
        raw = self.scan(["http://a.example/track?api_key=" + self.AKIA, "http://b.example/collect?api_key=" + self.AKIA])
        out = dedup_findings(SecretScanner(risk_mapping).scan(raw))
        assert len(out) == 1
        assert out[0].finding_type == "url_secret"
        assert out[0].severity == "high"
        assert "http://a.example/track?api_key" in out[0].detail
        assert "http://b.example/collect?api_key" in out[0].detail

    def test_correlate_annotates_a_url_secret_riding_a_header(self) -> None:
        finding = make_finding(
            finding_type="url_secret",
            value_preview=self.AKIA,
            location="http://example.com/track?api_key",
            detail="Value matches known secret format",
        )
        records = [make_record({"authorization": "Bearer " + self.AKIA})]
        out = correlate_findings([finding], records)
        assert out[0].detail.endswith(" (value also observed in a captured authorization request header)")


class TestScanRequestHeaders:
    """Captured request header values run through the secret matcher."""

    AKIA = "AKIATESTKEYFORUNITTEST"  # not the demoted AWS example value
    SK = "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"
    OPAQUE = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0"  # H ~4.8 > 4.0
    MALFORMED = "eyJhbGciOiJIUzI1NiJ9." + OPAQUE + ".sig"  # header decodes, payload doesn't (H ~5.1)
    EXCLUSIONS = ("cookie", "user-agent", "accept")

    def scan(self, headers: list[dict[str, str]]) -> list[RawFinding]:
        records = [make_record(h) for h in headers]
        return scan_request_headers(records, SecretMatcher(make_secrets()), self.EXCLUSIONS)

    def test_value_tier_fires_on_a_custom_header(self) -> None:
        out = self.scan([{"x-notify-key": self.AKIA}])
        assert len(out) == 1
        assert out[0]["finding_type"] == "header_secret"
        assert out[0]["severity"] == "high"
        assert out[0]["confidence"] == 0.9
        assert out[0]["location"] == "network:x-notify-key"
        assert out[0]["detail"] == "Value matches known secret format"
        assert out[0]["source"] == "network"

    def test_key_and_value_tiers_fire_on_one_credential_named_header(self) -> None:
        out = self.scan([{"x-api-key": self.AKIA}])
        # Key tier (x-api-key) + value tier (AKIA shape), both the header
        # type — dedup folds the pair later, like the URL scan's.
        assert len(out) == 2
        assert all(f["finding_type"] == "header_secret" for f in out)
        assert {f["severity"] for f in out} == {"medium", "high"}
        assert all(f["location"] == "network:x-api-key" for f in out)

    def test_gated_entropy_tier_fires_under_a_credential_named_header(self) -> None:
        out = self.scan([{"x-api-key": self.OPAQUE}])
        # Key tier + the gated entropy tier (the key is credential-like).
        assert len(out) == 2
        hi = [f for f in out if f["severity"] == "high"]
        assert len(hi) == 1
        assert hi[0]["detail"].startswith("High-entropy value")

    def test_opaque_tier_fires_under_a_plain_header(self) -> None:
        out = self.scan([{"x-request-id": self.OPAQUE}])
        assert len(out) == 1
        assert out[0]["finding_type"] == "header_secret"
        assert out[0]["matched_pattern"] == "entropy_opaque"

    def test_cookie_header_is_excluded(self) -> None:
        # The cookie surface owns cookie values — every cookie rides its
        # own Cookie header, so presence there is not a signal.
        assert self.scan([{"cookie": "session_id=" + self.AKIA}]) == []

    def test_exclusions_apply_case_insensitively(self) -> None:
        assert self.scan([{"Cookie": "session_id=" + self.AKIA}]) == []

    def test_browser_noise_headers_are_excluded(self) -> None:
        assert self.scan([{"user-agent": self.AKIA, "accept": self.AKIA}]) == []

    def test_custom_exclusion_list_is_honored(self) -> None:
        records = [make_record({"x-notify-key": self.AKIA})]
        assert scan_request_headers(records, SecretMatcher(make_secrets()), ["x-notify-key"]) == []

    def test_decodable_jwt_is_left_to_the_token_tier(self) -> None:
        # The generic tiers' entropy reading of a decodable JWT would
        # double-report the token — analyze_network_tokens owns JWT
        # semantics.
        assert self.scan([{"authorization": "Bearer " + EXPIRED_TOKEN}]) == []

    def test_malformed_jwt_under_credential_name_fires(self) -> None:
        # The decode gate's boundary: a JWT-shaped value whose payload
        # doesn't decode is not owned by the token tier — the generic
        # tiers run on it (key tier + gated entropy), not silence.
        out = self.scan([{"x-api-key": self.MALFORMED}])
        assert len(out) == 2
        assert all(f["finding_type"] == "header_secret" for f in out)
        assert {f["severity"] for f in out} == {"medium", "high"}

    def test_malformed_jwt_under_plain_name_stays_silent(self) -> None:
        # The opaque tier's token shape excludes dots — a malformed
        # look-alike under a plain name has no tier to fire.
        assert self.scan([{"x-note": self.MALFORMED}]) == []

    def test_placeholder_header_keeps_the_placeholder_type(self) -> None:
        out = self.scan([{"x-api-key": "AKIAIOSFODNN7EXAMPLE"}])
        by_type: dict[str, list[RawFinding]] = {}
        for f in out:
            by_type.setdefault(f["finding_type"], []).append(f)
        # The key tier still rewrites to the header type; the demoted
        # placeholder keeps secret_placeholder — the semantics outrank
        # the channel it rode.
        assert len(by_type["header_secret"]) == 1
        assert by_type["header_secret"][0]["severity"] == "medium"
        ph = by_type["secret_placeholder"][0]
        assert (ph["severity"], ph["confidence"]) == ("info", 0.3)

    def test_same_header_and_value_across_records_is_one_observation(self) -> None:
        headers = {"x-notify-key": self.AKIA}
        assert len(self.scan([headers, headers])) == 1

    def test_same_header_different_values_fire_per_value(self) -> None:
        out = self.scan([{"x-notify-key": self.AKIA}, {"x-notify-key": self.SK}])
        # The SK value also trips the opaque entropy tier (a near-unique
        # charset reads H ≥ 4.0) — the value-tier findings are one per
        # distinct value, like the URL scan's duplicate-parameter case.
        cap = make_secrets().preview_limit
        values = {f["value_preview"] for f in out if f["severity"] == "high"}
        assert values == {self.AKIA[:cap], self.SK[:cap]}

    def test_dedup_and_correlate_leave_header_findings_untouched(self, risk_mapping: RiskMapping) -> None:
        # header_secret is deliberately not a VALUE_TYPES member: its
        # location names the header the value was observed in, so folding
        # or correlating it against request headers would annotate a
        # finding with its own observation.  Each (header, value) pair
        # stands as reported, with its risk text.
        raw = self.scan([{"x-notify-key": self.AKIA}, {"x-other-key": self.AKIA}])
        out = dedup_findings(SecretScanner(risk_mapping).scan(raw))
        assert len(out) == 2
        assert {f.location for f in out} == {"network:x-notify-key", "network:x-other-key"}
        assert all(f.risk == risk_mapping.describe("header_secret") for f in out)
        annotated = correlate_findings(out, [make_record({"x-other-key": self.AKIA})])
        assert all("also observed" not in f.detail for f in annotated)


class TestScanRequestBodies:
    """Captured request body parameters run through the secret matcher."""

    AKIA = "AKIATESTKEYFORUNITTEST"  # not the demoted AWS example value
    OPAQUE = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0"  # H ~4.8 > 4.0
    MALFORMED = "eyJhbGciOiJIUzI1NiJ9." + OPAQUE + ".sig"  # header decodes, payload doesn't (H ~5.1)

    def scan(self, bodies: list[str]) -> list[RawFinding]:
        records = [make_record({}, request_body_preview=body) for body in bodies]
        return scan_request_bodies(records, SecretMatcher(make_secrets()))

    def test_json_value_tier_fires(self) -> None:
        out = self.scan(['{"notify_key": "' + self.AKIA + '"}'])
        assert len(out) == 1
        assert out[0]["finding_type"] == "body_secret"
        assert out[0]["severity"] == "high"
        assert out[0]["confidence"] == 0.9
        assert out[0]["location"] == "network:body:notify_key"
        assert out[0]["detail"] == "Value matches known secret format"
        assert out[0]["source"] == "network"

    def test_form_body_value_tier_fires(self) -> None:
        out = self.scan(["notify_key=" + self.AKIA])
        assert len(out) == 1
        assert out[0]["finding_type"] == "body_secret"
        assert out[0]["location"] == "network:body:notify_key"

    def test_key_and_value_tiers_fire_on_one_field(self) -> None:
        out = self.scan(['{"api_key": "' + self.AKIA + '"}'])
        # Key tier (api_key) + value tier (AKIA shape), both the body type
        # — dedup folds the pair later, like the URL and header scans'.
        assert len(out) == 2
        assert all(f["finding_type"] == "body_secret" for f in out)
        assert {f["severity"] for f in out} == {"medium", "high"}

    def test_nested_json_path_reaches_the_location(self) -> None:
        out = self.scan(['{"data": {"notify_key": "' + self.AKIA + '"}}'])
        assert len(out) == 1
        assert out[0]["location"] == "network:body:data.notify_key"

    def test_gated_entropy_fires_under_a_credential_name(self) -> None:
        out = self.scan(['{"api_key": "' + self.OPAQUE + '"}'])
        assert any(f["finding_type"] == "body_secret" and f["severity"] == "high" for f in out)

    def test_opaque_entropy_fires_under_a_plain_name(self) -> None:
        out = self.scan(['{"note": "' + self.OPAQUE + '"}'])
        assert any(f["finding_type"] == "body_secret" and f["severity"] == "medium" for f in out)

    def test_jwt_body_parameter_keeps_token_analysis(self) -> None:
        out = self.scan(['{"jwt": "' + EXPIRED_TOKEN + '"}'])
        assert len(out) == 1
        assert out[0]["finding_type"] == "token_analysis"
        assert out[0]["location"] == "network:body:jwt"

    def test_jwt_under_a_credential_name_is_not_entropy_reported(self) -> None:
        # The header scan's double-report guard: a decodable JWT skips
        # the generic tiers — their entropy reading of the same string
        # would fire on the token the token tier owns.
        out = self.scan(['{"api_key": "' + EXPIRED_TOKEN + '"}'])
        assert all(f["finding_type"] != "body_secret" for f in out)
        assert any(f["finding_type"] == "token_analysis" for f in out)

    def test_malformed_jwt_under_credential_name_fires(self) -> None:
        # The decode gate's boundary: a JWT-shaped value whose payload
        # doesn't decode is not owned by the token tier — the generic
        # tiers run on it (key tier + gated entropy), not silence.
        out = self.scan(['{"api_key": "' + self.MALFORMED + '"}'])
        assert len(out) == 2
        assert all(f["finding_type"] == "body_secret" for f in out)
        assert {f["severity"] for f in out} == {"medium", "high"}

    def test_malformed_jwt_under_plain_name_stays_silent(self) -> None:
        # The opaque tier's token shape excludes dots — a malformed
        # look-alike under a plain name has no tier to fire.
        assert self.scan(['{"note": "' + self.MALFORMED + '"}']) == []

    def test_multipart_field_fires(self) -> None:
        body = '--B\r\nContent-Disposition: form-data; name="upload_ref"\r\n\r\n' + self.AKIA + "\r\n--B--\r\n"
        records = [make_record({"content-type": "multipart/form-data; boundary=B"}, request_body_preview=body)]
        out = scan_request_bodies(records, SecretMatcher(make_secrets()))
        assert len(out) == 1
        assert out[0]["finding_type"] == "body_secret"
        assert out[0]["location"] == "network:body:upload_ref"
        assert out[0]["severity"] == "high"
        assert out[0]["detail"] == "Value matches known secret format"

    def test_multipart_credential_field_fires_both_tiers(self) -> None:
        body = '--B\r\nContent-Disposition: form-data; name="api_key"\r\n\r\n' + self.AKIA + "\r\n--B--\r\n"
        records = [make_record({"content-type": "multipart/form-data; boundary=B"}, request_body_preview=body)]
        out = scan_request_bodies(records, SecretMatcher(make_secrets()))
        assert len(out) == 2
        assert all(f["finding_type"] == "body_secret" for f in out)
        assert {f["severity"] for f in out} == {"medium", "high"}

    def test_xml_leaf_fires(self) -> None:
        out = self.scan(["<req><notify_key>" + self.AKIA + "</notify_key></req>"])
        assert len(out) == 1
        assert out[0]["finding_type"] == "body_secret"
        assert out[0]["location"] == "network:body:req.notify_key"
        assert out[0]["severity"] == "high"
        assert out[0]["detail"] == "Value matches known secret format"

    def test_xml_credential_field_fires_both_tiers(self) -> None:
        out = self.scan(["<req><api_key>" + self.AKIA + "</api_key></req>"])
        assert len(out) == 2
        assert all(f["finding_type"] == "body_secret" for f in out)
        assert {f["severity"] for f in out} == {"medium", "high"}

    def test_placeholder_keeps_its_own_type(self) -> None:
        out = self.scan(['{"notify_key": "AKIAIOSFODNN7EXAMPLE"}'])
        assert len(out) == 1
        assert out[0]["finding_type"] == "secret_placeholder"

    def test_same_pair_across_records_is_one_observation(self) -> None:
        body = '{"notify_key": "' + self.AKIA + '"}'
        assert len(self.scan([body, body])) == 1

    def test_same_value_in_different_parameters_fires_per_pair(self) -> None:
        out = self.scan(['{"a_notify": "' + self.AKIA + '", "b_notify": "' + self.AKIA + '"}'])
        assert {f["location"] for f in out} == {"network:body:a_notify", "network:body:b_notify"}

    def test_bodyless_and_malformed_bodies_are_silent(self) -> None:
        assert self.scan(["", "   ", '{"notify_key": ']) == []

    def test_dedup_folds_the_same_value_across_parameters(self, risk_mapping: RiskMapping) -> None:
        # body_secret IS a VALUE_TYPES member: the same value under two
        # parameters is one secret, folded with cross-references (unlike
        # header_secret, whose location would make the fold self-referential).
        raw = self.scan(['{"a_notify": "' + self.AKIA + '", "b_notify": "' + self.AKIA + '"}'])
        out = dedup_findings(SecretScanner(risk_mapping).scan(raw))
        assert len(out) == 1
        assert out[0].finding_type == "body_secret"
        assert out[0].severity == "high"
        # The keeper stands at the first parameter; the fold names the rest.
        assert out[0].location == "network:body:a_notify"
        assert "network:body:b_notify" in out[0].detail

    def test_correlate_annotates_a_body_secret_riding_a_header(self) -> None:
        # The VALUE_TYPES membership's payoff: a body value that also
        # rides a request header is a genuine cross-surface signal.
        finding = make_finding(
            finding_type="body_secret",
            value_preview=self.AKIA,
            location="network:body:notify_key",
            detail="Value matches known secret format",
        )
        records = [make_record({"x-notify-key": self.AKIA})]
        out = correlate_findings([finding], records)
        assert out[0].detail.endswith(" (value also observed in a captured x-notify-key request header)")


class TestMarkThirdPartyFindings:
    """The third_party flag is set from the finding's location domain."""

    TARGET = "https://example.com/scan"

    def mark(self, locations: list[str], target: str | None = None) -> list[Finding]:
        return mark_third_party_findings([make_finding(location=loc) for loc in locations], target or self.TARGET)

    def test_same_host_url_is_first_party(self) -> None:
        assert self.mark(["https://example.com/lib.js"])[0].third_party is False

    def test_case_insensitive_host_match(self) -> None:
        assert self.mark(["https://EXAMPLE.com/lib.js"])[0].third_party is False

    def test_other_host_url_is_third_party(self) -> None:
        assert self.mark(["https://cdn.example.org/lib.js"])[0].third_party is True

    def test_subdomain_counts_as_third_party(self) -> None:
        assert self.mark(["https://cdn.example.com/lib.js"])[0].third_party is True

    def test_target_port_does_not_change_host_comparison(self) -> None:
        assert self.mark(["https://example.com/x"], "https://example.com:8443/")[0].third_party is False

    def test_cross_origin_frame_suffix_is_third_party(self) -> None:
        assert self.mark(["localStorage:token@https://cdn.example"])[0].third_party is True

    def test_same_origin_frame_suffix_is_first_party(self) -> None:
        assert self.mark(["localStorage:token@https://example.com"])[0].third_party is False

    def test_beacon_to_other_host_is_third_party(self) -> None:
        assert self.mark(["beacon:https://cdn.example.org/x"])[0].third_party is True

    def test_beacon_to_target_host_is_first_party(self) -> None:
        assert self.mark(["beacon:https://example.com/x"])[0].third_party is False

    def test_beacon_check_runs_before_frame_suffix(self) -> None:
        # The endpoint host is the escape destination even when a foreign
        # frame fired the beacon: the @<origin> suffix must not win.
        assert self.mark(["beacon:https://example.com/x@https://cdn.example"])[0].third_party is False

    def test_escape_locations_stay_first_party(self) -> None:
        for loc in ("broadcast:sync", "storage-event:listener", "postmessage:*"):
            assert self.mark([loc])[0].third_party is False

    def test_non_url_locations_stay_first_party(self) -> None:
        locations = [
            "window.config.apiKey",
            "cookie:session",
            "localStorage:token",
            "indexeddb:appdb/users/1",
            "sw:https://example.com/app/sw.js",
            "sw:controller",
            "push:endpoint",
            "network:authorization",
        ]
        assert all(not f.third_party for f in self.mark(locations))

    def test_unparseable_suffix_stays_first_party(self) -> None:
        assert self.mark(["localStorage:token@about:blank"])[0].third_party is False

    def test_input_findings_are_not_mutated(self) -> None:
        original = make_finding(location="https://cdn.example.org/lib.js")
        mark_third_party_findings([original], self.TARGET)
        assert original.third_party is False

    def test_unparseable_target_leaves_flags_false(self) -> None:
        assert self.mark(["https://cdn.example.org/lib.js"], "not-a-url")[0].third_party is False


class TestElevatePersistentStorageSecrets:
    """Persistence elevates storage_secret severity one step in the origin's
    quota-managed buckets; everything else passes through untouched."""

    MAIN = "http://127.0.0.1:8000"
    CDN = "http://cdn.example"

    def elevate(self, findings: list[Finding], persisted: set[str]) -> list[Finding]:
        return elevate_persistent_storage_secrets(findings, persisted, self.MAIN)

    def secret(self, **overrides: Any) -> Finding:
        return make_finding(finding_type="storage_secret", **overrides)

    def test_high_becomes_critical_with_a_note(self) -> None:
        out = self.elevate([self.secret(severity="high", location="localStorage:tok")], {self.MAIN})
        assert out[0].severity == "critical"
        assert out[0].detail.endswith("(persistent storage: survives eviction and browser restarts)")

    def test_medium_becomes_high_and_low_becomes_medium(self) -> None:
        out = self.elevate(
            [
                self.secret(severity="medium", location="indexeddb:db/store/key"),
                self.secret(severity="low", location="cache:cache/https://x/y"),
            ],
            {self.MAIN},
        )
        assert [f.severity for f in out] == ["high", "medium"]

    def test_info_becomes_low(self) -> None:
        out = self.elevate([self.secret(severity="info", location="opfs:file.txt")], {self.MAIN})
        assert out[0].severity == "low"

    def test_critical_stays_critical(self) -> None:
        out = self.elevate([self.secret(severity="critical", location="localStorage:tok")], {self.MAIN})
        assert out[0].severity == "critical"
        # No note appended: the severity could not rise further.
        assert out[0].detail == "Decoded JWT: expired (exp=1600000000)"

    def test_non_persisted_origin_is_unchanged(self) -> None:
        original = self.secret(severity="high", location="localStorage:tok")
        assert self.elevate([original], {"http://other.example"}) == [original]

    def test_empty_persisted_set_changes_nothing(self) -> None:
        original = self.secret(severity="high", location="localStorage:tok")
        assert self.elevate([original], set()) == [original]

    def test_cross_origin_suffix_uses_its_own_origin(self) -> None:
        finding = self.secret(severity="high", location="localStorage:tok@http://cdn.example")
        assert self.elevate([finding], {self.CDN})[0].severity == "critical"
        assert self.elevate([finding], {self.MAIN})[0].severity == "high"

    def test_unsuffixed_finding_belongs_to_the_main_origin(self) -> None:
        finding = self.secret(severity="high", location="localStorage:tok")
        assert self.elevate([finding], {self.MAIN})[0].severity == "critical"

    def test_outside_the_buckets_never_elevates(self) -> None:
        locations = ["cookie:session", "sw:https://x/sw.js", "push:endpoint", "network:authorization"]
        for loc in locations:
            finding = self.secret(severity="high", location=loc)
            assert self.elevate([finding], {self.MAIN}) == [finding], loc

    def test_non_storage_secret_types_never_elevate(self) -> None:
        finding = make_finding(finding_type="token_analysis", severity="high", location="localStorage:jwt")
        assert self.elevate([finding], {self.MAIN}) == [finding]

    def test_input_findings_are_not_mutated(self) -> None:
        original = self.secret(severity="high", location="localStorage:tok")
        self.elevate([original], {self.MAIN})
        assert original.severity == "high"
