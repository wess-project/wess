"""Unit tests for the cross-surface post-processing (Phase 7 + Phase 8).

Covers value-hash dedup across storage surfaces (``dedup_findings``),
storage↔network header correlation (``correlate_findings``), JWT analysis of
captured request headers (``analyze_network_tokens``), request-URL query
parameter matching (``scan_url_query_params``), and the persistence severity
elevation (``elevate_persistent_storage_secrets``).
"""

from __future__ import annotations

import base64
import json
from typing import Any

from wess.config.defaults import engine_section_model
from wess.config.models import RiskMapping, SecretPatterns
from wess.core.network import NetworkRecord
from wess.core.scanner.postprocess import (
    analyze_network_tokens,
    correlate_findings,
    dedup_findings,
    elevate_persistent_storage_secrets,
    mark_third_party_findings,
    scan_url_query_params,
)
from wess.core.scanner.secret import Finding, SecretScanner
from wess.core.scanner.secret_match import SecretMatcher


def make_secrets(**overrides: Any) -> SecretPatterns:
    return engine_section_model("secrets", SecretPatterns, overrides=overrides)


def b64url(obj: Any) -> str:
    """Base64url without padding — the JWT segment encoding."""
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


NONE_TOKEN = b64url({"alg": "none", "typ": "JWT"}) + "." + b64url({"sub": "1234567890"}) + "."
EXPIRED_TOKEN = b64url({"alg": "HS256", "typ": "JWT"}) + "." + b64url({"sub": "123", "exp": 1600000000}) + ".c2ln"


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
    return Finding(**fields)


def make_record(request_headers: dict[str, str], url: str = "http://example.com/") -> NetworkRecord:
    return NetworkRecord(
        request_id="req-0001",
        method="GET",
        url=url,
        resource_type="document",
        request_headers=request_headers,
        response_status=200,
        response_headers={},
        response_header_list=[],
        response_body_preview="",
        timestamp_ms=0.0,
        initiator_type="parser",
    )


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

    def scan(self, urls: list[str], **overrides: Any) -> list[dict[str, Any]]:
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
        by_type: dict[str, list[dict[str, Any]]] = {}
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
        assert out[0]["value_preview"] == self.OPAQUE

    def test_blank_value_still_fires_the_key_tier(self) -> None:
        out = self.scan(["http://example.com/x?api_key="])
        assert len(out) == 1
        assert out[0]["finding_type"] == "url_secret"
        assert out[0]["severity"] == "medium"
        assert out[0]["value_preview"] == ""

    def test_duplicate_parameters_match_individually(self) -> None:
        out = self.scan(["http://example.com/x?api_key=" + self.AKIA + "&api_key=" + self.SK])
        values = {f["value_preview"] for f in out if f["severity"] == "high"}
        assert values == {self.AKIA, self.SK}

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
        raw = self.scan(
            ["http://a.example/track?api_key=" + self.AKIA, "http://b.example/collect?api_key=" + self.AKIA]
        )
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
