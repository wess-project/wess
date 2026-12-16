"""Location grammar tests (``wess/core/locations.py``): the ``location``
string contract shared by every surface — host extraction, the
``@<origin>`` cross-origin suffix, third-party classification, and the
durable-bucket prefixes the persistence elevation reads."""

from __future__ import annotations

from wess.core.locations import (
    DURABLE_STORAGE_PREFIXES,
    finding_origin,
    host_of,
    is_durable_bucket,
    is_third_party,
    origin_of,
    with_origin,
)


class TestHostOf:
    def test_http_url_yields_lowercased_hostname(self) -> None:
        assert host_of("https://Example.COM:8443/x?y=1") == "example.com"

    def test_non_http_scheme_returns_none(self) -> None:
        assert host_of("ftp://files.example/pub") is None

    def test_missing_hostname_returns_none(self) -> None:
        assert host_of("https:///only-a-path") is None

    def test_unparseable_url_returns_none(self) -> None:
        # urlparse raises ValueError on an unmatched bracket; a location
        # that does not parse has no host, never a guessed one.
        assert host_of("http://[::1") is None


class TestOriginSuffix:
    def test_with_origin_appends_the_suffix(self) -> None:
        assert with_origin("localStorage:tok", "https://cdn.example") == "localStorage:tok@https://cdn.example"

    def test_finding_origin_reads_an_http_suffix(self) -> None:
        location = with_origin("localStorage:tok", "https://cdn.example")
        assert finding_origin(location, "https://main.example") == "https://cdn.example"

    def test_unsuffixed_finding_belongs_to_the_main_origin(self) -> None:
        assert finding_origin("localStorage:tok", "https://main.example") == "https://main.example"

    def test_non_origin_suffix_falls_back_to_the_main_origin(self) -> None:
        # "@notanorigin" is not http(s)-shaped: it is not a frame origin,
        # so the finding stays with the main origin.
        assert finding_origin("localStorage:tok@notanorigin", "https://main.example") == "https://main.example"


class TestOriginOf:
    def test_http_url_yields_scheme_and_netloc(self) -> None:
        assert origin_of("https://example.com/a/b?c=1") == "https://example.com"

    def test_opaque_url_passes_through(self) -> None:
        # about:blank / data: / file: frames carry no readable storage:
        # their URL is their origin label.
        assert origin_of("about:blank") == "about:blank"


class TestThirdParty:
    def test_foreign_url_is_third_party(self) -> None:
        assert is_third_party("https://cdn.example/app.js", "example.com") is True

    def test_same_site_url_is_first_party(self) -> None:
        assert is_third_party("https://example.com/app.js", "example.com") is False

    def test_beacon_endpoint_is_checked_before_the_suffix(self) -> None:
        # A beacon fired by a foreign frame still belongs to the endpoint.
        assert is_third_party("beacon:https://collect.example/t", "example.com") is True
        assert is_third_party("beacon:https://example.com/t", "example.com") is False

    def test_origin_suffix_marks_third_party(self) -> None:
        assert is_third_party("localStorage:tok@https://cdn.example", "example.com") is True

    def test_unparseable_host_is_not_third_party(self) -> None:
        # host_of None (unparseable URL) is first-party: an unknown host
        # is never evidence of a third party.
        assert is_third_party("https://[bad", "example.com") is False

    def test_shapeless_location_is_first_party(self) -> None:
        assert is_third_party("cookie:session", "example.com") is False


class TestDurableBuckets:
    def test_shipped_prefixes_are_pinned(self) -> None:
        # The elevation pass reads these prefixes: a silent change would
        # move findings in or out of the persistence contract.
        assert DURABLE_STORAGE_PREFIXES == ("localStorage:", "sessionStorage:", "indexeddb:", "cache:", "opfs:")

    def test_bucket_locations_are_durable(self) -> None:
        for prefix in DURABLE_STORAGE_PREFIXES:
            assert is_durable_bucket(f"{prefix}key") is True

    def test_non_bucket_locations_are_not_durable(self) -> None:
        assert is_durable_bucket("cookie:session") is False
        assert is_durable_bucket("sw:/scope") is False
