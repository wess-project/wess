"""Online CVE lookup tests (``wess/db/online.py``): the live-feed query side
of a default scan — CPE construction, per-feed request shapes, pagination,
the in-memory cache seeding, and the degradation guarantees (a feed that is
slow, down or rate-limited costs its rows, never the scan)."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable, Iterator
from typing import TYPE_CHECKING, Any, override

import httpx
import pytest
from builders import gh_advisory, nvd_page, nvd_vuln, osv_record
from helpers import ENGINE_CONFIG

from wess.db.online import _GITHUB_MAX_PAGES, _OSV_MAX_PAGES, OnlineCveLookup, PackageQuery, ProductQuery, _cpe_for_token

if TYPE_CHECKING:
    from conftest import MockHttp

NVD_BASE = ENGINE_CONFIG.cache.sync.nvd.base_url
GITHUB_BASE = ENGINE_CONFIG.cache.sync.github.base_url
OSV_API = ENGINE_CONFIG.cache.sync.osv.api_base_url
NVD_HOST = httpx.URL(NVD_BASE).host
GITHUB_HOST = httpx.URL(GITHUB_BASE).host
OSV_HOST = httpx.URL(OSV_API).host


def make_router(
    nvd: Any, github: Any = None, osv: Any = None, *, seen: list[httpx.Request] | None = None
) -> Callable[[httpx.Request], httpx.Response]:
    """Serve the *nvd* / *github* / *osv* payloads by feed host (empty feeds
    by default); *seen* collects every request the handler serves."""
    github_payload: Any = [] if github is None else github
    osv_payload: Any = {"vulns": []} if osv is None else osv

    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        host = httpx.URL(request.url).host
        if host == NVD_HOST:
            return httpx.Response(200, json=nvd)
        if host == GITHUB_HOST:
            return httpx.Response(200, json=github_payload)
        return httpx.Response(200, json=osv_payload)

    return handler


def make_lookup(client: httpx.AsyncClient, *, api_key: str = "", query_timeout: float = 30.0) -> OnlineCveLookup:
    """An ``OnlineCveLookup`` on the shipped feed settings (mirrors the orchestrator wiring)."""
    cache = ENGINE_CONFIG.cache
    return OnlineCveLookup(
        client,
        cache.sync,
        api_key=api_key,
        max_references=ENGINE_CONFIG.sync.max_feed_references,
        osv_details_cap=cache.sync.osv.details_cap,
        query_timeout=query_timeout,
    )


@pytest.fixture
def online_logs() -> Iterator[list[str]]:
    """Capture ``wess.db.online`` log records (same reasoning as conftest's ``sync_logs``)."""
    records: list[str] = []

    class _Collector(logging.Handler):
        @override
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    logger = logging.getLogger("wess.db.online")
    handler = _Collector()
    logger.addHandler(handler)
    try:
        yield records
    finally:
        logger.removeHandler(handler)


class TestCpeForToken:
    """Token → NVD ``virtualMatchString`` CPE: the curated pair, the
    vendor/product word split, and the vendor-flagship rule."""

    def test_curated_token_uses_the_pair(self) -> None:
        assert _cpe_for_token("Jetty") == "cpe:2.3:a:eclipse:jetty"
        assert _cpe_for_token("Apache") == "cpe:2.3:a:apache:http_server"
        assert _cpe_for_token("nginx") == "cpe:2.3:a:f5:nginx_open_source"

    def test_case_and_surrounding_space_ignored(self) -> None:
        assert _cpe_for_token("  Jetty ") == _cpe_for_token("jetty")

    def test_single_word_is_its_own_flagship(self) -> None:
        assert _cpe_for_token("Jenkins") == "cpe:2.3:a:jenkins:jenkins"
        assert _cpe_for_token("PHP") == "cpe:2.3:a:php:php"

    def test_spaced_token_splits_vendor_and_product(self) -> None:
        assert _cpe_for_token("Adobe ColdFusion") == "cpe:2.3:a:adobe:coldfusion"
        assert _cpe_for_token("IBM WebSphere Application Server") == "cpe:2.3:a:ibm:websphere_application_server"

    def test_empty_token_returns_none(self) -> None:
        assert _cpe_for_token("") is None
        assert _cpe_for_token("   ") is None


class TestNvdQuery:
    async def test_request_shape_and_seeded_cache(self, mock_http: MockHttp) -> None:
        page = nvd_page([nvd_vuln("CVE-2024-0001", "eclipse", "jetty", "9.4.9", 9.8, "RCE")], total=1)
        requests: list[httpx.Request] = []
        lookup = make_lookup(mock_http(make_router(page, seen=requests)))
        await lookup.add_products([ProductQuery("Jetty", "9.4.9")])

        # All three product feeds are queried — one request each for the
        # single distinct token.
        assert len(requests) == 3
        request = next(r for r in requests if httpx.URL(r.url).host == NVD_HOST)
        assert request.method == "GET"
        assert str(request.url).startswith(NVD_BASE)
        assert request.url.params["virtualMatchString"] == "cpe:2.3:a:eclipse:jetty"
        assert request.url.params["resultsPerPage"] == str(ENGINE_CONFIG.cache.sync.nvd.page_size)
        assert "apiKey" not in request.headers

        # The seeded in-memory cache resolves and range-checks exactly
        # like the synced file cache: curated pair → product string,
        # in-range hit, out-of-range miss.
        cache = lookup.cache
        assert cache.resolve_candidates("Jetty") == ["eclipse jetty"]
        assert len(cache.lookup_cves("eclipse jetty", "9.4.9")) == 1
        assert cache.lookup_cves("eclipse jetty", "10.0.0") == []

    async def test_api_key_sent_as_header(self, mock_http: MockHttp) -> None:
        requests: list[httpx.Request] = []
        lookup = make_lookup(mock_http(make_router(nvd_page([], total=0), seen=requests)), api_key="KEY-123")
        await lookup.add_products([ProductQuery("Jetty", "9.4.9")])
        request = next(r for r in requests if httpx.URL(r.url).host == NVD_HOST)
        assert request.headers["apiKey"] == "KEY-123"

    async def test_distinct_tokens_query_once_each(self, mock_http: MockHttp) -> None:
        """The CPE carries no version: two versions of one product (and a
        case variant) cost a single NVD request; a second product adds one.
        (GitHub and OSV query per distinct token / (token, version) pair —
        their shapes are asserted in :class:`TestProductFeeds`.)"""
        requests: list[httpx.Request] = []
        lookup = make_lookup(mock_http(make_router(nvd_page([], total=0), seen=requests)))
        await lookup.add_products(
            [ProductQuery("Jetty", "9.4.9"), ProductQuery("jetty", "12.0.9"), ProductQuery("Apache", "2.4.49")]
        )
        nvd_requests = [r for r in requests if httpx.URL(r.url).host == NVD_HOST]
        assert sorted(r.url.params["virtualMatchString"] for r in nvd_requests) == [
            "cpe:2.3:a:apache:http_server",
            "cpe:2.3:a:eclipse:jetty",
        ]

    async def test_truncated_page_warns(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        page = nvd_page([nvd_vuln("CVE-2024-0001", "eclipse", "jetty", "9.4.9")], total=5000)
        lookup = make_lookup(mock_http(make_router(page)))
        await lookup.add_products([ProductQuery("Jetty", "9.4.9")])
        assert any("single-page query cap" in message for message in online_logs)
        assert len(lookup.cache.lookup_product("eclipse jetty")) == 1

    async def test_non_object_body_warns_and_yields_nothing(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        lookup = make_lookup(mock_http(make_router([])))
        await lookup.add_products([ProductQuery("Jetty", "9.4.9")])
        assert any("non-object JSON" in message for message in online_logs)
        assert lookup.cache.lookup_product("eclipse jetty") == []


class TestProductFeeds:
    """Server products query all three feeds: the NVD CPE lookup, an
    unversioned GitHub ``affects`` query, and the OSV cross-ecosystem
    name+version query — the latter two filtered client-side to the
    token's own registry package (distro advisories key on package
    versions no header carries)."""

    async def test_github_product_query_shape_and_seed(self, mock_http: MockHttp) -> None:
        adv = gh_advisory("CVE-2020-11022", "Django", ecosystem="pip", range_str="< 4.2")
        requests: list[httpx.Request] = []
        lookup = make_lookup(mock_http(make_router(nvd_page([], total=0), github=[adv], seen=requests)))
        await lookup.add_products([ProductQuery("django", "4.1.1")])

        request = next(r for r in requests if httpx.URL(r.url).host == GITHUB_HOST)
        assert request.method == "GET"
        assert request.url.params["affects"] == "django"
        assert "ecosystem" not in request.url.params  # product tokens span every ecosystem

        cache = lookup.cache
        # The pip → PyPI vocabulary normalisation the sync mappers use,
        # and the row is reachable from the header token.
        assert cache.resolve_candidates("django") == ["PyPI/Django"]
        assert len(cache.lookup_cves("PyPI/Django", "4.1.1")) == 1
        assert cache.lookup_cves("PyPI/Django", "4.2.0") == []

    async def test_osv_cross_query_shape_and_registry_filter(self, mock_http: MockHttp) -> None:
        rec = osv_record(
            "OSV-2024-0001",
            aliases=["CVE-2024-0001"],
            ecosystem="PyPI",
            name="django",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.2"}]}],
        )
        distro = osv_record(
            "OSV-2024-0002",
            aliases=["CVE-2024-0002"],
            ecosystem="AlmaLinux:8",
            name="django",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:4.2-1.module"}]}],
        )
        requests: list[httpx.Request] = []
        lookup = make_lookup(mock_http(make_router(nvd_page([], total=0), osv={"vulns": [rec, distro]}, seen=requests)))
        await lookup.add_products([ProductQuery("django", "4.1.1")])

        request = next(r for r in requests if httpx.URL(r.url).host == OSV_HOST)
        assert request.method == "POST"
        assert str(request.url) == f"{OSV_API}/v1/query"
        # The cross-ecosystem query carries the name but no ecosystem.
        assert json.loads(request.content) == {"package": {"name": "django"}, "version": "4.1.1"}

        cache = lookup.cache
        # The registry row seeds and resolves; the distro row is dropped
        # client-side before it ever reaches the cache.
        assert cache.resolve_candidates("django") == ["PyPI/django"]
        assert len(cache.lookup_cves("PyPI/django", "4.1.1")) == 1
        assert cache.lookup_product("AlmaLinux:8/django") == []

    async def test_osv_cross_query_drops_other_packages_entries(self, mock_http: MockHttp) -> None:
        rec = osv_record("OSV-1", aliases=["CVE-2024-0003"], ecosystem="PyPI", name="django")
        rec["affected"].append(
            {
                "package": {"name": "django-rest-framework", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.14.0"}]}],
            }
        )
        lookup = make_lookup(mock_http(make_router(nvd_page([], total=0), osv={"vulns": [rec]})))
        await lookup.add_products([ProductQuery("django", "4.1.1")])

        cache = lookup.cache
        # The record's second affected entry is another package — unreachable
        # from the ``django`` token, so it never seeds.
        assert [row.cve_id for row in cache.lookup_product("PyPI/django")] == ["CVE-2024-0003"]
        assert cache.lookup_product("PyPI/django-rest-framework") == []

    async def test_osv_cross_query_rejection_degrades_to_no_rows(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        router = make_router(nvd_page([], total=0))

        def handler(request: httpx.Request) -> httpx.Response:
            if httpx.URL(request.url).host == OSV_HOST:
                return httpx.Response(400, json={"code": 3, "message": "invalid query"})
            return router(request)

        lookup = make_lookup(mock_http(handler))
        await lookup.add_products([ProductQuery("django", "4.1.1")])

        # The unscoped query form is not documented to work; a rejection
        # costs that query's rows with a warning, never the scan.
        assert lookup.cache.count_cves() == 0
        assert any("query failed" in message for message in online_logs)

    async def test_product_without_version_skips_the_osv_query(self, mock_http: MockHttp) -> None:
        requests: list[httpx.Request] = []
        lookup = make_lookup(mock_http(make_router(nvd_page([], total=0), seen=requests)))
        await lookup.add_products([ProductQuery("django", "")])

        # The OSV query needs a version (the API rejects the shape
        # without one); the other two feeds still run.
        hosts = {httpx.URL(r.url).host for r in requests}
        assert OSV_HOST not in hosts
        assert {NVD_HOST, GITHUB_HOST} <= hosts

    async def test_same_cve_from_github_and_osv_merges_for_products(self, mock_http: MockHttp) -> None:
        """Both product feeds key the advisory by ``PyPI/django``; the
        seeded cache's upsert merge accumulates the sources."""
        rec = osv_record(
            "OSV-1",
            aliases=["CVE-2020-11023"],
            ecosystem="PyPI",
            name="django",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.5.0"}]}],
        )
        adv = gh_advisory("CVE-2020-11023", "django", ecosystem="pip", range_str="< 3.5.0", severity="medium")
        lookup = make_lookup(mock_http(make_router(nvd_page([], total=0), github=[adv], osv={"vulns": [rec]})))
        await lookup.add_products([ProductQuery("django", "3.4.0")])

        rows = lookup.cache.lookup_product("PyPI/django")
        assert len(rows) == 1
        assert rows[0].cve_id == "CVE-2020-11023"
        assert rows[0].source == "github-advisory+osv"


class TestOsvQuery:
    async def test_request_shape_and_seeded_cache(self, mock_http: MockHttp) -> None:
        rec = osv_record(
            "OSV-2024-0001",
            aliases=["CVE-2019-11358"],
            ecosystem="npm",
            name="jquery",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.4.0"}]}],
        )
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if "osv" in str(request.url):
                return httpx.Response(200, json={"vulns": [rec]})
            return httpx.Response(200, json=[])  # GitHub: no advisories

        lookup = make_lookup(mock_http(handler))
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])

        # Both package feeds are queried; the OSV one carries the record.
        assert len(requests) == 2
        request = next(r for r in requests if "osv" in str(r.url))
        assert request.method == "POST"
        assert str(request.url) == f"{OSV_API}/v1/query"
        assert json.loads(request.content) == {
            "package": {"name": "jquery", "ecosystem": "npm"},
            "version": "3.3.1",
        }

        cache = lookup.cache
        assert len(cache.lookup_cves("npm/jquery", "3.3.1")) == 1
        assert cache.lookup_cves("npm/jquery", "3.3.1")[0].cve_id == "CVE-2019-11358"
        assert cache.lookup_cves("npm/jquery", "3.4.0") == []

    async def test_pagination_follows_next_page_token(self, mock_http: MockHttp) -> None:
        rec_a = osv_record("OSV-A", aliases=["CVE-2024-0001"], ecosystem="npm", name="jquery")
        rec_b = osv_record("OSV-B", aliases=["CVE-2024-0002"], ecosystem="npm", name="jquery")
        responses = [
            # B105 flags the pagination token as a credential: it is an OSV page cursor fixture.
            httpx.Response(200, json={"vulns": [rec_a], "next_page_token": "tok-2"}),  # nosec B105
            httpx.Response(200, json={"vulns": [rec_b]}),
        ]
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if "osv" in str(request.url):
                return responses.pop(0)
            return httpx.Response(200, json=[])  # GitHub: no advisories

        lookup = make_lookup(mock_http(handler))
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])

        osv_requests = [r for r in requests if "osv" in str(r.url)]
        assert len(osv_requests) == 2
        second = json.loads(osv_requests[1].content)
        assert second["page_token"] == "tok-2"
        assert second["package"] == {"name": "jquery", "ecosystem": "npm"}
        assert len(lookup.cache.lookup_product("npm/jquery")) == 2

    async def test_non_object_body_warns_and_yields_nothing(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        lookup = make_lookup(mock_http(lambda _request: httpx.Response(200, json=[])))
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])
        assert any("non-object JSON" in message for message in online_logs)
        assert lookup.cache.lookup_product("npm/jquery") == []


class TestGithubQuery:
    async def test_request_shape_and_seeded_cache(self, mock_http: MockHttp) -> None:
        adv = gh_advisory("CVE-2020-11022", "jquery", ecosystem="npm", range_str="< 3.5.0", ghsa_id="GHSA-jpcq-cgw6-v4j6")
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if "github" in str(request.url):
                return httpx.Response(200, json=[adv])
            return httpx.Response(200, json={"vulns": []})  # OSV: no records

        lookup = make_lookup(mock_http(handler))
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])

        # Both package feeds are queried; the GitHub one carries the advisory.
        assert len(requests) == 2
        request = next(r for r in requests if "github" in str(r.url))
        assert request.method == "GET"
        assert str(request.url).startswith(GITHUB_BASE)
        assert request.url.params["affects"] == "jquery"
        assert request.url.params["ecosystem"] == "npm"
        assert request.url.params["per_page"] == str(ENGINE_CONFIG.cache.sync.github.page_size)

        cache = lookup.cache
        assert len(cache.lookup_cves("npm/jquery", "3.3.1")) == 1
        assert cache.lookup_cves("npm/jquery", "3.3.1")[0].cve_id == "CVE-2020-11022"
        assert cache.lookup_cves("npm/jquery", "3.5.0") == []

    async def test_link_header_pagination(self, mock_http: MockHttp) -> None:
        adv_a = gh_advisory("CVE-2024-0001", "jquery", ecosystem="npm", ghsa_id="GHSA-aaaa-bbbb-cccc")
        adv_b = gh_advisory("CVE-2024-0002", "jquery", ecosystem="npm", ghsa_id="GHSA-dddd-eeee-ffff")
        next_url = "https://api.github.com/advisories?affects=jquery&page=2"
        responses = [
            httpx.Response(200, json=[adv_a], headers={"Link": f'<{next_url}>; rel="next"'}),
            httpx.Response(200, json=[adv_b]),
        ]
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if "github" in str(request.url):
                return responses.pop(0)
            return httpx.Response(200, json={"vulns": []})  # OSV: no records

        lookup = make_lookup(mock_http(handler))
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])

        gh_requests = [r for r in requests if "github" in str(r.url)]
        assert len(gh_requests) == 2
        assert gh_requests[1].url == httpx.URL(next_url)
        assert len(lookup.cache.lookup_product("npm/jquery")) == 2

    async def test_non_list_body_warns_and_yields_nothing(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        lookup = make_lookup(mock_http(lambda _request: httpx.Response(200, json={})))
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])
        assert any("non-list JSON" in message for message in online_logs)
        assert lookup.cache.lookup_product("npm/jquery") == []


class TestCrossFeedMerge:
    async def test_same_advisory_from_github_and_osv_merges_into_one_row(self, mock_http: MockHttp) -> None:
        """Both feeds key the advisory by ``npm/jquery``; the seeded cache's
        upsert merge (the file cache's own) accumulates the sources instead
        of duplicating the finding."""
        rec = osv_record(
            "OSV-1",
            aliases=["CVE-2020-11023"],
            ecosystem="npm",
            name="jquery",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.5.0"}]}],
        )
        adv = gh_advisory("CVE-2020-11023", "jquery", ecosystem="npm", range_str="< 3.5.0", severity="medium")

        def handler(request: httpx.Request) -> httpx.Response:
            if "osv" in str(request.url):
                return httpx.Response(200, json={"vulns": [rec]})
            return httpx.Response(200, json=[adv])

        lookup = make_lookup(mock_http(handler))
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])

        rows = lookup.cache.lookup_product("npm/jquery")
        assert len(rows) == 1
        assert rows[0].cve_id == "CVE-2020-11023"
        assert rows[0].source == "github-advisory+osv"


class TestDegradation:
    async def test_connection_error_degrades_to_no_rows(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused")

        lookup = make_lookup(mock_http(handler))
        await lookup.add_products([ProductQuery("Jetty", "9.4.9")])
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])

        assert lookup.cache.lookup_product("eclipse jetty") == []
        assert lookup.cache.lookup_product("npm/jquery") == []
        # 3 product-feed queries (NVD + GitHub + OSV) + 2 package-feed
        # queries (OSV + GitHub), all refused.
        assert sum("query failed" in message for message in online_logs) == 5

    async def test_timeout_degrades_to_no_rows(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        async def slow_handler(_request: httpx.Request) -> httpx.Response:
            await asyncio.sleep(5)
            return httpx.Response(200, json={"vulns": []})

        lookup = make_lookup(mock_http(slow_handler), query_timeout=0.05)
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])

        assert lookup.cache.lookup_product("npm/jquery") == []
        assert sum("timed out" in message for message in online_logs) == 2  # OSV + GitHub

    async def test_server_error_after_retries_degrades_to_no_rows(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(500)

        lookup = make_lookup(mock_http(handler))
        await lookup.add_products([ProductQuery("Jetty", "9.4.9")])

        assert lookup.cache.lookup_product("eclipse jetty") == []
        assert any("query failed" in message for message in online_logs)


class TestCacheIsolation:
    async def test_each_lookup_gets_its_own_in_memory_cache(self, mock_http: MockHttp) -> None:
        page = nvd_page([nvd_vuln("CVE-2024-0001", "eclipse", "jetty", "9.4.9")], total=1)
        client = mock_http(lambda _request: httpx.Response(200, json=page))

        first = make_lookup(client)
        second = make_lookup(client)
        await first.add_products([ProductQuery("Jetty", "9.4.9")])

        assert len(first.cache.lookup_product("eclipse jetty")) == 1
        assert second.cache.lookup_product("eclipse jetty") == []


class TestMalformedFeedEntries:
    """Per-entry guards in all three feed queries: a non-dict entry costs
    nothing silently, an entry that raises inside its mapper costs one row
    and a warning — the rest of the page still seeds the cache."""

    async def test_nvd_malformed_entries_cost_one_record(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        vulns: list[Any] = [
            nvd_vuln("CVE-2024-0001", "eclipse", "jetty", "9.4.9"),
            42,  # non-dict: skipped without a word
            {"cve": {"id": "CVE-2024-0002", "descriptions": None, "configurations": ["not-a-dict"]}},
        ]
        page = nvd_page(vulns, total=3)
        lookup = make_lookup(mock_http(lambda _request: httpx.Response(200, json=page)))
        await lookup.add_products([ProductQuery("Jetty", "9.4.9")])
        assert any("skipping malformed NVD entry" in message for message in online_logs)
        assert [row.cve_id for row in lookup.cache.lookup_product("eclipse jetty")] == ["CVE-2024-0001"]

    async def test_github_malformed_entries_cost_one_record(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        advisories: list[Any] = [
            gh_advisory("CVE-2024-0001", "jquery", ecosystem="npm", ghsa_id="GHSA-aaaa-bbbb-cccc"),
            {"cve_id": "CVE-2024-0002", "ghsa_id": "GHSA-2222-2222-2222", "vulnerabilities": "not-a-list"},
            "not-a-dict",
        ]

        def handler(request: httpx.Request) -> httpx.Response:
            if "github" in str(request.url):
                return httpx.Response(200, json=advisories)
            return httpx.Response(200, json={"vulns": []})

        lookup = make_lookup(mock_http(handler))
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])
        assert any("skipping malformed GitHub advisory" in message for message in online_logs)
        assert [row.cve_id for row in lookup.cache.lookup_product("npm/jquery")] == ["CVE-2024-0001"]

    async def test_osv_malformed_entries_cost_one_record(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        records: list[Any] = [
            osv_record("OSV-A", aliases=["CVE-2024-0001"], ecosystem="npm", name="jquery"),
            42,  # non-dict: skipped without a word
            {"id": "OSV-BAD", "affected": 42},  # non-iterable field: the mapper raises
        ]

        def handler(request: httpx.Request) -> httpx.Response:
            if "/v1/query" in str(request.url):
                return httpx.Response(200, json={"vulns": records})
            return httpx.Response(200, json=[])

        lookup = make_lookup(mock_http(handler))
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])
        assert any("skipping malformed OSV record" in message for message in online_logs)
        assert [row.cve_id for row in lookup.cache.lookup_product("npm/jquery")] == ["CVE-2024-0001"]


class TestPaginationCaps:
    """The hard page caps: a feed that always offers a next page is cut off
    at the cap with a warning, never looped forever."""

    async def test_github_pagination_stops_at_the_cap(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        next_url = "https://api.github.com/advisories?affects=jquery&page=2"
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            if "github" in str(request.url):
                calls["n"] += 1
                return httpx.Response(200, json=[], headers={"Link": f'<{next_url}>; rel="next"'})
            return httpx.Response(200, json={"vulns": []})

        lookup = make_lookup(mock_http(handler))
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])
        assert calls["n"] == _GITHUB_MAX_PAGES
        assert any("GitHub Advisory pagination hit the" in message for message in online_logs)

    async def test_osv_pagination_stops_at_the_cap(self, mock_http: MockHttp, online_logs: list[str]) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            if "/v1/query" in str(request.url):
                calls["n"] += 1
                return httpx.Response(200, json={"vulns": [], "next_page_token": "tok"})  # nosec B105
            return httpx.Response(200, json=[])

        lookup = make_lookup(mock_http(handler))
        await lookup.add_packages([PackageQuery("jquery", "3.3.1")])
        assert calls["n"] == _OSV_MAX_PAGES
        assert any("OSV pagination hit the" in message for message in online_logs)
