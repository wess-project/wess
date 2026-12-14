"""Unit tests for the CVE sync layer's remaining surface (wess/db/sync/):
the combined ``all`` source, parallel fan-out, ``cache.sync`` wiring, and the
pure parsing helpers.

All network access is mocked via the ``mock_http`` fixture (``httpx.MockTransport``
under the hood) — no real HTTP calls.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from typing import TYPE_CHECKING, Any, override

import httpx
import pytest
from builders import gh_advisory, nvd_page, nvd_vuln, osv_record, osv_zip
from helpers import ENGINE_CONFIG, feed_settings, make_sync

from wess.config.defaults import load_engine_default_data
from wess.config.loading import load_engine_config
from wess.db.models import CveDatabase, CveRow
from wess.db.sync import CveSync
from wess.db.sync.parsing import _severity_to_score, parse_link_next

if TYPE_CHECKING:
    from conftest import MockHttp


# ---------------------------------------------------------------------------
# Combined "all" source
# ---------------------------------------------------------------------------


class TestAllSource:
    async def test_all_combines_results(self, db: CveDatabase, mock_http: MockHttp) -> None:
        nvd_body = nvd_page(
            [nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")],
            total=1,
        )
        gh_body = [gh_advisory("CVE-2024-0002", "express", "npm", "*")]
        osv_rec = osv_record("PYSEC-2024-0003", aliases=["CVE-2024-0003"])

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=nvd_body)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=osv_zip(osv_rec))
            return httpx.Response(200, json=gh_body)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is None
        assert result.fetched == 3
        assert result.inserted == 3
        assert db.count_cves() == 3

    async def test_all_resumes_github_from_stored_cursor(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """With a stored GitHub cursor, ``sync("all")`` continues GitHub from
        the cursor while NVD runs its normal pass."""
        nvd_body = nvd_page(
            [nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")],
            total=1,
        )
        url2 = "https://api.github.com/advisories?per_page=100&page=2"
        db.set_resume_point("github-advisory", None, url2)

        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=nvd_body)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=osv_zip())
            seen.append(url)
            return httpx.Response(200, json=[gh_advisory("CVE-2024-0002", "express", "npm", "*")])

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is None
        assert result.fetched == 2
        assert seen == [url2]  # GitHub starts from the cursor, not page 1
        assert db.count_cves() == 2
        assert db.get_resume_point("github-advisory") is None  # cleared on completion

    async def test_all_dual_source_same_cve(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """The same CVE id reported by both feeds with the same product merges
        into one dual-source row."""
        nvd_body = nvd_page(
            [nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")],
            total=1,
        )
        # GitHub reports the same product (apache/http-server) for the same CVE.
        gh_body = [
            {
                "cve_id": "CVE-2024-0001",
                "ghsa_id": "GHSA-aaaa-bbbb-cccc",
                "severity": "high",
                "summary": "Test",
                "cvss_severities": {"cvss_v3": {"score": 7.5}},
                "vulnerabilities": [
                    {
                        "package": {"ecosystem": "", "name": "apache http-server"},
                        "vulnerable_version_range": "2.4.49",
                    }
                ],
            }
        ]

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=nvd_body)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=osv_zip())
            return httpx.Response(200, json=gh_body)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is None
        assert db.count_cves() == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        assert rows[0].source == "nvd+github-advisory"
        assert rows[0].ghsa_id == "GHSA-aaaa-bbbb-cccc"
        assert rows[0].nvd_url() == "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"
        assert rows[0].github_advisory_url() == "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"

    async def test_github_and_osv_same_package_merge(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """The same package-CVE from GitHub (``pip`` token) and OSV (``PyPI``
        canonical name) collides on the normalized product key and merges into
        one dual-source row — the ecosystem map keeps the two feeds' package
        vocabularies from splitting the cache."""
        nvd_body = nvd_page([], total=0)
        gh_body = [gh_advisory("CVE-2024-0001", "requests", "pip", ">= 2.27.0, < 2.28.0")]
        osv_rec = osv_record("PYSEC-2024-0001", aliases=["CVE-2024-0001"], ecosystem="PyPI", name="requests")

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=nvd_body)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=osv_zip(osv_rec))
            return httpx.Response(200, json=gh_body)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is None
        assert db.count_cves() == 1  # one merged row, not two
        rows = db.lookup_cves("PyPI/requests", "2.27.5")
        assert len(rows) == 1
        assert rows[0].source == "github-advisory+osv"
        assert rows[0].product == "PyPI/requests"
        assert rows[0].ghsa_id == "GHSA-xxxx-xxxx-xxxx"  # kept from the GitHub feed


class _BarrierTransport(httpx.AsyncBaseTransport):
    """Gate every source's first request until all sources have started.

    Sequential source execution can never open the gate; only true
    concurrency lets all three feeds reach their first page together.  A
    regression to sequential execution fails through the gate timeout
    instead of hanging the suite.
    """

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response], expected: int) -> None:
        self._handler = handler
        self._expected = expected
        self._arrived: set[str] = set()
        self._gate = asyncio.Event()

    @staticmethod
    def _source_of(url: str) -> str:
        if "nvd.nist.gov" in url:
            return "nvd"
        if "osv-vulnerabilities" in url:
            return "osv"
        return "github-advisory"

    @override
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self._arrived.add(self._source_of(str(request.url)))
        if len(self._arrived) >= self._expected:
            self._gate.set()
        await asyncio.wait_for(self._gate.wait(), timeout=5.0)
        return self._handler(request)


class TestParallelSources:
    """``sync("all")`` fans the feeds out concurrently and aggregates in feed order."""

    async def test_sources_run_concurrently(self, db: CveDatabase) -> None:
        """The barrier opens only once all three feeds have a request in
        flight — sequential execution can never reach that state."""
        nvd_body = nvd_page([nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=1)
        gh_body = [gh_advisory("CVE-2024-0002", "express", "npm", "*")]
        osv_rec = osv_record("PYSEC-2024-0003", aliases=["CVE-2024-0003"])

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=nvd_body)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=osv_zip(osv_rec))
            return httpx.Response(200, json=gh_body)

        client = httpx.AsyncClient(transport=_BarrierTransport(handler, expected=3))
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is None
        assert result.fetched == 3
        assert db.count_cves() == 3

    async def test_error_precedence_follows_feed_order(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """NVD and GitHub Advisory both fail; the reported error is NVD's
        (feed order, not completion order) and the healthy OSV feed still
        contributes its data."""

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(500, text="boom")
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=osv_zip(osv_record("PYSEC-2024-0003")))
            return httpx.Response(403, text="forbidden")

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is not None
        assert result.error.startswith("NVD sync failed")
        assert result.fetched == 1  # only the OSV record landed
        assert db.count_cves() == 1

    async def test_unexpected_error_is_contained_per_source(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """A non-HTTP failure (undecodable JSON body) in one feed is contained:
        the crash becomes that feed's error and the other feeds still finish."""

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, text="not json")
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=osv_zip())
            return httpx.Response(200, json=[gh_advisory("CVE-2024-0002", "express", "npm", "*")])

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is not None
        assert result.error.startswith("nvd sync crashed")
        assert result.fetched == 1  # GitHub landed; the OSV dump is empty
        assert db.count_cves() == 1


# ---------------------------------------------------------------------------
# Feed settings (cache.sync in the engine config) wiring
# ---------------------------------------------------------------------------


class TestFeedSettings:
    """Every ``cache.sync`` knob must change what the sync actually does."""

    async def test_nvd_page_size_sets_the_request_window(self, db: CveDatabase, mock_http: MockHttp) -> None:
        windows: list[tuple[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            q = httpx.QueryParams(request.url.query)
            windows.append((q["startIndex"], q["resultsPerPage"]))
            start = int(q["startIndex"])
            vulns = [nvd_vuln(f"CVE-2024-{start + i:04d}", "apache", "http-server", "2.4.49") for i in range(min(2, 5 - start))]
            return httpx.Response(200, json=nvd_page(vulns, total=5))

        client = mock_http(handler)
        sync = make_sync(db, client, feed=feed_settings({"nvd": {"page_size": 2}}))
        result = await sync.sync("nvd")

        assert result.error is None
        # The window steps by the configured size, not by the shipped default.
        assert windows == [("0", "2"), ("2", "2"), ("4", "2")]
        assert result.fetched == 5

    async def test_nvd_base_url_override_is_requested(self, db: CveDatabase, mock_http: MockHttp) -> None:
        urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            urls.append(str(request.url).split("?")[0])
            return httpx.Response(200, json=nvd_page([], total=0))

        client = mock_http(handler)
        feed = feed_settings(
            {"nvd": {"base_url": "https://nvd.internal.example.test/rest/json/cves/2.0"}},
        )
        sync = make_sync(db, client, feed=feed)
        result = await sync.sync("nvd")

        assert result.error is None
        assert urls == ["https://nvd.internal.example.test/rest/json/cves/2.0"]

    async def test_github_seed_url_uses_configured_endpoint_and_page_size(self, db: CveDatabase, mock_http: MockHttp) -> None:
        urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            urls.append(str(request.url))
            return httpx.Response(200, json=[])

        client = mock_http(handler)
        feed = feed_settings(
            {"github": {"base_url": "https://gh.example.test/advisories", "page_size": 25}},
        )
        sync = make_sync(db, client, feed=feed)
        result = await sync.sync("github-advisory")

        assert result.error is None
        assert urls == ["https://gh.example.test/advisories?per_page=25"]

    async def test_inter_page_delay_between_nvd_pages_is_configured(
        self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch, mock_http: MockHttp
    ) -> None:
        slept: list[float] = []

        async def record(seconds: float) -> None:
            slept.append(seconds)

        monkeypatch.setattr("wess.db.sync.base._sleep", record)

        def handler(request: httpx.Request) -> httpx.Response:
            q = httpx.QueryParams(request.url.query)
            start = int(q["startIndex"])
            vulns = [nvd_vuln(f"CVE-2024-{start + i:04d}", "apache", "http-server", "2.4.49") for i in range(min(2, 5 - start))]
            return httpx.Response(200, json=nvd_page(vulns, total=5))

        client = mock_http(handler)
        feed = feed_settings({"nvd": {"page_size": 2, "sleep_no_key_seconds": 4.25}})
        sync = make_sync(db, client, feed=feed)
        result = await sync.sync("nvd")

        assert result.error is None
        assert result.pages == 3
        # One pause between each of the three pages, at the configured length.
        assert slept == [4.25, 4.25]

    async def test_api_key_selects_the_configured_fast_delay(
        self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch, mock_http: MockHttp
    ) -> None:
        slept: list[float] = []

        async def record(seconds: float) -> None:
            slept.append(seconds)

        monkeypatch.setattr("wess.db.sync.base._sleep", record)

        def handler(request: httpx.Request) -> httpx.Response:
            q = httpx.QueryParams(request.url.query)
            start = int(q["startIndex"])
            vulns = [nvd_vuln(f"CVE-2024-{start + i:04d}", "apache", "http-server", "2.4.49") for i in range(min(2, 5 - start))]
            return httpx.Response(200, json=nvd_page(vulns, total=5))

        client = mock_http(handler)
        feed = feed_settings(
            {"nvd": {"page_size": 2, "sleep_no_key_seconds": 4.25, "sleep_with_key_seconds": 0.2}},
        )
        sync = make_sync(db, client, api_key="test-key", feed=feed)
        result = await sync.sync("nvd")

        assert result.error is None
        assert slept == [0.2, 0.2]

    async def test_github_inter_page_delay_is_configured(
        self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch, mock_http: MockHttp
    ) -> None:
        slept: list[float] = []

        async def record(seconds: float) -> None:
            slept.append(seconds)

        monkeypatch.setattr("wess.db.sync.base._sleep", record)

        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(
                    200,
                    json=[gh_advisory("CVE-2024-0001", "express", "npm", "*")],
                    headers={"Link": '<https://gh.example.test/advisories?per_page=25&page=2>; rel="next"'},
                )
            return httpx.Response(200, json=[gh_advisory("CVE-2024-0002", "lodash", "npm", "*")])

        client = mock_http(handler)
        feed = feed_settings(
            {"github": {"base_url": "https://gh.example.test/advisories", "sleep_seconds": 7.5}},
        )
        sync = make_sync(db, client, feed=feed)
        result = await sync.sync("github-advisory")

        assert result.error is None
        assert result.pages == 2
        assert slept == [7.5]

    async def test_backoff_budget_is_configurable(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(429, text="rate limited")

        client = mock_http(handler)
        sync = make_sync(db, client, feed=feed_settings({"backoff_max_retries": 1}))
        result = await sync.sync("nvd")

        assert result.error is not None
        # 1 initial + 1 retry: the shipped budget of 5 retries is not used.
        assert calls["n"] == 2

    async def test_connection_retry_budget_is_configurable(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            raise httpx.ConnectError("connection refused")

        client = mock_http(handler)
        sync = make_sync(db, client, feed=feed_settings({"retry_max": 1}))
        result = await sync.sync("nvd")

        assert result.error is not None
        assert calls["n"] == 2

    async def test_shipped_values_come_from_the_engine_config(
        self, db: CveDatabase, write_engine_config: Any, mock_http: MockHttp
    ) -> None:
        # CveSync takes every knob as an argument, so the wiring that hands it
        # the values from the shipped engine config (load_engine_config's cache
        # section, as the CLI does) must actually carry a changed config through.
        raw = load_engine_default_data()
        raw["cache"]["sync"]["nvd"]["base_url"] = "https://nvd.from-config.test/rest/json/cves/2.0"
        raw["cache"]["sync"]["nvd"]["page_size"] = 1234
        write_engine_config(raw)

        urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            urls.append(str(request.url))
            return httpx.Response(200, json=nvd_page([], total=0))

        client = mock_http(handler)
        cache = load_engine_config().cache
        sync = CveSync(
            db,
            api_key=cache.nvd_api_key,
            timeout=float(cache.sync_timeout_seconds),
            feed=cache.sync,
            client=client,
            sync_engine=ENGINE_CONFIG.sync,
        )
        result = await sync.sync("nvd")

        assert result.error is None
        assert urls == ["https://nvd.from-config.test/rest/json/cves/2.0?resultsPerPage=1234&startIndex=0"]


# ---------------------------------------------------------------------------
# Resume descriptions (the CLI's resume preview)
# ---------------------------------------------------------------------------


class TestDescribeResume:
    """The sync layer describes resume points and the CLI prints them
    verbatim: the checkpoint encoding — and the NVD full-pass validity
    rule — live here, not in the caller."""

    def _sync(self, db: CveDatabase, mock_http: MockHttp) -> CveSync:
        return make_sync(db, mock_http(lambda _request: pytest.fail("describe_resume must not fetch")))

    def test_nvd_full_pass_describes_start_index_and_page(self, db: CveDatabase, mock_http: MockHttp) -> None:
        sync = self._sync(db, mock_http)
        page_size = ENGINE_CONFIG.cache.sync.nvd.page_size
        db.set_resume_point("nvd", 2 * page_size, None)
        assert sync.describe_resume("nvd", resume=True) == f"resuming nvd from startIndex={2 * page_size} (page 3)"

    def test_nvd_without_a_checkpoint_has_no_line(self, db: CveDatabase, mock_http: MockHttp) -> None:
        sync = self._sync(db, mock_http)
        assert sync.describe_resume("nvd", resume=True) is None

    def test_nvd_incremental_run_discards_the_checkpoint(self, db: CveDatabase, mock_http: MockHttp) -> None:
        # The engine writes NVD checkpoints on full passes only; with a
        # last-modified filter stored, the engine discards the point — the
        # description must not promise a resume the run will not perform.
        sync = self._sync(db, mock_http)
        db.set_resume_point("nvd", 500, None)
        db.set_sync_state("nvd", "2026-01-01T00:00:00+00:00", "2026-01-01")
        assert sync.describe_resume("nvd", resume=True) is None

    def test_github_describes_the_stored_cursor(self, db: CveDatabase, mock_http: MockHttp) -> None:
        sync = self._sync(db, mock_http)
        db.set_resume_point("github-advisory", 2, "https://api.github.com/advisories?after=abc&page=3")
        assert sync.describe_resume("github-advisory", resume=True) == "resuming github-advisory from stored cursor"

    def test_github_without_a_cursor_has_no_line(self, db: CveDatabase, mock_http: MockHttp) -> None:
        sync = self._sync(db, mock_http)
        db.set_resume_point("github-advisory", 2, None)
        assert sync.describe_resume("github-advisory", resume=True) is None

    def test_osv_describes_the_next_ecosystem(self, db: CveDatabase, mock_http: MockHttp) -> None:
        sync = self._sync(db, mock_http)
        db.set_resume_point("osv", 3, None)
        assert sync.describe_resume("osv", resume=True) == "resuming osv from ecosystem 4"

    def test_fresh_run_has_no_line(self, db: CveDatabase, mock_http: MockHttp) -> None:
        sync = self._sync(db, mock_http)
        db.set_resume_point("nvd", 500, None)
        assert sync.describe_resume("nvd", resume=False) is None

    def test_unknown_source_has_no_line(self, db: CveDatabase, mock_http: MockHttp) -> None:
        sync = self._sync(db, mock_http)
        assert sync.describe_resume("mal", resume=True) is None


# ---------------------------------------------------------------------------
# Helper function tests
# ---------------------------------------------------------------------------


class TestParseLinkNext:
    def test_no_link(self) -> None:
        assert parse_link_next("") is None

    def test_next(self) -> None:
        link = '<https://api.github.com/advisories?page=2>; rel="next"'
        assert parse_link_next(link) == "https://api.github.com/advisories?page=2"

    def test_prev_and_next(self) -> None:
        link = '<https://api.github.com/advisories?page=1>; rel="prev", <https://api.github.com/advisories?page=3>; rel="next"'
        assert parse_link_next(link) == "https://api.github.com/advisories?page=3"

    def test_no_next(self) -> None:
        link = '<https://api.github.com/advisories?page=1>; rel="prev"'
        assert parse_link_next(link) is None


class TestSeverityToScore:
    def test_critical(self) -> None:
        assert _severity_to_score("CRITICAL") == 9.0

    def test_high(self) -> None:
        assert _severity_to_score("HIGH") == 7.5

    def test_low(self) -> None:
        assert _severity_to_score("LOW") == 3.0

    def test_unknown(self) -> None:
        assert _severity_to_score("UNKNOWN") is None

    def test_case_insensitive(self) -> None:
        assert _severity_to_score("critical") == 9.0


# ---------------------------------------------------------------------------
# Gap-closure tests (CVE-CACHE-GAP-ANALYSIS.md §6.2)
# ---------------------------------------------------------------------------


class TestVersionComparison:
    """Gap 3: packaging-based version comparison."""

    async def test_zero_padding_equivalence(self, db: CveDatabase) -> None:
        """1.0 and 1.0.0 are the same version under packaging."""
        row = CveRow(
            cve_id="CVE-2024-0001",
            product="test product",
            version_min="1.0",
            version_max="2.0",
            cvss_score=7.5,
            description="d",
            published_date="2024-01-01",
            source="nvd",
        )
        db.upsert_cves([row])
        # 1.0.0 matches [1.0, 2.0) because 1.0 == 1.0.0.
        assert len(db.lookup_cves("test product", "1.0.0")) == 1
        # 2.0 does NOT match (exclusive upper bound).
        assert db.lookup_cves("test product", "2.0") == []

    async def test_prerelease_below_release(self, db: CveDatabase) -> None:
        """1.2.3-beta < 1.2.3, so it does NOT match [1.2.3, 2.0)."""
        row = CveRow(
            cve_id="CVE-2024-0002",
            product="test product",
            version_min="1.2.3",
            version_max="2.0",
            cvss_score=7.5,
            description="d",
            published_date="2024-01-01",
            source="nvd",
        )
        db.upsert_cves([row])
        assert db.lookup_cves("test product", "1.2.3-beta") == []
        assert len(db.lookup_cves("test product", "1.2.3")) == 1


# ---------------------------------------------------------------------------
# Streaming-transport regression (the CveSync._fetch sink contract)
# ---------------------------------------------------------------------------


class _ChunkStream(httpx.AsyncByteStream):
    """A response body delivered in chunks — never preloaded."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    @override
    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk


class _StreamingTransport(httpx.AsyncBaseTransport):
    """``httpx.MockTransport``, but every response arrives as an *unread* stream.

    ``MockTransport`` preloads ``content=``/``json=``/``text=`` bodies in
    ``Response.__init__`` (it calls ``self.read()``), so tests built on it
    cannot catch a sink that forgets to read the response body — while the
    live transport delivers an unread stream, and :meth:`CveSync._fetch`
    requests every response via ``client.stream``, so touching
    ``.json()``/``.text`` on an unread response raises
    ``httpx.ResponseNotRead``.  This transport runs the same kind of
    handler (a plain preloaded ``httpx.Response``) and re-delivers its body
    in ``chunk_size``-byte chunks as an unread stream — the path the live
    feeds actually take.
    """

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response], *, chunk_size: int = 64) -> None:
        self._handler = handler
        self._chunk_size = chunk_size

    @override
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        response = self._handler(request)
        body = response.read()
        chunks = [body[i : i + self._chunk_size] for i in range(0, len(body), self._chunk_size)]
        return httpx.Response(
            response.status_code,
            headers=response.headers,
            stream=_ChunkStream(chunks),
            request=request,
            extensions=response.extensions,
        )


class TestStreamingTransport:
    """Regression: every ``_fetch`` sink must work against the unread
    streams a live transport delivers.  ``httpx.MockTransport`` preloads
    response bodies and cannot catch a sink that forgets to read them."""

    @staticmethod
    def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=_StreamingTransport(handler))

    async def test_nvd_sync_over_unread_streams(self, db: CveDatabase) -> None:
        """The NVD page sink reads a streamed JSON body (``_json_body``)."""
        body = nvd_page([nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=body)

        sync = make_sync(db, self._client(handler))
        result = await sync.sync("nvd")

        assert result.error is None
        assert result.inserted == 1
        assert db.count_cves() == 1

    async def test_github_sync_over_unread_streams(self, db: CveDatabase) -> None:
        """The GitHub body-plus-Link-header sink reads a streamed JSON body
        (``_json_and_link``), and the pagination cursor still arrives."""
        page1 = [gh_advisory("CVE-2024-0001", "express", "npm", "*")]
        page2 = [gh_advisory("CVE-2024-0002", "lodash", "npm", "*")]
        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(
                    200,
                    json=page1,
                    headers={"Link": '<https://api.github.com/advisories?page=2>; rel="next"'},
                )
            return httpx.Response(200, json=page2)

        sync = make_sync(db, self._client(handler))
        result = await sync.sync("github-advisory")

        assert result.error is None
        assert result.pages == 2
        assert db.count_cves() == 2

    async def test_osv_sync_over_unread_streams(self, db: CveDatabase) -> None:
        """The ecosystem-list sink reads a streamed body (``_ecosystem_lines``)
        and the dump sink consumes one chunk by chunk to disk (``_stream_to``)."""
        dump = osv_zip(osv_record("PYSEC-2024-0003", aliases=["CVE-2024-0003"]))

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=dump)

        sync = make_sync(db, self._client(handler))
        result = await sync.sync("osv")

        assert result.error is None
        assert result.inserted == 1
        assert db.count_cves() == 1
