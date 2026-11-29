"""Unit tests for the CVE sync layer (wess/db/sync.py).

All network access is mocked via ``httpx.MockTransport`` — no real HTTP calls.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from wess.db.models import CveDatabase, CveRow
from wess.db.sync import CveSync, _parse_github_range, _parse_link_next, _severity_to_score

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def db(tmp_path: Path) -> CveDatabase:
    d = CveDatabase(tmp_path / "sync_test.db")
    yield d
    d.close()


def _nvd_page(vulns: list[dict[str, Any]], total: int) -> dict[str, Any]:
    return {"totalResults": total, "vulnerabilities": vulns}


def _nvd_vuln(
    cve_id: str,
    vendor: str,
    product: str,
    version: str,
    score: float | None = None,
    desc: str = "Test vuln",
    last_modified: str = "2024-06-01T00:00:00",
    published: str = "2024-01-01T00:00:00",
) -> dict[str, Any]:
    """Build one NVD 2.0 ``vulnerabilities[]`` entry (real API shape)."""
    cve: dict[str, Any] = {
        "id": cve_id,
        "published": published,
        "lastModified": last_modified,
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": {},
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": f"cpe:2.3:a:{vendor}:{product}:{version}:-:*:*:*:*:*:*",
                            }
                        ]
                    }
                ]
            }
        ],
    }
    if score is not None:
        cve["metrics"] = {"cvssMetricV31": [{"cvssData": {"score": score}}]}
    return {"cve": cve}


def _nvd_vuln_multi_product(
    cve_id: str = "CVE-2024-0001",
    score: float | None = 9.8,
    desc: str = "RCE in multiple products",
    last_modified: str = "2024-06-01T00:00:00",
    published: str = "2024-01-01T00:00:00",
) -> dict[str, Any]:
    """Build an NVD entry with two vulnerable CPEs (different products)."""
    cve: dict[str, Any] = {
        "id": cve_id,
        "published": published,
        "lastModified": last_modified,
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": {},
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:apache:http-server:2.4.49:-:*:*:*:*:*:*",
                            },
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:tomcat:tomcat:9.0.50:-:*:*:*:*:*:*",
                            },
                        ]
                    }
                ]
            }
        ],
    }
    if score is not None:
        cve["metrics"] = {"cvssMetricV31": [{"cvssData": {"score": score, "baseSeverity": "CRITICAL"}}]}
    return {"cve": cve}


def _gh_advisory(
    cve_id: str,
    name: str,
    ecosystem: str,
    range_str: str,
    severity: str = "high",
    score: float | None = None,
    summary: str = "Test advisory",
    ghsa_id: str | None = "GHSA-xxxx-xxxx-xxxx",
) -> dict[str, Any]:
    """Build one GitHub Advisory API object (real REST shape: flat fields)."""
    adv: dict[str, Any] = {
        "cve_id": cve_id,
        "ghsa_id": ghsa_id,
        "vulnerabilities": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "vulnerable_version_range": range_str,
            }
        ],
        "severity": severity,
        "summary": summary,
        "published_at": "2024-03-01T00:00:00Z",
    }
    if score is not None:
        adv["cvss_severities"] = {"cvss_v3": {"vector_string": None, "score": score}}
    return adv


# ---------------------------------------------------------------------------
# NVD sync tests
# ---------------------------------------------------------------------------


class TestNvdSync:
    async def test_single_page(self, db: CveDatabase) -> None:
        vulns = [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49", 9.8, "RCE")]
        page = _nvd_page(vulns, total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert result.fetched == 1
        assert result.inserted == 1
        assert result.pages == 1
        assert db.count_cves() == 1
        assert db.get_sync_state("nvd") is not None
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        assert rows[0].source == "nvd"
        assert rows[0].ghsa_id is None

    async def test_multiple_pages(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch) -> None:
        # Use a small page size so we can test pagination with a few items.
        monkeypatch.setattr("wess.db.sync.NVD_PAGE_SIZE", 3)
        page1 = _nvd_page(
            [_nvd_vuln(f"CVE-2024-{i:04d}", "apache", "http-server", "2.4.49") for i in range(3)],
            total=5,
        )
        page2 = _nvd_page(
            [_nvd_vuln(f"CVE-2024-{i:04d}", "apache", "http-server", "2.4.49") for i in range(3, 5)],
            total=5,
        )

        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(200, json=page1 if calls["n"] == 1 else page2)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert result.fetched == 5
        assert result.inserted == 5
        assert result.pages == 2
        assert db.count_cves() == 5

    async def test_cve_without_cpe_skipped(self, db: CveDatabase) -> None:
        vuln_no_cpe = {
            "cve": {
                "id": "CVE-2024-9999",
                "published": "2024-01-01",
                "lastModified": "2024-01-01",
                "descriptions": [{"lang": "en", "value": "No CPE"}],
                "metrics": {},
                "configurations": [],
            }
        }
        page = _nvd_page([vuln_no_cpe], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.fetched == 1
        assert result.inserted == 0
        assert db.count_cves() == 0

    async def test_cpe_with_version_range(self, db: CveDatabase) -> None:
        vuln = {
            "cve": {
                "id": "CVE-2024-0002",
                "published": "2024-01-01",
                "lastModified": "2024-01-01",
                "descriptions": [{"lang": "en", "value": "Range vuln"}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"score": 7.5}}]},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:apache:http-server:2.4.0:-:*:*:*:*:*:*",
                                        "versionStartIncluding": "2.4.0",
                                        "versionEndExcluding": "2.4.50",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        }
        page = _nvd_page([vuln], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        assert rows[0].version_min == "2.4.0"
        assert rows[0].version_max == "2.4.50"

    async def test_cpe_criteria_field_parsed(self, db: CveDatabase) -> None:
        """The real NVD API returns ``criteria`` (not ``cpe23Uri``) on cpeMatch entries."""
        vuln = {
            "cve": {
                "id": "CVE-2024-0003",
                "published": "2024-01-01",
                "lastModified": "2024-01-01",
                "descriptions": [{"lang": "en", "value": "Criteria vuln"}],
                "metrics": {},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:eric_allman:sendmail:5.58:*:*:*:*:*:*:*",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        }
        page = _nvd_page([vuln], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("eric_allman sendmail", "5.58")
        assert len(rows) == 1
        # Exact CPE (no range) → vmin == vmax (exact-match convention).
        assert rows[0].version_min == "5.58"
        assert rows[0].version_max == "5.58"
        # A newer version does NOT match an exact-match row.
        assert db.lookup_cves("eric_allman sendmail", "5.59") == []

    async def test_http_error_sets_error_field(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch) -> None:
        # Keep the test fast: no real backoff sleeps.
        monkeypatch.setattr("wess.db.sync._BACKOFF_BASE", 0)
        monkeypatch.setattr("wess.db.sync._RETRY_BASE_DELAY", 0)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="Internal Server Error")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.error is not None
        # The error message names the failing page and the HTTP status.
        assert "NVD sync failed on page 1 (HTTP 500)" in result.error
        assert db.count_cves() == 0

    async def test_progress_callback(self, db: CveDatabase) -> None:
        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(src: str, page: int, total: int | None, done: bool) -> None:
            calls.append((src, page, total, done))

        vulns = [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")]
        page = _nvd_page(vulns, total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        await sync.sync("nvd", progress=progress)

        # One call before the download (done=False, total unknown) and one
        # after the page is fetched and upserted (done=True, total known).
        assert calls == [
            ("nvd", 1, None, False),
            ("nvd", 1, 1, True),
        ]


# ---------------------------------------------------------------------------
# GitHub Advisory sync tests
# ---------------------------------------------------------------------------


class TestGithubSync:
    async def test_single_page(self, db: CveDatabase) -> None:
        advs = [_gh_advisory("CVE-2024-0001", "express", "npm", ">= 4.0.0, < 4.18.0", "high", 7.5)]

        def handler(request: httpx.Request) -> httpx.Response:
            # The real API returns a bare top-level JSON array.
            return httpx.Response(200, json=advs)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("github-advisory")

        assert result.error is None
        assert result.fetched == 1
        assert result.inserted == 1
        assert db.count_cves() == 1
        assert db.get_sync_state("github-advisory") is not None
        rows = db.lookup_cves("npm/express", "4.17.0")
        assert len(rows) == 1
        assert rows[0].source == "github-advisory"
        assert rows[0].ghsa_id == "GHSA-xxxx-xxxx-xxxx"
        assert rows[0].github_advisory_url() == "https://github.com/advisories/GHSA-xxxx-xxxx-xxxx"

    async def test_pagination_via_link_header(self, db: CveDatabase) -> None:
        page1 = [_gh_advisory("CVE-2024-0001", "express", "npm", "*")]
        page2 = [_gh_advisory("CVE-2024-0002", "lodash", "npm", "*")]

        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                # Pagination cursor arrives via the HTTP Link header, not the body.
                return httpx.Response(
                    200,
                    json=page1,
                    headers={"Link": '<https://api.github.com/advisories?page=2>; rel="next"'},
                )
            return httpx.Response(200, json=page2)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("github-advisory")

        assert result.fetched == 2
        assert result.pages == 2
        assert db.count_cves() == 2

    async def test_advisory_without_cve_skipped(self, db: CveDatabase) -> None:
        adv = {
            "cve_id": None,
            "identifiers": [{"value": "GHSA-yyyy-yyyy-yyyy", "type": "GHSA"}],
            "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "x"}, "vulnerable_version_range": "*"}],
            "severity": "low",
            "summary": "No CVE",
        }

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("github-advisory")

        assert result.fetched == 1
        assert result.inserted == 0

    async def test_cvss_score_falls_back_to_severity(self, db: CveDatabase) -> None:
        # cvss_v3.score of 0.0 means "no score" — the severity label must be used.
        adv = _gh_advisory("CVE-2024-0001", "express", "npm", "*", "high")
        adv["cvss_severities"] = {"cvss_v3": {"vector_string": None, "score": 0.0}}

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("github-advisory")

        assert result.inserted == 1
        rows = db.lookup_cves("npm/express", "1.0.0")
        assert len(rows) == 1
        assert rows[0].cvss_score == 7.5

    async def test_http_error(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("wess.db.sync._BACKOFF_BASE", 0)
        monkeypatch.setattr("wess.db.sync._RETRY_BASE_DELAY", 0)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="error")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("github-advisory")

        assert result.error is not None
        assert "GitHub Advisory sync failed on page 1 (HTTP 500)" in result.error

    async def test_resume_from_stored_cursor(self, db: CveDatabase) -> None:
        """A stored rel="next" cursor continues the run; the page counter
        is seeded from the cursor so progress reports the real page number."""
        url1 = "https://api.github.com/advisories?per_page=100"
        url2 = "https://api.github.com/advisories?per_page=100&page=2"
        db.set_resume_point("github-advisory", None, url2)

        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(
                200,
                json=[_gh_advisory("CVE-2024-0002", "lodash", "npm", "*")],
                headers={"Link": f'<{url1}>; rel="prev"'},
            )

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(src: str, page: int, total: int | None, done: bool) -> None:
            calls.append((src, page, total, done))

        result = await sync.sync("github-advisory", progress=progress)

        assert result.error is None
        assert seen == [url2]  # first request is the stored cursor, not page 1
        # The resumed run's first fetched page is page 2, not page 1.
        assert calls == [
            ("github-advisory", 2, None, False),
            ("github-advisory", 2, None, True),
        ]
        assert db.count_cves() == 1
        assert db.get_resume_point("github-advisory") is None  # cleared on completion

    async def test_resume_error_names_real_page(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch) -> None:
        """After a resume, a failing page is reported with its real number."""
        monkeypatch.setattr("wess.db.sync._BACKOFF_BASE", 0)
        monkeypatch.setattr("wess.db.sync._RETRY_BASE_DELAY", 0)
        url2 = "https://api.github.com/advisories?per_page=100&page=2"
        db.set_resume_point("github-advisory", None, url2)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="error")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("github-advisory")

        assert result.error is not None
        assert "GitHub Advisory sync failed on page 2 (HTTP 500)" in result.error

    async def test_resume_from_after_token_cursor(self, db: CveDatabase) -> None:
        """The live API paginates with ``after=`` tokens, not ``page=N``.
        A resumed run must continue from the stored token and report the
        first fetched page with its real number, not a fresh run's.

        The page counter is seeded from the persisted completed-page count
        (``resume_start_index``), so successive resumes report the correct
        page number rather than always restarting at page 2."""
        url1 = "https://api.github.com/advisories?per_page=100"
        # Checkpoint written after page 1 completed: next URL is page 2,
        # completed count is 1.
        url2 = "https://api.github.com/advisories?per_page=100&after=TOKEN_PAGE2"
        db.set_resume_point("github-advisory", 1, url2)

        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(
                200,
                json=[_gh_advisory("CVE-2024-0002", "lodash", "npm", "*")],
                headers={"Link": f'<{url1}>; rel="prev"'},
            )

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(src: str, page: int, total: int | None, done: bool) -> None:
            calls.append((src, page, total, done))

        result = await sync.sync("github-advisory", progress=progress)

        assert result.error is None
        assert seen == [url2]  # first request is the stored token, not page 1
        # The persisted completed count is 1, so the resumed run's first
        # fetched page is reported as page 2.
        assert calls == [
            ("github-advisory", 2, None, False),
            ("github-advisory", 2, None, True),
        ]
        assert db.count_cves() == 1
        assert db.get_resume_point("github-advisory") is None

    async def test_resume_after_token_page_counter_advances(self, db: CveDatabase) -> None:
        """Successive interrupted runs with ``after=`` cursors must report
        the correct page number on each resume, not always page 2.

        Simulates: run 1 completes pages 1-5, is interrupted; run 2 resumes
        and must report page 6 (not page 2) for its first fetched page."""
        url1 = "https://api.github.com/advisories?per_page=100"
        # Checkpoint written after page 5 completed: next URL is page 6,
        # completed count is 5.
        url6 = "https://api.github.com/advisories?per_page=100&after=TOKEN_PAGE6"
        db.set_resume_point("github-advisory", 5, url6)

        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(
                200,
                json=[_gh_advisory("CVE-2024-0006", "requests", "npm", "*")],
                headers={"Link": f'<{url1}>; rel="prev"'},
            )

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(src: str, page: int, total: int | None, done: bool) -> None:
            calls.append((src, page, total, done))

        result = await sync.sync("github-advisory", progress=progress)

        assert result.error is None
        assert seen == [url6]  # first request is the stored token, not page 1
        # The persisted completed count is 5, so the resumed run's first
        # fetched page is reported as page 6, not page 2.
        assert calls == [
            ("github-advisory", 6, None, False),
            ("github-advisory", 6, None, True),
        ]
        assert db.count_cves() == 1
        assert db.get_resume_point("github-advisory") is None


# ---------------------------------------------------------------------------
# Combined "all" source
# ---------------------------------------------------------------------------


class TestAllSource:
    async def test_all_combines_results(self, db: CveDatabase) -> None:
        nvd_page = _nvd_page(
            [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")],
            total=1,
        )
        gh_body = [_gh_advisory("CVE-2024-0002", "express", "npm", "*")]

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=nvd_page)
            return httpx.Response(200, json=gh_body)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("all")

        assert result.error is None
        assert result.fetched == 2
        assert result.inserted == 2
        assert db.count_cves() == 2

    async def test_all_resumes_github_from_stored_cursor(self, db: CveDatabase) -> None:
        """With a stored GitHub cursor, ``sync("all")`` continues GitHub from
        the cursor while NVD runs its normal pass."""
        nvd_page = _nvd_page(
            [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")],
            total=1,
        )
        url2 = "https://api.github.com/advisories?per_page=100&page=2"
        db.set_resume_point("github-advisory", None, url2)

        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=nvd_page)
            seen.append(url)
            return httpx.Response(200, json=[_gh_advisory("CVE-2024-0002", "express", "npm", "*")])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("all")

        assert result.error is None
        assert result.fetched == 2
        assert seen == [url2]  # GitHub starts from the cursor, not page 1
        assert db.count_cves() == 2
        assert db.get_resume_point("github-advisory") is None  # cleared on completion

    async def test_all_dual_source_same_cve(self, db: CveDatabase) -> None:
        """The same CVE id reported by both feeds with the same product merges
        into one dual-source row."""
        nvd_page = _nvd_page(
            [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")],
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
                return httpx.Response(200, json=nvd_page)
            return httpx.Response(200, json=gh_body)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("all")

        assert result.error is None
        assert db.count_cves() == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        assert rows[0].source == "nvd+github-advisory"
        assert rows[0].ghsa_id == "GHSA-aaaa-bbbb-cccc"
        assert rows[0].nvd_url() == "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"
        assert rows[0].github_advisory_url() == "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"


# ---------------------------------------------------------------------------
# Backoff on 429
# ---------------------------------------------------------------------------


class TestBackoff:
    async def test_429_then_success(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("wess.db.sync._BACKOFF_BASE", 0)
        monkeypatch.setattr("wess.db.sync._RETRY_BASE_DELAY", 0)

        calls = {"n": 0}
        page = _nvd_page([], total=0)

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, text="rate limited")
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_429_exhausted_retries(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("wess.db.sync._BACKOFF_BASE", 0)
        monkeypatch.setattr("wess.db.sync._RETRY_BASE_DELAY", 0)

        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(429, text="rate limited")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.error is not None
        # 1 initial + 5 retries = 6 calls
        assert calls["n"] == 6

    async def test_5xx_then_success(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("wess.db.sync._BACKOFF_BASE", 0)
        monkeypatch.setattr("wess.db.sync._RETRY_BASE_DELAY", 0)

        calls = {"n": 0}
        page = _nvd_page([], total=0)

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(503, text="Service Unavailable")
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_5xx_exhausted_retries(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("wess.db.sync._BACKOFF_BASE", 0)
        monkeypatch.setattr("wess.db.sync._RETRY_BASE_DELAY", 0)

        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(500, text="Internal Server Error")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.error is not None
        assert "NVD sync failed on page 1 (HTTP 500)" in result.error
        # 1 initial + 5 retries = 6 calls
        assert calls["n"] == 6

    async def test_connection_error_retried_then_success(
        self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("wess.db.sync._BACKOFF_BASE", 0)
        monkeypatch.setattr("wess.db.sync._RETRY_BASE_DELAY", 0)

        calls = {"n": 0}
        page = _nvd_page([], total=0)

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                raise httpx.ConnectError("connection refused")
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_connection_error_exhausted_retries(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("wess.db.sync._BACKOFF_BASE", 0)
        monkeypatch.setattr("wess.db.sync._RETRY_BASE_DELAY", 0)

        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            raise httpx.ConnectError("connection refused")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.error is not None
        assert "NVD sync failed on page 1" in result.error
        assert "connection refused" in result.error
        # 1 initial + 3 retries = 4 attempts
        assert calls["n"] == 4


# ---------------------------------------------------------------------------
# Helper function tests
# ---------------------------------------------------------------------------


class TestParseGithubRange:
    def test_wildcard(self) -> None:
        assert _parse_github_range("*") == ("", "", False)
        assert _parse_github_range("") == ("", "", False)

    def test_exact(self) -> None:
        assert _parse_github_range("= 1.2.3") == ("1.2.3", "1.2.3", True)

    def test_range(self) -> None:
        assert _parse_github_range(">= 1.2.3 < 2.0.0") == ("1.2.3", "2.0.0", False)

    def test_open_ended(self) -> None:
        assert _parse_github_range(">= 1.2.3") == ("1.2.3", "", False)
        assert _parse_github_range("< 2.0.0") == ("", "2.0.0", False)

    def test_bare_version(self) -> None:
        assert _parse_github_range("1.2.3") == ("1.2.3", "1.2.3", True)

    def test_less_equal(self) -> None:
        assert _parse_github_range("<= 1.2.3") == ("", "1.2.3", True)

    def test_comma_separated(self) -> None:
        # The real API separates constraints with ", " (e.g. ">= 0.4.4, < 0.28.0").
        assert _parse_github_range(">= 0.4.4, < 0.28.0") == ("0.4.4", "0.28.0", False)
        assert _parse_github_range(">= 2.0.0, <= 2.7.5") == ("2.0.0", "2.7.5", True)
        assert _parse_github_range(">= 4.0.0, < 4.3.1") == ("4.0.0", "4.3.1", False)


class TestParseLinkNext:
    def test_no_link(self) -> None:
        assert _parse_link_next("") is None

    def test_next(self) -> None:
        link = '<https://api.github.com/advisories?page=2>; rel="next"'
        assert _parse_link_next(link) == "https://api.github.com/advisories?page=2"

    def test_prev_and_next(self) -> None:
        link = (
            '<https://api.github.com/advisories?page=1>; rel="prev", '
            '<https://api.github.com/advisories?page=3>; rel="next"'
        )
        assert _parse_link_next(link) == "https://api.github.com/advisories?page=3"

    def test_no_next(self) -> None:
        link = '<https://api.github.com/advisories?page=1>; rel="prev"'
        assert _parse_link_next(link) is None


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


class TestMultiProductNvd:
    """Gap 2: one CVE with multiple vulnerable CPEs → multiple rows."""

    async def test_multi_product_cve_creates_multiple_rows(self, db: CveDatabase) -> None:
        vulns = [_nvd_vuln_multi_product("CVE-2024-0001")]
        page = _nvd_page(vulns, total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.inserted == 2
        assert db.count_cves() == 2
        # Both products are independently lookupable.
        apache = db.lookup_cves("apache http-server", "2.4.49")
        tomcat = db.lookup_cves("tomcat tomcat", "9.0.50")
        assert len(apache) == 1
        assert len(tomcat) == 1
        assert apache[0].vendor == "apache"
        assert tomcat[0].vendor == "tomcat"
        # severity_label stored from baseSeverity.
        assert apache[0].severity_label == "CRITICAL"


class TestGithubMultiPackage:
    """Gap 8: one advisory with multiple vulnerabilities[] → multiple rows."""

    async def test_multi_package_advisory(self, db: CveDatabase) -> None:
        adv = {
            "cve_id": "CVE-2024-0001",
            "ghsa_id": "GHSA-1111-2222-3333",
            "severity": "high",
            "summary": "Multi-package",
            "cvss_severities": {"cvss_v3": {"score": 7.5}},
            "vulnerabilities": [
                {
                    "package": {"ecosystem": "npm", "name": "express"},
                    "vulnerable_version_range": ">= 4.0.0, < 4.18.0",
                },
                {
                    "package": {"ecosystem": "pip", "name": "requests"},
                    "vulnerable_version_range": "< 2.28.0",
                },
            ],
        }

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("github-advisory")

        assert result.inserted == 2
        assert db.count_cves() == 2
        express = db.lookup_cves("npm/express", "4.17.0")
        requests = db.lookup_cves("pip/requests", "2.27.0")
        assert len(express) == 1
        assert len(requests) == 1
        assert express[0].ecosystem == "npm"
        assert requests[0].ecosystem == "pip"
        assert express[0].severity_label == "HIGH"


class TestVersionEndIncluding:
    """Gap 5: versionEndIncluding sets the inclusive flag."""

    async def test_inclusive_upper_bound(self, db: CveDatabase) -> None:
        vuln = {
            "cve": {
                "id": "CVE-2024-0002",
                "published": "2024-01-01",
                "lastModified": "2024-01-01",
                "descriptions": [{"lang": "en", "value": "Inclusive range"}],
                "metrics": {},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:apache:http-server:2.4.0:-:*:*:*:*:*:*",
                                        "versionStartIncluding": "2.4.0",
                                        "versionEndIncluding": "2.4.50",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        }
        page = _nvd_page([vuln], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        await sync.sync("nvd")

        # 2.4.50 IS vulnerable (inclusive upper bound).
        assert len(db.lookup_cves("apache http-server", "2.4.50")) == 1
        # 2.4.51 is NOT.
        assert db.lookup_cves("apache http-server", "2.4.51") == []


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
