"""Unit tests for the CVE sync layer (wess/db/sync.py).

All network access is mocked via ``httpx.MockTransport`` — no real HTTP calls.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from wess.db.models import CveDatabase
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
    v: dict[str, Any] = {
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
                                "cpe23Uri": f"cpe:2.3:a:{vendor}:{product}:{version}:-:*:*:*:*:*:*",
                            }
                        ]
                    }
                ]
            }
        ],
    }
    if score is not None:
        v["metrics"] = {"cvssMetricV31": [{"cvssData": {"score": score}}]}
    return v


def _gh_advisory(
    cve_id: str,
    name: str,
    ecosystem: str,
    range_str: str,
    severity: str = "HIGH",
    score: float | None = None,
    summary: str = "Test advisory",
    ghsa_id: str | None = "GHSA-xxxx-xxxx-xxxx",
) -> dict[str, Any]:
    adv: dict[str, Any] = {
        "cve": {"id": cve_id},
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
        adv["cve"]["cvss"] = {"score": score}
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
            "id": "CVE-2024-9999",
            "published": "2024-01-01",
            "lastModified": "2024-01-01",
            "descriptions": [{"lang": "en", "value": "No CPE"}],
            "metrics": {},
            "configurations": [],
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
                                    "cpe23Uri": "cpe:2.3:a:apache:http-server:2.4.0:-:*:*:*:*:*:*",
                                    "versionStartIncluding": "2.4.0",
                                    "versionEndExcluding": "2.4.50",
                                }
                            ]
                        }
                    ]
                }
            ],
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

    async def test_http_error_sets_error_field(self, db: CveDatabase) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="Internal Server Error")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.error is not None
        assert "NVD sync failed" in result.error
        assert db.count_cves() == 0

    async def test_progress_callback(self, db: CveDatabase) -> None:
        calls: list[tuple[str, int, int | None]] = []

        def progress(src: str, page: int, total: int | None) -> None:
            calls.append((src, page, total))

        vulns = [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")]
        page = _nvd_page(vulns, total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        await sync.sync("nvd", progress=progress)

        assert len(calls) == 1
        assert calls[0][0] == "nvd"
        assert calls[0][1] == 1
        assert calls[0][2] == 1


# ---------------------------------------------------------------------------
# GitHub Advisory sync tests
# ---------------------------------------------------------------------------


class TestGithubSync:
    async def test_single_page(self, db: CveDatabase) -> None:
        advs = [_gh_advisory("CVE-2024-0001", "express", "npm", ">= 4.0.0 < 4.18.0", "HIGH", 7.5)]
        body = {"advisories": advs, "link": ""}

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=body)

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
        page1_body = {
            "advisories": [_gh_advisory("CVE-2024-0001", "express", "npm", "*")],
            "link": '<https://api.github.com/advisories?page=2>; rel="next"',
        }
        page2_body = {
            "advisories": [_gh_advisory("CVE-2024-0002", "lodash", "npm", "*")],
            "link": "",
        }

        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(200, json=page1_body if calls["n"] == 1 else page2_body)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("github-advisory")

        assert result.fetched == 2
        assert result.pages == 2
        assert db.count_cves() == 2

    async def test_advisory_without_cve_skipped(self, db: CveDatabase) -> None:
        adv = {
            "cve": None,
            "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "x"}, "vulnerable_version_range": "*"}],
            "severity": "LOW",
            "summary": "No CVE",
        }
        body = {"advisories": [adv], "link": ""}

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=body)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("github-advisory")

        assert result.fetched == 1
        assert result.inserted == 0

    async def test_http_error(self, db: CveDatabase) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="error")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("github-advisory")

        assert result.error is not None
        assert "GitHub Advisory sync failed" in result.error


# ---------------------------------------------------------------------------
# Combined "all" source
# ---------------------------------------------------------------------------


class TestAllSource:
    async def test_all_combines_results(self, db: CveDatabase) -> None:
        nvd_page = _nvd_page(
            [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")],
            total=1,
        )
        gh_body = {"advisories": [_gh_advisory("CVE-2024-0002", "express", "npm", "*")], "link": ""}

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

    async def test_all_dual_source_same_cve(self, db: CveDatabase) -> None:
        """The same CVE id reported by both feeds merges into one dual-source row."""
        nvd_page = _nvd_page(
            [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")],
            total=1,
        )
        gh_body = {
            "advisories": [_gh_advisory("CVE-2024-0001", "express", "npm", "*", ghsa_id="GHSA-aaaa-bbbb-cccc")],
            "link": "",
        }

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
        # The last writer (GitHub) wins on product; look up by its value.
        rows = db.lookup_cves("npm/express", "2.4.49")
        assert len(rows) == 1
        assert rows[0].source == "nvd+github-advisory"
        assert rows[0].ghsa_id == "GHSA-aaaa-bbbb-cccc"
        assert rows[0].nvd_url() == "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"
        assert rows[0].github_advisory_url() == "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"


# ---------------------------------------------------------------------------
# Backoff on 429
# ---------------------------------------------------------------------------


class TestBackoff:
    async def test_429_then_success(self, db: CveDatabase) -> None:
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

    async def test_429_exhausted_retries(self, db: CveDatabase) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(429, text="rate limited")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = CveSync(db, client=client)
        result = await sync.sync("nvd")

        assert result.error is not None
        # 1 initial + 3 retries = 4 calls
        assert calls["n"] == 4


# ---------------------------------------------------------------------------
# Helper function tests
# ---------------------------------------------------------------------------


class TestParseGithubRange:
    def test_wildcard(self) -> None:
        assert _parse_github_range("*") == ("", "")
        assert _parse_github_range("") == ("", "")

    def test_exact(self) -> None:
        assert _parse_github_range("= 1.2.3") == ("1.2.3", "1.2.3.0")

    def test_range(self) -> None:
        assert _parse_github_range(">= 1.2.3 < 2.0.0") == ("1.2.3", "2.0.0")

    def test_open_ended(self) -> None:
        assert _parse_github_range(">= 1.2.3") == ("1.2.3", "")
        assert _parse_github_range("< 2.0.0") == ("", "2.0.0")

    def test_bare_version(self) -> None:
        assert _parse_github_range("1.2.3") == ("1.2.3", "1.2.3.0")

    def test_less_equal(self) -> None:
        assert _parse_github_range("<= 1.2.3") == ("", "1.2.3.0")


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
