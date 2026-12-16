"""GitHub Advisory feed sync tests (wess/db/sync/)."""

from __future__ import annotations

import sqlite3
from typing import TYPE_CHECKING

import httpx
import pytest
from builders import gh_advisory
from helpers import make_sync

from wess.db.models import CveDatabase
from wess.db.sync.github import map_github_advisory
from wess.db.sync.parsing import _parse_github_range

if TYPE_CHECKING:
    from conftest import MockHttp


# ---------------------------------------------------------------------------
# GitHub Advisory sync tests
# ---------------------------------------------------------------------------


class TestGithubSync:
    async def test_single_page(self, db: CveDatabase, mock_http: MockHttp) -> None:
        advs = [gh_advisory("CVE-2024-0001", "express", "npm", ">= 4.0.0, < 4.18.0", "high", 7.5)]

        def handler(_request: httpx.Request) -> httpx.Response:
            # The real API returns a bare top-level JSON array.
            return httpx.Response(200, json=advs)

        client = mock_http(handler)
        sync = make_sync(db, client)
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

    async def test_pagination_via_link_header(self, db: CveDatabase, mock_http: MockHttp) -> None:
        page1 = [gh_advisory("CVE-2024-0001", "express", "npm", "*")]
        page2 = [gh_advisory("CVE-2024-0002", "lodash", "npm", "*")]

        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                # Pagination cursor arrives via the HTTP Link header, not the body.
                return httpx.Response(
                    200,
                    json=page1,
                    headers={"Link": '<https://api.github.com/advisories?page=2>; rel="next"'},
                )
            return httpx.Response(200, json=page2)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.fetched == 2
        assert result.pages == 2
        assert db.count_cves() == 2

    async def test_advisory_without_cve_cached_under_ghsa_id(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """Advisories with no CVE id yet are still useful; cache them by GHSA id."""
        adv = {
            "cve_id": None,
            "ghsa_id": "GHSA-yyyy-yyyy-yyyy",
            "identifiers": [{"value": "GHSA-yyyy-yyyy-yyyy", "type": "GHSA"}],
            "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "x"}, "vulnerable_version_range": "*"}],
            "severity": "low",
            "summary": "No CVE",
        }

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.fetched == 1
        assert result.inserted == 1
        row = db._conn.execute("SELECT cve_id, ghsa_id FROM server_cves").fetchone()
        assert row["cve_id"] == "GHSA-yyyy-yyyy-yyyy"
        assert row["ghsa_id"] == "GHSA-yyyy-yyyy-yyyy"

    async def test_cvss_score_falls_back_to_severity(self, db: CveDatabase, mock_http: MockHttp) -> None:
        # cvss_v3.score of 0.0 means "no score" — the severity label must be used.
        adv = gh_advisory("CVE-2024-0001", "express", "npm", "*", "high")
        adv["cvss_severities"] = {"cvss_v3": {"vector_string": None, "score": 0.0}}

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.inserted == 1
        rows = db.lookup_cves("npm/express", "1.0.0")
        assert len(rows) == 1
        assert rows[0].cvss_score == 7.5

    async def test_advisory_enrichment_fields(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """CWE pair, EPSS pair, first patched version and html_url are captured."""
        adv = gh_advisory("CVE-2024-0001", "express", "npm", ">= 4.0.0, < 4.18.0", "high", 7.5)
        adv["cwes"] = [{"cwe_id": "CWE-79", "name": "Cross-site Scripting"}]
        adv["epss"] = {"percentage": 0.94, "percentile": 0.99}
        adv["html_url"] = "https://github.com/advisories/GHSA-xxxx-xxxx-xxxx"
        adv["vulnerabilities"][0]["first_patched_version"] = "4.18.2"

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.inserted == 1
        rows = db.lookup_cves("npm/express", "4.17.0")
        assert len(rows) == 1
        assert rows[0].cwe_id == "CWE-79"
        assert rows[0].cwe_name == "Cross-site Scripting"
        assert rows[0].epss_score == 0.94
        assert rows[0].epss_percentile == 0.99
        assert rows[0].fixed_version == "4.18.2"
        assert rows[0].references == ("https://github.com/advisories/GHSA-xxxx-xxxx-xxxx",)

    async def test_cvss_v4_used_when_v3_score_zero(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """GHSA ships a zeroed cvss_v3 for some advisories with a real cvss_v4."""
        adv = gh_advisory("CVE-2024-0001", "express", "npm", "*", "high")
        adv["cvss_severities"] = {
            "cvss_v3": {"vector_string": None, "score": 0.0},
            "cvss_v4": {
                "vector_string": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
                "score": 6.9,
            },
        }

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.inserted == 1
        rows = db.lookup_cves("npm/express", "1.0.0")
        assert len(rows) == 1
        assert rows[0].cvss_score == 6.9
        assert rows[0].cvss_vector == "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"

    async def test_withdrawn_advisory_skipped(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """Withdrawn advisories were retracted upstream; keep them out of the cache."""
        adv = gh_advisory("CVE-2024-0001", "express", "npm", "*", "high", 7.5)
        adv["withdrawn_at"] = "2024-06-01T00:00:00Z"

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.fetched == 1
        assert result.inserted == 0
        assert db.count_cves() == 0

    async def test_http_error(self, db: CveDatabase, mock_http: MockHttp) -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="error")

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.error is not None
        assert "GitHub Advisory sync failed on page 1 (HTTP 500)" in result.error

    async def test_db_lock_error_becomes_source_error(
        self, db: CveDatabase, mock_http: MockHttp, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ``database is locked`` upsert (a second writer holding the
        cache) fails the source as a clean Sync Result error with the resume
        hint, instead of crashing through ``asyncio.gather``
        (docs/parallel-sync-scan.md §4.3)."""
        advs = [gh_advisory("CVE-2024-0001", "express", "npm", ">= 4.0.0, < 4.18.0", "high", 7.5)]

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=advs)

        def locked(_rows: list) -> int:
            raise sqlite3.OperationalError("database is locked")

        monkeypatch.setattr(db, "upsert_cves", locked)
        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("github-advisory")

        assert result.error is not None
        assert "GitHub Advisory sync failed on page 1" in result.error
        assert "database is locked" in result.error
        assert db.get_sync_state("github-advisory") is None  # not stamped completed

    async def test_resume_from_stored_cursor(self, db: CveDatabase, mock_http: MockHttp) -> None:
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
                json=[gh_advisory("CVE-2024-0002", "lodash", "npm", "*")],
                headers={"Link": f'<{url1}>; rel="prev"'},
            )

        client = mock_http(handler)
        sync = make_sync(db, client)
        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(source: str, page: int, total: int | None, done: bool) -> None:
            calls.append((source, page, total, done))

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

    async def test_resume_error_names_real_page(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """After a resume, a failing page is reported with its real number."""
        url2 = "https://api.github.com/advisories?per_page=100&page=2"
        db.set_resume_point("github-advisory", None, url2)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="error")

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.error is not None
        assert "GitHub Advisory sync failed on page 2 (HTTP 500)" in result.error

    async def test_resume_from_after_token_cursor(self, db: CveDatabase, mock_http: MockHttp) -> None:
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
                json=[gh_advisory("CVE-2024-0002", "lodash", "npm", "*")],
                headers={"Link": f'<{url1}>; rel="prev"'},
            )

        client = mock_http(handler)
        sync = make_sync(db, client)
        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(source: str, page: int, total: int | None, done: bool) -> None:
            calls.append((source, page, total, done))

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

    async def test_resume_after_token_page_counter_advances(self, db: CveDatabase, mock_http: MockHttp) -> None:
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
                json=[gh_advisory("CVE-2024-0006", "requests", "npm", "*")],
                headers={"Link": f'<{url1}>; rel="prev"'},
            )

        client = mock_http(handler)
        sync = make_sync(db, client)
        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(source: str, page: int, total: int | None, done: bool) -> None:
            calls.append((source, page, total, done))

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

    def test_greater_than_approximated_as_gte(self) -> None:
        # Documented approximation: the cache's lower bound is always
        # inclusive, so "> 1.2.3" maps to ("1.2.3", "", False).
        assert _parse_github_range("> 1.2.3") == ("1.2.3", "", False)

    def test_bare_version(self) -> None:
        assert _parse_github_range("1.2.3") == ("1.2.3", "1.2.3", True)

    def test_less_equal(self) -> None:
        assert _parse_github_range("<= 1.2.3") == ("", "1.2.3", True)

    def test_comma_separated(self) -> None:
        # The real API separates constraints with ", " (e.g. ">= 0.4.4, < 0.28.0").
        assert _parse_github_range(">= 0.4.4, < 0.28.0") == ("0.4.4", "0.28.0", False)
        assert _parse_github_range(">= 2.0.0, <= 2.7.5") == ("2.0.0", "2.7.5", True)
        assert _parse_github_range(">= 4.0.0, < 4.3.1") == ("4.0.0", "4.3.1", False)

    def test_trailing_operator_is_ignored(self) -> None:
        # An operator token with no version after it cannot widen the
        # range: it is skipped, the bare version stands.
        assert _parse_github_range("1.2.3 >=") == ("1.2.3", "1.2.3", True)

    def test_unknown_token_is_ignored(self) -> None:
        # A token that is neither a version nor an operator ("junk") is
        # skipped rather than crashing or widening the range.
        assert _parse_github_range("1.2.3 junk") == ("1.2.3", "1.2.3", True)


# ---------------------------------------------------------------------------
# Gap-closure tests (CVE-CACHE-GAP-ANALYSIS.md §6.2)
# ---------------------------------------------------------------------------


class TestGithubMultiPackage:
    """Gap 8: one advisory with multiple vulnerabilities[] → multiple rows."""

    async def test_multi_package_advisory(self, db: CveDatabase, mock_http: MockHttp) -> None:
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

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.inserted == 2
        assert db.count_cves() == 2
        express = db.lookup_cves("npm/express", "4.17.0")
        # The GitHub "pip" token normalizes to the OSV canonical spelling.
        requests = db.lookup_cves("PyPI/requests", "2.27.0")
        assert len(express) == 1
        assert len(requests) == 1
        assert express[0].ecosystem == "npm"
        assert requests[0].ecosystem == "PyPI"
        assert express[0].severity_label == "HIGH"


# ---------------------------------------------------------------------------
# Resume=False and mapping/error edge cases
# ---------------------------------------------------------------------------


class TestGithubResumeFalse:
    """``resume=False`` discards the stored checkpoint before the first page."""

    async def test_resume_false_clears_stored_checkpoint(self, db: CveDatabase, mock_http: MockHttp) -> None:
        url2 = "https://api.github.com/advisories?per_page=100&after=TOKEN_PAGE2"
        db.set_resume_point("github-advisory", 1, url2)

        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(200, json=[gh_advisory("CVE-2024-0002", "lodash", "npm", "*")])

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("github-advisory", resume=False)

        assert result.error is None
        # The first request is the seed URL, not the stored cursor.
        assert seen == ["https://api.github.com/advisories?per_page=100"]
        assert db.get_resume_point("github-advisory") is None


class TestGithubErrorShape:
    """JSON-shape and connection-error paths in the sync loop."""

    async def test_non_list_json_sets_error(self, db: CveDatabase, mock_http: MockHttp) -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            # A bare object instead of the array the loop expects.
            return httpx.Response(200, json={"message": "Bad Request"})

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("github-advisory")

        assert result.error == "GitHub Advisory returned unexpected JSON"
        assert result.fetched == 0

    async def test_non_dict_advisory_is_skipped(self, db: CveDatabase, mock_http: MockHttp) -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json=[gh_advisory("CVE-2024-0001", "express", "npm", ">= 1.0.0"), "not-a-dict"],
            )

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("github-advisory")

        assert result.error is None
        assert result.fetched == 2  # the malformed entry counts as fetched…
        assert result.inserted == 1  # …but produces no row
        assert db.count_cves() == 1

    async def test_connection_error_reports_no_status_suffix(self, db: CveDatabase, mock_http: MockHttp) -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused")

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("github-advisory")

        assert result.error is not None
        assert "GitHub Advisory sync failed on page 1" in result.error
        assert "(HTTP" not in result.error  # no status to report for a connection error


class TestGithubMappingEdges:
    """Direct advisory-mapping edge cases the sync loop relies on."""

    def test_identifiers_fallback_supplies_cve_id(self) -> None:
        adv = {
            "ghsa_id": "GHSA-xxxx-xxxx-xxxx",
            "identifiers": [{"type": "CVE", "value": "CVE-2024-0001"}],
            "severity": "high",
            "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "express"}, "vulnerable_version_range": ">= 1.0.0"}],
        }
        rows = map_github_advisory(adv)
        assert len(rows) == 1
        assert rows[0].cve_id == "CVE-2024-0001"
        assert rows[0].ghsa_id == "GHSA-xxxx-xxxx-xxxx"

    def test_no_id_at_all_returns_empty(self) -> None:
        adv = {"vulnerabilities": [{"package": {"ecosystem": "npm", "name": "express"}}]}
        assert map_github_advisory(adv) == []

    def test_no_vulnerabilities_returns_empty(self) -> None:
        adv = {"cve_id": "CVE-2024-0001", "ghsa_id": "GHSA-xxxx-xxxx-xxxx", "vulnerabilities": []}
        assert map_github_advisory(adv) == []

    def test_package_name_missing_skips_entry(self) -> None:
        adv = {
            "cve_id": "CVE-2024-0001",
            "ghsa_id": "GHSA-xxxx-xxxx-xxxx",
            "vulnerabilities": [
                {"package": {"ecosystem": "npm"}, "vulnerable_version_range": ">= 1.0.0"},
                {"package": {"ecosystem": "npm", "name": "lodash"}, "vulnerable_version_range": ">= 1.0.0"},
            ],
        }
        rows = map_github_advisory(adv)
        assert len(rows) == 1
        assert rows[0].package_name == "lodash"

    def test_explicit_null_fields_do_not_crash(self) -> None:
        # Explicit JSON nulls where the schema allows them must be treated
        # as absent (``.get``'s default does not cover ``None``).
        adv = {
            "cve_id": None,
            "ghsa_id": "GHSA-xxxx-xxxx-xxxx",
            "identifiers": None,
            "severity": None,
            "summary": None,
            "description": None,
            "published_at": None,
            "created_at": None,
            "vulnerabilities": [
                {"package": None, "vulnerable_version_range": None},
                {"package": {"ecosystem": "pip", "name": "requests"}, "vulnerable_version_range": ">= 1.0.0"},
            ],
        }
        rows = map_github_advisory(adv)
        # The package-less entry is skipped; the rest maps with nulls treated
        # as absent, and cve_id falls back to the GHSA id.
        assert len(rows) == 1
        assert rows[0].cve_id == "GHSA-xxxx-xxxx-xxxx"
        assert rows[0].product == "PyPI/requests"
        assert rows[0].severity_label is None
        assert rows[0].cvss_score is None
        assert rows[0].description == ""
        assert rows[0].published_date == ""

    def test_ecosystem_normalized_to_osv_spelling(self) -> None:
        # GitHub tokens and OSV canonical names are different vocabularies
        # for the same registries; the mapper normalizes so the same
        # package-CVE collides on (cve_id, product) across the two feeds.
        rows = map_github_advisory(gh_advisory("CVE-2024-0001", "requests", "pip", ">= 2.27.0"))
        assert rows[0].product == "PyPI/requests"
        assert rows[0].ecosystem == "PyPI"


class TestGithubPageGuard:
    """One structurally broken advisory must cost one record, not the whole
    feed: the loop skips it with a warning and keeps the valid rows."""

    async def test_malformed_advisory_skipped_valid_rows_upsert(
        self, db: CveDatabase, mock_http: MockHttp, sync_logs: list[str]
    ) -> None:
        advs = [
            gh_advisory("CVE-2024-0001", "express", "npm", ">= 4.0.0"),
            # "vulnerabilities" as a string: iterating it yields characters,
            # whose .get crashes the mapper — the loop-level guard catches it.
            {"cve_id": "CVE-2024-0002", "ghsa_id": "GHSA-2222-2222-2222", "vulnerabilities": "not-a-list"},
            "not-a-dict",  # skipped silently by the non-dict guard
        ]

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=advs)

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("github-advisory")

        assert result.error is None
        assert result.fetched == 3
        assert result.inserted == 1
        assert db.count_cves() == 1
        assert any("malformed GitHub advisory" in message for message in sync_logs)
