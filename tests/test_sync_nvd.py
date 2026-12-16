"""NVD feed sync tests (wess/db/sync/)."""

from __future__ import annotations

import re
import sqlite3
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from builders import nvd_page, nvd_vuln, nvd_vuln_multi_product
from helpers import ENGINE_CONFIG, feed_settings, make_sync

from wess.db.models import CveDatabase
from wess.db.sync.nvd import _extract_cpe_ranges, map_nvd_vuln
from wess.db.sync.parsing import _first_nvd_cwe, _pick_nvd_cvss

if TYPE_CHECKING:
    from conftest import MockHttp


# ---------------------------------------------------------------------------
# NVD sync tests
# ---------------------------------------------------------------------------


class TestNvdSync:
    async def test_single_page(self, db: CveDatabase, mock_http: MockHttp) -> None:
        vulns = [nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49", 9.8, "RCE")]
        page = nvd_page(vulns, total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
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

    async def test_multiple_pages(self, db: CveDatabase, mock_http: MockHttp) -> None:
        # A small configured page size exercises pagination with a few items.
        page1 = nvd_page(
            [nvd_vuln(f"CVE-2024-{i:04d}", "apache", "http-server", "2.4.49") for i in range(3)],
            total=5,
        )
        page2 = nvd_page(
            [nvd_vuln(f"CVE-2024-{i:04d}", "apache", "http-server", "2.4.49") for i in range(3, 5)],
            total=5,
        )

        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(200, json=page1 if calls["n"] == 1 else page2)

        client = mock_http(handler)
        sync = make_sync(db, client, feed=feed_settings({"nvd": {"page_size": 3}}))
        result = await sync.sync("nvd")

        assert result.error is None
        assert result.fetched == 5
        assert result.inserted == 5
        assert result.pages == 2
        assert db.count_cves() == 5

    async def test_cve_without_cpe_skipped(self, db: CveDatabase, mock_http: MockHttp) -> None:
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
        page = nvd_page([vuln_no_cpe], total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.fetched == 1
        assert result.inserted == 0
        assert db.count_cves() == 0

    async def test_cpe_with_version_range(self, db: CveDatabase, mock_http: MockHttp) -> None:
        vuln = {
            "cve": {
                "id": "CVE-2024-0002",
                "published": "2024-01-01",
                "lastModified": "2024-01-01",
                "descriptions": [{"lang": "en", "value": "Range vuln"}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}]},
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
        page = nvd_page([vuln], total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        assert rows[0].version_min == "2.4.0"
        assert rows[0].version_max == "2.4.50"

    async def test_cpe_criteria_field_parsed(self, db: CveDatabase, mock_http: MockHttp) -> None:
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
        page = nvd_page([vuln], total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("eric_allman sendmail", "5.58")
        assert len(rows) == 1
        # Exact CPE (no range) → vmin == vmax (exact-match convention).
        assert rows[0].version_min == "5.58"
        assert rows[0].version_max == "5.58"
        # A newer version does NOT match an exact-match row.
        assert db.lookup_cves("eric_allman sendmail", "5.59") == []

    async def test_http_error_sets_error_field(self, db: CveDatabase, mock_http: MockHttp) -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="Internal Server Error")

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is not None
        # The error message names the failing page and the HTTP status.
        assert "NVD sync failed on page 1 (HTTP 500)" in result.error
        assert db.count_cves() == 0

    async def test_db_lock_error_becomes_source_error(
        self, db: CveDatabase, mock_http: MockHttp, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ``database is locked`` upsert (a second writer holding the
        cache) fails the source as a clean Sync Result error with the resume
        hint, instead of crashing through ``asyncio.gather``
        (docs/parallel-sync-scan.md §4.3)."""
        page = nvd_page([nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        def locked(_rows: Any) -> int:
            raise sqlite3.OperationalError("database is locked")

        monkeypatch.setattr(db, "upsert_cves", locked)
        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("nvd")

        assert result.error is not None
        assert "NVD sync failed on page 1" in result.error
        assert "database is locked" in result.error
        assert db.get_sync_state("nvd") is None  # not stamped completed

    async def test_progress_callback(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(source: str, page: int, total: int | None, done: bool) -> None:
            calls.append((source, page, total, done))

        vulns = [nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")]
        page = nvd_page(vulns, total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        await sync.sync("nvd", progress=progress)

        # One call before the download (done=False, total unknown) and one
        # after the page is fetched and upserted (done=True, total known).
        assert calls == [
            ("nvd", 1, None, False),
            ("nvd", 1, 1, True),
        ]

    async def test_real_api_cvss_cwe_and_references_extracted(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """API 2.0 ships ``baseScore``/``baseSeverity``/``vectorString`` (not ``score``).

        A Secondary metric must not override the Primary one; the CWE id and
        the ranked, deduped reference URLs must be stored.
        """
        vuln = nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49", 6.1)
        vuln["cve"]["metrics"] = {
            "cvssMetricV31": [
                {
                    "type": "Secondary",
                    "cvssData": {"baseScore": 9.9, "baseSeverity": "CRITICAL", "vectorString": "SECONDARY"},
                },
                {
                    "type": "Primary",
                    "cvssData": {
                        "baseScore": 6.1,
                        "baseSeverity": "MEDIUM",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    },
                },
            ]
        }
        vuln["cve"]["weaknesses"] = [
            {"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-79"}]}
        ]
        vuln["cve"]["references"] = [
            {"source": "someone@example.com", "url": "https://bug.example/1"},
            {"source": "nvd@nist.gov", "url": "https://bug.example/1", "tags": ["Exploit"]},
            {"source": "cert@example.com", "url": "https://cert.example/advisory", "tags": ["Vendor Advisory"]},
        ]
        page = nvd_page([vuln], total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        # Primary wins over the Secondary entry that came first.
        assert rows[0].cvss_score == 6.1
        assert rows[0].severity_label == "MEDIUM"
        assert rows[0].cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        assert rows[0].cwe_id == "CWE-79"
        # Tagged URLs rank first; the duplicate untagged copy is dropped.
        assert rows[0].references == ("https://cert.example/advisory", "https://bug.example/1")

    async def test_cvss_v2_fallback_uses_wrapper_severity(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """V2 metrics carry ``baseSeverity`` on the wrapper, not inside cvssData."""
        vuln = nvd_vuln("CVE-2024-0002", "apache", "http-server", "2.4.49", 6.8)
        vuln["cve"]["metrics"] = {"cvssMetricV2": [{"baseSeverity": "HIGH", "cvssData": {"baseScore": 6.8}}]}
        page = nvd_page([vuln], total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert rows[0].cvss_score == 6.8
        assert rows[0].severity_label == "HIGH"

    async def test_rejected_cve_skipped(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """Rejected CVEs are noise; they must not enter the cache."""
        vuln = nvd_vuln("CVE-2024-0003", "apache", "http-server", "2.4.49", 5.0)
        vuln["cve"]["vulnStatus"] = "Rejected"
        page = nvd_page([vuln], total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.fetched == 1
        assert result.inserted == 0
        assert db.count_cves() == 0

    async def test_cwe_placeholder_values_not_stored(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """``NVD-CWE-Other`` / ``NVD-CWE-noinfo`` are placeholders, not CWE ids."""
        vuln = nvd_vuln("CVE-2024-0004", "apache", "http-server", "2.4.49", 5.0)
        vuln["cve"]["weaknesses"] = [
            {"source": "nvd@nist.gov", "type": "Secondary", "description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]}
        ]
        page = nvd_page([vuln], total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert rows[0].cwe_id is None

    async def test_references_capped_and_deduped(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """NVD lists dozens of duplicate-laden URLs; keep the cap and dedupe."""
        vuln = nvd_vuln("CVE-2024-0005", "apache", "http-server", "2.4.49", 5.0)
        refs = [{"source": f"s{i}@example.com", "url": f"https://src{i}.example.com/x"} for i in range(30)]
        refs.append({"source": "dup@example.com", "url": "https://src0.example.com/x"})
        vuln["cve"]["references"] = refs
        page = nvd_page([vuln], total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert rows[0].references == tuple(f"https://src{i}.example.com/x" for i in range(10))


# ---------------------------------------------------------------------------
# Gap-closure tests (CVE-CACHE-GAP-ANALYSIS.md §6.2)
# ---------------------------------------------------------------------------


class TestMultiProductNvd:
    """Gap 2: one CVE with multiple vulnerable CPEs → multiple rows."""

    async def test_multi_product_cve_creates_multiple_rows(self, db: CveDatabase, mock_http: MockHttp) -> None:
        vulns = [nvd_vuln_multi_product("CVE-2024-0001")]
        page = nvd_page(vulns, total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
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


class TestVersionEndIncluding:
    """Gap 5: versionEndIncluding sets the inclusive flag."""

    async def test_inclusive_upper_bound(self, db: CveDatabase, mock_http: MockHttp) -> None:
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
        page = nvd_page([vuln], total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        await sync.sync("nvd")

        # 2.4.50 IS vulnerable (inclusive upper bound).
        assert len(db.lookup_cves("apache http-server", "2.4.50")) == 1
        # 2.4.51 is NOT.
        assert db.lookup_cves("apache http-server", "2.4.51") == []


# ---------------------------------------------------------------------------
# Incremental runs and direct mapper edge cases
# ---------------------------------------------------------------------------


class TestNvdIncremental:
    """Incremental passes (a stored ``last_mod_date``): the documented
    ``lastModStartDate``/``lastModEndDate`` window goes on the wire, the
    stale full-pass checkpoint is ignored, and the stored cursor advances
    to the newest record in the page."""

    async def test_sends_last_mod_window_params(self, db: CveDatabase, mock_http: MockHttp) -> None:
        # NVD 2.0 documents the last-modified filter as the pair
        # lastModStartDate/lastModEndDate; the old single "lastModDate" is
        # not a documented parameter and the API ignores it (an
        # "incremental" pass would re-download the whole corpus).
        db.set_sync_state("nvd", "2024-05-01T00:00:00", "2024-05-01T00:00:00")

        seen: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return httpx.Response(200, json=nvd_page([], total=0))

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("nvd")
        assert result.error is None
        assert seen
        params = seen[0].url.params
        assert params["lastModStartDate"] == "2024-05-01T00:00:00"
        assert "lastModDate" not in params
        # Extended ISO-8601 with milliseconds and Z — the documented format.
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", params["lastModEndDate"])

    async def test_stale_checkpoint_ignored(self, db: CveDatabase, mock_http: MockHttp) -> None:
        # The checkpoint belongs to the last full pass; an incremental run
        # starts from page 1, not from the checkpointed index.
        db.set_resume_point("nvd", 2, None)
        db.set_sync_state("nvd", "2024-05-01T00:00:00", "2024-05-01T00:00:00")

        seen: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return httpx.Response(200, json=nvd_page([], total=0))

        sync = make_sync(db, mock_http(handler))
        await sync.sync("nvd")
        assert seen
        assert seen[0].url.params["startIndex"] == "0"
        assert db.get_resume_point("nvd") is None

    async def test_incremental_pages_never_checkpoint(self, db: CveDatabase, mock_http: MockHttp) -> None:
        # A full pass checkpoints every page so a crash resumes mid-feed.
        # An incremental pass never does: its result set is a moving
        # last-modified window, so a stored page index would promise the
        # wrong page on the next run.
        db.set_sync_state("nvd", "2024-05-01T00:00:00", "2024-05-01T00:00:00")
        page_size = ENGINE_CONFIG.cache.sync.nvd.page_size
        total = 2 * page_size
        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                page = nvd_page([nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=total)
            else:
                page = nvd_page([], total=total)
            return httpx.Response(200, json=page)

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("nvd")
        assert result.error is None
        assert calls["n"] == 2  # both pages fetched
        assert db.get_resume_point("nvd") is None

    async def test_advances_last_modified_cursor(self, db: CveDatabase, mock_http: MockHttp) -> None:
        db.set_sync_state("nvd", "2024-05-01T00:00:00", "2024-05-01T00:00:00")
        page = nvd_page(
            [nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49", last_modified="2024-06-15T00:00:00")],
            total=1,
        )

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        sync = make_sync(db, mock_http(handler))
        await sync.sync("nvd")

        state = db.get_sync_state("nvd")
        assert state is not None
        assert state[1] == "2024-06-15T00:00:00"

    async def test_non_object_json_sets_error(self, db: CveDatabase, mock_http: MockHttp) -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            # A JSON array instead of the object the sync loop expects.
            return httpx.Response(200, json=["not", "the", "nvd", "object"])

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("nvd")

        assert result.error == "NVD returned non-object JSON"
        assert result.fetched == 0


class TestNvdFreshPass:
    """``--fresh`` (``resume=False``) forces a full pass even when the
    stored sync state carries an incremental bound: no last-modified
    window on the wire, the corpus re-downloads from page 1, the bound is
    re-established from what the pass sees, and the full pass stays
    resumable — its per-page checkpoints are written like any full pass's."""

    async def test_fresh_ignores_the_stored_last_mod_bound(self, db: CveDatabase, mock_http: MockHttp) -> None:
        db.set_sync_state("nvd", "2024-05-01T00:00:00", "2024-06-01T00:00:00")
        page = nvd_page(
            [nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49", last_modified="2024-06-15T00:00:00")],
            total=1,
        )

        seen: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return httpx.Response(200, json=page)

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("nvd", resume=False)

        assert result.error is None
        assert seen
        params = seen[0].url.params
        # The incremental window is bypassed: a full corpus pass.
        assert "lastModStartDate" not in params
        assert "lastModEndDate" not in params
        assert params["startIndex"] == "0"
        # The full pass upserts what it re-downloaded, and the stored bound
        # advances to the newest record this pass saw (not the stale one).
        assert len(db.lookup_cves("apache http-server", "2.4.49")) == 1
        state = db.get_sync_state("nvd")
        assert state is not None
        assert state[1] == "2024-06-15T00:00:00"

    async def test_fresh_full_pass_writes_resume_checkpoints(self, db: CveDatabase, mock_http: MockHttp) -> None:
        # Two pages at page_size=1: page 1 upserts, page 2 exhausts its
        # retries on a 5xx.  A full pass checkpoints per page, so the
        # interrupted fresh run must be resumable from startIndex=1.
        db.set_sync_state("nvd", "2024-05-01T00:00:00", "2024-06-01T00:00:00")
        feed = feed_settings({"nvd": {"page_size": 1}})

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.params["startIndex"] == "0":
                return httpx.Response(200, json=nvd_page([nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=2))
            return httpx.Response(500)

        sync = make_sync(db, mock_http(handler), feed=feed)
        result = await sync.sync("nvd", resume=False)

        assert result.error is not None
        assert db.count_cves() == 1  # page 1 landed before the failure
        point = db.get_resume_point("nvd")
        assert point is not None
        assert point[0] == 1


class TestNvdMappingEdges:
    """Direct mapper/CPE-extraction edge cases the sync loop relies on."""

    @staticmethod
    def _cve(
        cpe_entries: list[dict[str, Any]],
        *,
        id_: str = "CVE-2024-0001",
        descriptions: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        return {
            "id": id_,
            "published": "2024-01-01T00:00:00",
            "lastModified": "2024-06-01T00:00:00",
            "descriptions": descriptions if descriptions is not None else [{"lang": "en", "value": "Test"}],
            "metrics": {},
            "configurations": [{"nodes": [{"cpeMatch": cpe_entries}]}],
        }

    def test_skips_entry_without_cve_object(self) -> None:
        assert map_nvd_vuln({}, 5) == []
        assert map_nvd_vuln({"cve": "not-a-dict"}, 5) == []

    def test_skips_entry_without_id(self) -> None:
        assert map_nvd_vuln({"cve": {"id": ""}}, 5) == []

    def test_description_falls_back_when_no_en_desc(self) -> None:
        cve = self._cve(
            [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:http-server:2.4.49:-:*:*:*:*:*:*"}],
            descriptions=[{"lang": "fr", "value": "vendeur"}],
        )
        rows = map_nvd_vuln({"cve": cve}, 5)
        assert len(rows) == 1
        # A non-English description is not substituted for the English one.
        assert rows[0].description == ""

    def test_skips_non_vulnerable_cpe_entry(self) -> None:
        cve = self._cve([{"vulnerable": False, "criteria": "cpe:2.3:a:apache:http-server:2.4.49:-:*:*:*:*:*:*"}])
        assert _extract_cpe_ranges(cve) == []

    def test_skips_short_cpe_uri(self) -> None:
        cve = self._cve([{"vulnerable": True, "criteria": "cpe:2.3:a:apache"}])
        assert _extract_cpe_ranges(cve) == []

    def test_skips_wildcard_vendor_or_product(self) -> None:
        cve = self._cve([{"vulnerable": True, "criteria": "cpe:2.3:a:*:http-server:2.4.49:-:*:*:*:*:*:*"}])
        assert _extract_cpe_ranges(cve) == []
        cve = self._cve([{"vulnerable": True, "criteria": "cpe:2.3:a:apache:*:2.4.49:-:*:*:*:*:*:*"}])
        assert _extract_cpe_ranges(cve) == []

    def test_wildcard_version_is_unbounded(self) -> None:
        cve = self._cve([{"vulnerable": True, "criteria": "cpe:2.3:a:apache:http-server:*:-:*:*:*:*:*:*"}])
        rows = _extract_cpe_ranges(cve)
        assert len(rows) == 1
        assert rows[0][0] == "apache http-server"
        assert rows[0][1] == ""
        assert rows[0][2] == ""

    def test_start_only_range_is_unbounded_above(self) -> None:
        cve = self._cve(
            [
                {
                    "vulnerable": True,
                    "criteria": "cpe:2.3:a:apache:http-server:2.4.49:-:*:*:*:*:*:*",
                    "versionStartIncluding": "2.4.40",
                }
            ]
        )
        rows = _extract_cpe_ranges(cve)
        assert len(rows) == 1
        assert rows[0][1] == "2.4.40"
        assert rows[0][2] == ""

    def test_duplicate_range_key_deduped(self) -> None:
        entry = {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http-server:2.4.49:-:*:*:*:*:*:*"}
        cve = self._cve([entry, entry])
        assert len(_extract_cpe_ranges(cve)) == 1

    def test_explicit_null_fields_do_not_crash(self) -> None:
        # The API may send explicit nulls where the schema allows them; the
        # mapper treats them as absent instead of crashing (``.get``'s
        # default does not cover ``None``).
        cve = {
            "id": "CVE-2024-0001",
            "published": None,
            "lastModified": "2024-06-01T00:00:00",
            "descriptions": None,
            "metrics": None,
            "weaknesses": None,
            "references": None,
            "configurations": [
                {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:http-server:2.4.49:-:*:*:*:*:*:*"}]}]}
            ],
        }
        rows = map_nvd_vuln({"cve": cve}, 5)
        assert len(rows) == 1
        assert rows[0].description == ""
        assert rows[0].cvss_score is None
        assert rows[0].cwe_id is None
        assert rows[0].references == ()
        assert rows[0].published_date == ""

    def test_first_cwe_guards_non_string_values(self) -> None:
        # The OSV twin isinstance-guards both paths; a non-string value or a
        # null description list must not crash the NVD extraction.
        assert _first_nvd_cwe([{"description": [{"value": 42}]}]) is None
        assert _first_nvd_cwe([{"description": None}]) is None
        assert _first_nvd_cwe([{"description": [{"value": "CWE-79"}, {"value": "CWE-89"}]}]) == "CWE-79"


class TestPickNvdCvss:
    """The docstring contract: the newest CVSS version the CVE carries wins
    overall — V40 before V31, even when V31 is the Primary entry."""

    def test_v40_wins_over_v31(self) -> None:
        metrics = {
            "cvssMetricV31": [
                {"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}}
            ],
            "cvssMetricV40": [
                {"type": "Secondary", "cvssData": {"baseScore": 9.1, "baseSeverity": "CRITICAL", "vectorString": "CVSS:4.0/AV:N"}}
            ],
        }
        assert _pick_nvd_cvss(metrics) == (9.1, "CRITICAL", "CVSS:4.0/AV:N")

    def test_v31_when_no_v40(self) -> None:
        metrics = {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}]}
        assert _pick_nvd_cvss(metrics) == (7.5, None, None)

    def test_empty_metrics(self) -> None:
        assert _pick_nvd_cvss({}) == (None, None, None)


class TestNvdPageGuard:
    """One malformed page entry must cost one record, not the whole feed:
    the loop skips it with a warning and keeps the valid rows."""

    async def test_malformed_entry_skipped_valid_rows_upsert(
        self, db: CveDatabase, mock_http: MockHttp, sync_logs: list[str]
    ) -> None:
        vulns: list[Any] = [
            nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49"),
            42,  # not an entry at all — the non-dict guard skips it silently
            {"cve": {"id": "CVE-2024-0002", "descriptions": None, "configurations": ["not-a-dict"]}},
            nvd_vuln("CVE-2024-0003", "apache", "http-server", "2.4.50"),
        ]

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=nvd_page(vulns, total=len(vulns)))

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("nvd")

        assert result.error is None
        assert result.fetched == 4
        assert result.inserted == 2
        assert db.count_cves() == 2
        assert any("malformed NVD entry" in message for message in sync_logs)


class TestNvdCursorStatic:
    """The stored cursor must not move when the page holds no newer record."""

    async def test_cursor_stays_when_no_newer_record(self, db: CveDatabase, mock_http: MockHttp) -> None:
        db.set_sync_state("nvd", "2024-05-01T00:00:00", "2024-05-01T00:00:00")
        page = nvd_page(
            [nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49", last_modified="2024-05-01T00:00:00")],
            total=1,
        )

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        sync = make_sync(db, mock_http(handler))
        await sync.sync("nvd")

        state = db.get_sync_state("nvd")
        assert state is not None
        assert state[1] == "2024-05-01T00:00:00"
