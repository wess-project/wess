"""OSV feed sync tests (wess/db/sync/)."""

from __future__ import annotations

import io
import json
import sqlite3
import zipfile
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from builders import osv_record, osv_zip
from helpers import SYNC_CAP, feed_settings, make_sync

from wess.db.models import CveDatabase
from wess.db.sync.base import OSV_UPSERT_CHUNK_ROWS, _humanize_wait
from wess.db.sync.osv import map_osv_vuln
from wess.db.sync.parsing import _first_osv_cwe, _osv_range_bounds, _osv_reference_urls

if TYPE_CHECKING:
    from conftest import MockHttp


# ---------------------------------------------------------------------------
# OSV sync tests
# ---------------------------------------------------------------------------


class TestOsvSync:
    """OSV per-ecosystem dump sync (``ecosystems.txt`` + ``all.zip`` files)."""

    async def test_single_ecosystem_maps_record(self, db: CveDatabase, mock_http: MockHttp) -> None:
        rec = osv_record(
            "GHSA-aaaa-bbbb-cccc",
            aliases=["CVE-2024-0001"],
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "4.0.0"}, {"fixed": "4.6.5"}]}],
            severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            database_specific={"severity": "HIGH", "cwe_ids": ["CWE-770"]},
            references=[
                {"type": "WEB", "url": "https://example.com/web"},
                {"type": "FIX", "url": "https://example.com/fix"},
                {"type": "ADVISORY", "url": "https://example.com/advisory"},
            ],
        )
        urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            urls.append(url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=osv_zip(rec))

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 1
        assert result.inserted == 1
        assert result.pages == 1
        assert urls == [
            "https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt",
            "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip",
        ]
        rows = db.lookup_cves("PyPI/requests", "4.6.4")
        assert len(rows) == 1
        row = rows[0]
        assert row.cve_id == "CVE-2024-0001"  # the CVE alias wins over the record id
        assert row.ghsa_id == "GHSA-aaaa-bbbb-cccc"
        assert row.source == "osv"
        assert row.ecosystem == "PyPI"
        assert row.package_name == "requests"
        assert (row.version_min, row.version_max) == ("4.0.0", "4.6.5")
        assert row.version_max_inclusive is False
        assert row.fixed_version == "4.6.5"
        assert row.severity_label == "HIGH"
        # OSV carries no numeric score: the severity label maps to 7.5 (HIGH).
        assert row.cvss_score == 7.5
        assert row.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        assert row.cwe_id == "CWE-770"
        assert row.description == "Test OSV vulnerability"
        assert row.published_date == "2024-01-15T00:00:00Z"
        # FIX/ADVISORY links rank ahead of the rest.
        assert row.references == (
            "https://example.com/fix",
            "https://example.com/advisory",
            "https://example.com/web",
        )

    async def test_ecosystem_list_sorted_and_url_quoted(self, db: CveDatabase, mock_http: MockHttp) -> None:
        urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            urls.append(url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="crates.io\n\n  Azure Linux  \nPyPI\n")
            return httpx.Response(200, content=osv_zip())

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert result.pages == 3
        base = "https://storage.googleapis.com/osv-vulnerabilities"
        # Sorted (blank lines dropped, names trimmed); spaces are URL-quoted.
        assert urls == [
            f"{base}/ecosystems.txt",
            f"{base}/Azure%20Linux/all.zip",
            f"{base}/PyPI/all.zip",
            f"{base}/crates.io/all.zip",
        ]

    async def test_record_without_cve_alias_cached_under_own_id(self, db: CveDatabase, mock_http: MockHttp) -> None:
        rec = osv_record("PYSEC-2024-999")

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=osv_zip(rec))

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        rows = db.lookup_cves("PyPI/requests", "2.0")
        assert len(rows) == 1
        assert rows[0].cve_id == "PYSEC-2024-999"
        assert rows[0].ghsa_id is None

    async def test_ghsa_record_without_cve_keyed_by_ghsa(self, db: CveDatabase, mock_http: MockHttp) -> None:
        rec = osv_record("GHSA-xxxx-xxxx-xxxx", ecosystem="npm", name="lodash")

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="npm\n")
            return httpx.Response(200, content=osv_zip(rec))

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        rows = db.lookup_cves("npm/lodash", "2.0")
        assert len(rows) == 1
        assert rows[0].cve_id == "GHSA-xxxx-xxxx-xxxx"
        assert rows[0].ghsa_id == "GHSA-xxxx-xxxx-xxxx"
        assert rows[0].osv_url() == "https://osv.dev/vulnerability/GHSA-xxxx-xxxx-xxxx"

    async def test_withdrawn_record_skipped(self, db: CveDatabase, mock_http: MockHttp) -> None:
        rec = osv_record("PYSEC-2024-0001", withdrawn="2024-06-01T00:00:00Z")

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=osv_zip(rec))

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 1  # counted as fetched, but produces no rows
        assert result.inserted == 0
        assert db.count_cves() == 0

    async def test_versions_only_entry_dropped(self, db: CveDatabase, mock_http: MockHttp) -> None:
        # Discrete ``versions`` with no ranges: no bounds the cache's range
        # model can represent, so the record produces no rows.
        rec = {
            "id": "GO-2024-0001",
            "affected": [
                {
                    "package": {"name": "example.com/pkg", "ecosystem": "Go"},
                    "versions": ["1.0.0", "1.0.1"],
                }
            ],
        }

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="Go\n")
            return httpx.Response(200, content=osv_zip(rec))

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 1
        assert result.inserted == 0
        assert db.count_cves() == 0

    async def test_git_range_only_dropped(self, db: CveDatabase, mock_http: MockHttp) -> None:
        rec = osv_record("PYSEC-2024-0002", ranges=[{"type": "GIT", "events": [{"introduced": "0"}]}])

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=osv_zip(rec))

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 1
        assert db.count_cves() == 0

    async def test_introduced_zero_is_unbounded(self, db: CveDatabase, mock_http: MockHttp) -> None:
        rec = osv_record(
            "CVE-2024-0002",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}],
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=osv_zip(rec))

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        rows = db.lookup_cves("PyPI/requests", "0.1")
        assert len(rows) == 1
        assert rows[0].version_min == ""
        assert rows[0].version_max == "1.2.3"

    async def test_last_affected_is_inclusive_upper(self, db: CveDatabase, mock_http: MockHttp) -> None:
        rec = osv_record(
            "CVE-2024-0003",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"last_affected": "1.4"}]}],
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=osv_zip(rec))

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        rows = db.lookup_cves("PyPI/requests", "1.4")
        assert len(rows) == 1  # inclusive upper bound: 1.4 IS affected
        assert rows[0].version_max_inclusive is True
        assert rows[0].fixed_version is None
        assert db.lookup_cves("PyPI/requests", "1.5") == []

    async def test_multiple_affected_entries(self, db: CveDatabase, mock_http: MockHttp) -> None:
        # The same CVE appears in two ecosystems' dumps, each carrying its
        # own affected entry (the real dumps are partitioned per ecosystem).
        def rec(name: str, ecosystem: str, fixed: str) -> dict[str, Any]:
            return {
                "id": "PYSEC-2024-0005",
                "aliases": ["CVE-2024-0004"],
                "affected": [
                    {
                        "package": {"name": name, "ecosystem": ecosystem},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": fixed}]}],
                    }
                ],
            }

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\nnpm\n")
            if url.endswith("PyPI/all.zip"):
                return httpx.Response(200, content=osv_zip(rec("a", "PyPI", "2.0")))
            return httpx.Response(200, content=osv_zip(rec("b", "npm", "3.0")))

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 2
        assert result.inserted == 2
        assert len(db.lookup_cves("PyPI/a", "1.0")) == 1
        assert len(db.lookup_cves("npm/b", "2.0")) == 1

    async def test_resume_skips_completed_ecosystems(self, db: CveDatabase, mock_http: MockHttp) -> None:
        db.set_resume_point("osv", 1, None)  # ecosystem 1 already completed
        zips: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="Alpha\nBeta\nGamma\n")
            zips.append(url)
            return httpx.Response(200, content=osv_zip())

        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(source: str, page: int, total: int | None, done: bool) -> None:
            calls.append((source, page, total, done))

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv", progress=progress)

        assert result.error is None
        base = "https://storage.googleapis.com/osv-vulnerabilities"
        assert zips == [f"{base}/Beta/all.zip", f"{base}/Gamma/all.zip"]
        # Page numbers continue from the checkpoint (ecosystems 2 and 3).
        assert calls == [
            ("osv", 2, 3, False),
            ("osv", 2, 3, True),
            ("osv", 3, 3, False),
            ("osv", 3, 3, True),
        ]
        assert db.get_resume_point("osv") is None  # cleared on completion
        assert db.get_sync_state("osv") is not None

    async def test_fresh_ignores_checkpoint(self, db: CveDatabase, mock_http: MockHttp) -> None:
        db.set_resume_point("osv", 2, None)
        zips: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="Alpha\nBeta\nGamma\n")
            zips.append(url)
            return httpx.Response(200, content=osv_zip())

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv", resume=False)

        assert result.error is None
        assert len(zips) == 3  # every ecosystem re-downloaded
        assert db.get_resume_point("osv") is None

    async def test_http_error_on_ecosystem_list(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(500, text="error")

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is not None
        assert "OSV sync failed on the ecosystem list (HTTP 500)" in result.error
        assert calls["n"] == 6  # 1 initial + 5 backoff retries

    async def test_empty_ecosystem_list_is_error(self, db: CveDatabase, mock_http: MockHttp) -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="\n\n")

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error == "OSV dump lists no ecosystems"
        assert db.get_sync_state("osv") is None  # not stamped completed

    async def test_corrupt_zip_aborts_source(self, db: CveDatabase, mock_http: MockHttp) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=b"this is not a zip")

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is not None
        assert "OSV sync failed on page 1" in result.error
        assert "File is not a zip file" in result.error

    async def test_large_ecosystem_upserted_in_chunks(
        self, db: CveDatabase, mock_http: MockHttp, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A dump larger than the chunk bound is upserted in bounded
        transactions — one ecosystem is never a single write transaction
        spanning all its rows (docs/parallel-sync-scan.md §4.2)."""
        total = OSV_UPSERT_CHUNK_ROWS * 2 + 123
        records = [osv_record(f"PYSEC-2024-{i:06d}") for i in range(total)]

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=osv_zip(*records))

        batch_sizes: list[int] = []
        real_upsert = db.upsert_cves

        def spy(rows: list[Any]) -> int:
            batch_sizes.append(len(rows))
            return real_upsert(rows)

        monkeypatch.setattr(db, "upsert_cves", spy)
        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("osv")

        assert result.error is None
        assert result.inserted == total
        assert batch_sizes == [OSV_UPSERT_CHUNK_ROWS, OSV_UPSERT_CHUNK_ROWS, 123]
        assert db.count_cves() == total

    async def test_db_lock_error_becomes_source_error(
        self, db: CveDatabase, mock_http: MockHttp, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ``database is locked`` upsert (a second writer holding the
        cache) fails the source as a clean Sync Result error with the resume
        hint, instead of crashing through ``asyncio.gather``
        (docs/parallel-sync-scan.md §4.3)."""

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=osv_zip(osv_record()))

        def locked(_rows: list[Any]) -> int:
            raise sqlite3.OperationalError("database is locked")

        monkeypatch.setattr(db, "upsert_cves", locked)
        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("osv")

        assert result.error is not None
        assert "OSV sync failed on page 1" in result.error
        assert "database is locked" in result.error
        assert db.get_sync_state("osv") is None  # not stamped completed

    async def test_429_on_zip_retries_then_succeeds(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, text="rate limited")
            return httpx.Response(200, content=osv_zip(osv_record("CVE-2024-0001")))

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert calls["n"] == 2
        assert db.count_cves() == 1

    async def test_connection_error_on_zip_retried(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            calls["n"] += 1
            if calls["n"] == 1:
                raise httpx.ConnectError("connection refused")
            return httpx.Response(200, content=osv_zip())

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert calls["n"] == 2

    async def test_osv_base_url_override_is_requested(self, db: CveDatabase, mock_http: MockHttp) -> None:
        urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            urls.append(str(request.url))
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=osv_zip())

        client = mock_http(handler)
        feed = feed_settings({"osv": {"base_url": "https://osv.internal.example.test/dumps"}})
        sync = make_sync(db, client, feed=feed)
        result = await sync.sync("osv")

        assert result.error is None
        assert urls == [
            "https://osv.internal.example.test/dumps/ecosystems.txt",
            "https://osv.internal.example.test/dumps/PyPI/all.zip",
        ]

    async def test_sleep_between_ecosystems(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch, mock_http: MockHttp) -> None:
        slept: list[float] = []

        async def record(seconds: float) -> None:
            slept.append(seconds)

        monkeypatch.setattr("wess.db.sync.base._sleep", record)

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="Alpha\nBeta\n")
            return httpx.Response(200, content=osv_zip())

        client = mock_http(handler)
        feed = feed_settings({"osv": {"sleep_seconds": 4.25}})
        sync = make_sync(db, client, feed=feed)
        result = await sync.sync("osv")

        assert result.error is None
        # One pause between the two ecosystems, at the configured length.
        assert slept == [4.25]


# ---------------------------------------------------------------------------
# Helper function tests
# ---------------------------------------------------------------------------


class TestOsvRangeBounds:
    def test_introduced_and_fixed(self) -> None:
        ranges = [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}]
        assert _osv_range_bounds(ranges) == ("1.0", "2.0", False, "2.0")

    def test_introduced_zero_is_unbounded(self) -> None:
        ranges = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]
        assert _osv_range_bounds(ranges) == ("", "2.0", False, "2.0")

    def test_last_affected_is_inclusive(self) -> None:
        ranges = [{"type": "SEMVER", "events": [{"introduced": "1.0"}, {"last_affected": "1.4"}]}]
        assert _osv_range_bounds(ranges) == ("1.0", "1.4", True, "")

    def test_first_bound_event_wins(self) -> None:
        ranges = [{"type": "ECOSYSTEM", "events": [{"fixed": "2.0"}, {"last_affected": "3.0"}]}]
        assert _osv_range_bounds(ranges) == ("", "2.0", False, "2.0")

    def test_git_range_is_skipped(self) -> None:
        ranges = [{"type": "GIT", "events": [{"introduced": "0"}]}]
        assert _osv_range_bounds(ranges) is None

    def test_first_range_with_events_wins(self) -> None:
        ranges = [
            {"type": "SEMVER", "events": []},
            {"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}]},
        ]
        assert _osv_range_bounds(ranges) == ("1.0", "", False, "")

    def test_no_version_events_is_none(self) -> None:
        assert _osv_range_bounds([]) is None
        assert _osv_range_bounds([{"type": "ECOSYSTEM"}]) is None


class TestOsvReferenceUrls:
    def test_ranked_first_and_deduped(self) -> None:
        refs = [
            {"type": "WEB", "url": "https://a.example/1"},
            {"type": "FIX", "url": "https://a.example/fix"},
            {"type": "WEB", "url": "https://a.example/1"},
            {"type": "ADVISORY", "url": "https://a.example/advisory"},
        ]
        assert _osv_reference_urls(refs, SYNC_CAP) == (
            "https://a.example/fix",
            "https://a.example/advisory",
            "https://a.example/1",
        )

    def test_capped_at_max_feed_references(self) -> None:
        refs = [{"type": "WEB", "url": f"https://src{i}.example.com/x"} for i in range(15)]
        assert _osv_reference_urls(refs, SYNC_CAP) == tuple(f"https://src{i}.example.com/x" for i in range(10))

    def test_malformed_entries_ignored(self) -> None:
        refs = ["not-a-dict", {"type": "WEB", "url": ""}, {"type": "WEB"}, {"type": "WEB", "url": 42}]
        assert _osv_reference_urls(refs, SYNC_CAP) == ()


class TestFirstOsvCwe:
    def test_cwe_ids_list(self) -> None:
        assert _first_osv_cwe({"cwe_ids": ["CWE-352", "CWE-79"]}) == "CWE-352"

    def test_singular_cwe_string(self) -> None:
        assert _first_osv_cwe({"cwe": "CWE-89"}) == "CWE-89"

    def test_placeholders_and_empty_ignored(self) -> None:
        assert _first_osv_cwe({"cwe_ids": ["General"], "cwe": "n/a"}) is None
        assert _first_osv_cwe({}) is None


class TestOsvDescriptionCap:
    """The ``details`` fallback is capped so one verbose record can't bloat
    the cache; the ``summary`` fallback is a one-liner by spec and is never
    truncated."""

    def test_details_fallback_capped(self) -> None:
        rec = osv_record("PYSEC-2024-0002", summary=None, details="x" * 10_000)
        rows = map_osv_vuln(rec, 5, 4096)
        assert len(rows) == 1
        description = rows[0].description
        assert len(description) == 4096
        assert description == "x" * 4095 + "…"

    def test_short_details_kept_whole(self) -> None:
        rec = osv_record("PYSEC-2024-0003", summary=None, details="short details")
        rows = map_osv_vuln(rec, 5, 4096)
        assert len(rows) == 1
        assert rows[0].description == "short details"

    def test_summary_wins_and_is_never_truncated(self) -> None:
        rec = osv_record("PYSEC-2024-0004", summary="Summary", details="y" * 10_000)
        rows = map_osv_vuln(rec, 5, 4096)
        assert len(rows) == 1
        assert rows[0].description == "Summary"


# ---------------------------------------------------------------------------
# Dump edge cases and stream exhaustion
# ---------------------------------------------------------------------------


def _zip_with(members: dict[str, str]) -> bytes:
    """Build an in-memory ecosystem dump with arbitrary members."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in members.items():
            zf.writestr(name, content)
    return buf.getvalue()


class TestOsvDumpEdges:
    """Skipping rules for the dump's members (non-JSON names, unreadable
    records, non-dict records)."""

    async def test_non_json_member_skipped(self, db: CveDatabase, mock_http: MockHttp) -> None:
        rec = osv_record("CVE-2024-0001")

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=_zip_with({"README.txt": "plain text\n", "rec.json": json.dumps(rec)}))

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 1  # only the JSON record parsed
        assert result.inserted == 1

    async def test_unreadable_json_member_skipped(self, db: CveDatabase, mock_http: MockHttp) -> None:
        rec = osv_record("CVE-2024-0001")

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(
                200,
                content=_zip_with({"bad.json": "not json {{{", "rec.json": json.dumps(rec)}),
            )

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 1

    async def test_non_dict_record_skipped(self, db: CveDatabase, mock_http: MockHttp) -> None:
        rec = osv_record("CVE-2024-0001")

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(
                200,
                content=_zip_with({"list.json": "[1, 2, 3]", "rec.json": json.dumps(rec)}),
            )

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 1


class TestOsvMappingEdges:
    """Direct mapping edge cases for the OSV record shape."""

    def test_ghsa_alias_fallback(self) -> None:
        rec = {
            "id": "CVE-2024-0001",
            "aliases": ["GHSA-aaaa-bbbb-cccc"],
            "affected": [
                {
                    "package": {"name": "requests", "ecosystem": "PyPI"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}],
                }
            ],
        }
        rows = map_osv_vuln(rec, 5, 4096)
        assert len(rows) == 1
        assert rows[0].cve_id == "CVE-2024-0001"
        assert rows[0].ghsa_id == "GHSA-aaaa-bbbb-cccc"

    def test_no_cve_id_at_all_returns_empty(self) -> None:
        rec = {"id": "", "aliases": [], "affected": [{"package": {"name": "requests"}}]}
        assert map_osv_vuln(rec, 5, 4096) == []

    def test_non_dict_affected_skipped(self) -> None:
        rec = {
            "id": "CVE-2024-0001",
            "aliases": [],
            "affected": [
                None,
                {
                    "package": {"name": "requests", "ecosystem": "PyPI"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}],
                },
            ],
        }
        rows = map_osv_vuln(rec, 5, 4096)
        assert len(rows) == 1
        assert rows[0].package_name == "requests"

    def test_affected_without_name_skipped(self) -> None:
        rec = {
            "id": "CVE-2024-0001",
            "aliases": [],
            "affected": [{"package": {"ecosystem": "PyPI"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2.0"}]}]}],
        }
        assert map_osv_vuln(rec, 5, 4096) == []

    def test_non_dict_event_skipped(self) -> None:
        bounds = _osv_range_bounds([{"type": "ECOSYSTEM", "events": ["not-a-dict", {"introduced": "1.0"}, {"fixed": "2.0"}]}])
        assert bounds is not None
        assert bounds[0] == "1.0"
        assert bounds[1] == "2.0"
        assert bounds[3] == "2.0"


class TestOsvStreamExhaustion:
    """Rate-limited and connection-error exhaustion on the ecosystem stream."""

    async def test_indicated_wait_wins_on_stream(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}
        rec = osv_record("CVE-2024-0001")

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(
                    429,
                    content=b"",
                    headers={"Retry-After": "30"},
                )
            return httpx.Response(200, content=osv_zip(rec))

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 1
        assert calls["n"] == 2

    async def test_connection_error_exhaustion(self, db: CveDatabase, mock_http: MockHttp) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            raise httpx.ConnectError("connection refused")

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("osv")

        assert result.error is not None
        assert "OSV sync failed on page 1" in result.error
        assert "connection refused" in result.error


class TestHumanizeWait:
    """Console-side wait formatting."""

    def test_hours_rendered_beyond_90_minutes(self) -> None:
        assert _humanize_wait(10000) == "2.8h"


class TestOsvMisc:
    """Package/severity edge cases and stream rate-limit exhaustion."""

    def test_package_raw_not_a_dict_is_ignored(self) -> None:
        rec = {
            "id": "CVE-2024-0001",
            "aliases": [],
            "affected": [
                {
                    "package": "requests",  # not a dict: no name/ecosystem resolvable
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}],
                }
            ],
        }
        assert map_osv_vuln(rec, 5, 4096) == []

    def test_v3_vector_found_past_v4_first_entry(self) -> None:
        rec = {
            "id": "CVE-2024-0001",
            "aliases": [],
            "severity": [
                {"type": "CVSS_V4", "score": "V4-VECTOR"},
                {"type": "CVSS_V3", "score": "V3-VECTOR"},
            ],
            "affected": [
                {
                    "package": {"name": "requests", "ecosystem": "PyPI"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}],
                }
            ],
        }
        rows = map_osv_vuln(rec, 5, 4096)
        assert len(rows) == 1
        # The CVSS V3 vector wins over V4.
        assert rows[0].cvss_vector == "V3-VECTOR"

    async def test_rate_limited_stream_exhaustion(self, db: CveDatabase, mock_http: MockHttp) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(429, content=b"")

        sync = make_sync(db, mock_http(handler))
        result = await sync.sync("osv")

        assert result.error is not None
        assert "OSV sync failed on page 1" in result.error
        assert "HTTP 429" in result.error
