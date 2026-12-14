"""Unit tests for the sync-cache CLI command (wess/cli/app.py)."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from builders import gh_advisory, nvd_page, nvd_vuln, osv_zip
from typer.testing import CliRunner

from wess.cli.app import app
from wess.db.models import CveDatabase

if TYPE_CHECKING:
    from conftest import MockHttp

runner = CliRunner()


# Small page window so the resume fixtures only need two pages.  The cache
# knobs are engine-managed: the window and the DB path come from a redirected
# engine config (the ``_engine_cache`` autouse fixture), not from CLI args or
# ``--config``.
TEST_PAGE_SIZE = 3


@pytest.fixture(autouse=True)
def _engine_cache(tmp_path: Path, write_engine_config) -> Path:
    """Hand every test a fresh tmp CVE-cache DB and the small NVD page window."""
    write_engine_config(db_path=tmp_path / "test.db", nvd={"page_size": TEST_PAGE_SIZE})
    return tmp_path / "test.db"


def _nvd_args(*extra: str) -> list[str]:
    """CLI arguments for an NVD run; the DB path and page window come from the engine config."""
    return ["sync-cache", "--source", "nvd", *extra]


class TestSyncCacheCLI:
    def test_invalid_source_exits_2(self, tmp_path: Path) -> None:
        db_file = tmp_path / "test.db"
        result = runner.invoke(app, ["sync-cache", "--source", "invalid"])
        assert result.exit_code == 2
        assert "cli.sync_cache.source" in result.output
        assert "must be one of" in result.output
        assert not db_file.exists()

    def test_successful_nvd_sync(self, tmp_path: Path, mock_http: MockHttp) -> None:
        db_file = tmp_path / "test.db"
        vulns = [nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")]
        page = nvd_page(vulns, total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        mock_http(handler)

        result = runner.invoke(app, ["sync-cache", "--source", "nvd"])
        assert result.exit_code == 0
        # The provenance sample line references the CVE id (in the label and URL);
        # individual rows are not printed.
        assert "e.g. CVE-2024-0001" in result.output
        assert "Sync Result" in result.output
        assert "Total CVEs in cache: 1" in result.output
        assert "sources: nvd=1" in result.output
        # Progress lines distinguish the in-flight page from the downloaded one.
        assert "nvd: downloading page 1 …" in result.output
        assert "✓ nvd: page 1 downloaded (…1 results)" in result.output

        with CveDatabase(db_file) as db:
            rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        assert rows[0].source == "nvd"
        assert rows[0].ghsa_id is None

    def test_sync_failure_exits_2(self, mock_http: MockHttp) -> None:

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="error")

        mock_http(handler)

        result = runner.invoke(app, ["sync-cache", "--source", "nvd"])
        assert result.exit_code == 2

    def test_invalid_sync_knob_in_engine_config_exits_2(self, tmp_path: Path, write_engine_config) -> None:
        # A bad feed knob must fail before any HTTP request, naming the field.
        write_engine_config(db_path=tmp_path / "test.db", nvd={"page_size": 0})
        result = runner.invoke(app, _nvd_args())
        assert result.exit_code == 2
        assert "cache.sync.nvd.page_size" in result.output

    def test_engine_config_sets_the_feed_endpoint(self, tmp_path: Path, mock_http: MockHttp, write_engine_config) -> None:
        requested: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested.append(str(request.url))
            return httpx.Response(200, json=nvd_page([], total=0))

        mock_http(handler)
        write_engine_config(
            db_path=tmp_path / "test.db",
            nvd={"base_url": "https://nvd.example.test/cves", "page_size": 7},
        )
        result = runner.invoke(app, _nvd_args())
        assert result.exit_code == 0
        assert requested == ["https://nvd.example.test/cves?resultsPerPage=7&startIndex=0"]

    def test_successful_osv_sync(self, tmp_path: Path, mock_http: MockHttp) -> None:
        db_file = tmp_path / "test.db"
        rec = {
            "id": "GHSA-aaaa-bbbb-cccc",
            "aliases": ["CVE-2024-0001"],
            "affected": [
                {
                    "package": {"name": "requests", "ecosystem": "PyPI"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}],
                }
            ],
        }
        zip_bytes = osv_zip(rec)

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=zip_bytes)

        mock_http(handler)
        result = runner.invoke(app, ["sync-cache", "--source", "osv"])
        assert result.exit_code == 0
        # Progress lines count ecosystems, not results.
        assert "osv: downloading page 1 (…1 ecosystems)" in result.output
        assert "✓ osv: page 1 downloaded (…1 ecosystems)" in result.output
        assert "Total CVEs in cache: 1" in result.output
        assert "sources: osv=1" in result.output
        # The provenance sample prints every derivable source URL.
        assert "https://nvd.nist.gov/vuln/detail/CVE-2024-0001" in result.output
        assert "https://github.com/advisories/GHSA-aaaa-bbbb-cccc" in result.output
        assert "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc" in result.output

        with CveDatabase(db_file) as db:
            rows = db.lookup_cves("PyPI/requests", "2.0")
        assert len(rows) == 1
        assert rows[0].source == "osv"
        assert rows[0].cve_id == "CVE-2024-0001"


class TestSyncCacheResume:
    """Resuming a previously interrupted sync-cache run."""

    def _nvd_paged_handler(self, pages: dict[int, dict[str, Any]], seen: list[int]) -> Any:
        """Serve NVD pages keyed by startIndex; record every request offset."""

        def handler(request: httpx.Request) -> httpx.Response:
            start = int(request.url.params["startIndex"])
            seen.append(start)
            return httpx.Response(200, json=pages.get(start, {"totalResults": 0, "vulnerabilities": []}))

        return handler

    def test_nvd_resume_skips_checkpointed_pages(self, tmp_path: Path, mock_http: MockHttp) -> None:
        db_file = tmp_path / "test.db"
        page1 = nvd_page([nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=2 * TEST_PAGE_SIZE)
        page2 = nvd_page([nvd_vuln("CVE-2024-0002", "nginx", "nginx", "1.25.0")], total=2 * TEST_PAGE_SIZE)
        pages = {0: page1, TEST_PAGE_SIZE: page2}

        # Run 1: interrupt after the first page (page 2 returns 500).
        seen: list[int] = []

        def interrupting_handler(request: httpx.Request) -> httpx.Response:
            start = int(request.url.params["startIndex"])
            seen.append(start)
            if start >= TEST_PAGE_SIZE:
                return httpx.Response(500, text="interrupted")
            return httpx.Response(200, json=page1)

        mock_http(interrupting_handler)
        result = runner.invoke(app, _nvd_args())
        assert result.exit_code == 2  # interrupted run reports an error
        # Page 1 succeeds; page 2 is retried 5 times (1 initial + 5 retries) then fails.
        assert seen == [0] + [TEST_PAGE_SIZE] * 6

        with CveDatabase(db_file) as db:
            assert db.get_sync_state("nvd") == ("", "")  # interrupted: no completion marker
            assert db.get_resume_point("nvd") == (TEST_PAGE_SIZE, None)

        # Run 2 (default = auto-resume): must continue from the checkpoint.
        seen.clear()
        mock_http(self._nvd_paged_handler(pages, seen))
        result = runner.invoke(app, _nvd_args())
        assert result.exit_code == 0
        assert seen == [TEST_PAGE_SIZE]
        assert "resuming nvd from startIndex" in result.output

        with CveDatabase(db_file) as db:
            assert db.count_cves() == 2
            assert db.get_resume_point("nvd") is None  # cleared on completion

    def test_nvd_fresh_ignores_checkpoint(self, mock_http: MockHttp) -> None:
        page1 = nvd_page([nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=2 * TEST_PAGE_SIZE)
        page2 = nvd_page([nvd_vuln("CVE-2024-0002", "nginx", "nginx", "1.25.0")], total=2 * TEST_PAGE_SIZE)
        pages = {0: page1, TEST_PAGE_SIZE: page2}

        seen: list[int] = []
        mock_http(self._nvd_paged_handler(pages, seen))
        runner.invoke(app, _nvd_args())

        # --fresh restarts from page 1 even though a checkpoint exists.
        seen.clear()
        result = runner.invoke(app, _nvd_args("--fresh"))
        assert result.exit_code == 0
        assert seen == [0, TEST_PAGE_SIZE]
        assert "--fresh" in result.output

    def test_nvd_fresh_bypasses_the_incremental_window(self, mock_http: MockHttp) -> None:
        # The autouse _engine_cache fixture owns the tmp DB path and page window.
        page = nvd_page([nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=1)

        seen: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return httpx.Response(200, json=page)

        mock_http(handler)

        # A completed run stamps the last-modified bound; a plain rerun then
        # syncs incrementally — the lastModStartDate/lastModEndDate window
        # goes on the wire.
        assert runner.invoke(app, _nvd_args()).exit_code == 0
        seen.clear()
        assert runner.invoke(app, _nvd_args()).exit_code == 0
        assert "lastModStartDate" in seen[0].url.params

        # --fresh forces the full pass instead: no window, from page 1.
        seen.clear()
        result = runner.invoke(app, _nvd_args("--fresh"))
        assert result.exit_code == 0
        assert seen
        params = seen[0].url.params
        assert "lastModStartDate" not in params
        assert "lastModEndDate" not in params
        assert params["startIndex"] == "0"

    def test_nvd_completed_run_clears_checkpoint(self, tmp_path: Path, mock_http: MockHttp) -> None:
        db_file = tmp_path / "test.db"
        page = nvd_page([nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=1)

        mock_http(lambda _request: httpx.Response(200, json=page))
        result = runner.invoke(app, ["sync-cache", "--source", "nvd"])
        assert result.exit_code == 0

        with CveDatabase(db_file) as db:
            assert db.get_sync_state("nvd") is not None
            assert db.get_resume_point("nvd") is None

    def test_github_resume_from_stored_cursor(self, tmp_path: Path, mock_http: MockHttp) -> None:
        db_file = tmp_path / "test.db"
        url1 = "https://api.github.com/advisories?per_page=100"
        url2 = "https://api.github.com/advisories?per_page=100&page=2"
        # Real REST shape: bare top-level array; cursor via the Link header.
        pages = {
            url1: [gh_advisory("CVE-2024-1001", "requests")],
            url2: [gh_advisory("CVE-2024-1002", "flask")],
        }
        next_link = {url1: f'<{url2}>; rel="next"'}

        # Run 1: interrupt after the first page (page 2 returns 500).
        seen: list[str] = []

        def interrupting_handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            seen.append(url)
            if url == url2:
                return httpx.Response(500, text="interrupted")
            return httpx.Response(200, json=pages[url1], headers={"Link": next_link[url1]})

        mock_http(interrupting_handler)
        result = runner.invoke(app, ["sync-cache", "--source", "github-advisory"])
        assert result.exit_code == 2  # interrupted run reports an error
        # Page 1 succeeds; page 2 is retried 5 times (1 initial + 5 retries) then fails.
        assert seen == [url1] + [url2] * 6

        with CveDatabase(db_file) as db:
            assert db.get_sync_state("github-advisory") == ("", "")  # interrupted: no completion marker
            # Page 1 completed before the interruption: checkpoint stores
            # the completed count (1) and the next cursor (page 2).
            assert db.get_resume_point("github-advisory") == (1, url2)

        # Run 2: must start from the stored cursor, not page 1.
        seen.clear()

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            seen.append(url)
            headers = {"Link": next_link[url]} if url in next_link else {}
            return httpx.Response(200, json=pages[url], headers=headers)

        mock_http(handler)
        result = runner.invoke(app, ["sync-cache", "--source", "github-advisory"])
        assert result.exit_code == 0
        assert seen == [url2]
        assert "resuming github-advisory from stored cursor" in result.output

        with CveDatabase(db_file) as db:
            assert db.count_cves() == 2
            assert db.get_resume_point("github-advisory") is None

    def test_all_source_resumes_github_from_stored_cursor(self, tmp_path: Path, mock_http: MockHttp) -> None:
        """``--source all`` (the default) must also resume GitHub from the
        stored cursor — not only the single-source ``github-advisory`` run."""
        db_file = tmp_path / "test.db"
        url1 = "https://api.github.com/advisories?per_page=100"
        url2 = "https://api.github.com/advisories?per_page=100&page=2"
        # Real REST shape: bare top-level array; cursor via the Link header.
        pages = {
            url1: [gh_advisory("CVE-2024-1001", "requests")],
            url2: [gh_advisory("CVE-2024-1002", "flask")],
        }
        next_link = {url1: f'<{url2}>; rel="next"'}
        page = nvd_page([nvd_vuln("CVE-2024-2001", "apache", "http-server", "2.4.49")], total=1)

        # Run 1: NVD completes, GitHub is interrupted after page 1.
        gh_seen: list[str] = []

        def interrupting_handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=page)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=osv_zip())
            gh_seen.append(url)
            if url == url2:
                return httpx.Response(500, text="interrupted")
            return httpx.Response(200, json=pages[url1], headers={"Link": next_link[url1]})

        mock_http(interrupting_handler)
        result = runner.invoke(app, ["sync-cache", "--source", "all"])
        assert result.exit_code == 2  # interrupted run reports an error
        assert gh_seen == [url1] + [url2] * 6

        with CveDatabase(db_file) as db:
            assert db.get_sync_state("nvd") is not None  # NVD finished → completion marker set
            assert db.get_resume_point("nvd") is None
            assert db.get_sync_state("github-advisory") == ("", "")  # interrupted: no completion marker
            # Page 1 completed before the interruption: checkpoint stores
            # the completed count (1) and the next cursor (page 2).
            assert db.get_resume_point("github-advisory") == (1, url2)

        # Run 2 (default = auto-resume): GitHub must start from the stored
        # cursor, not page 1; NVD re-runs as a normal pass.
        gh_seen.clear()
        nvd_seen: list[int] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                nvd_seen.append(int(request.url.params["startIndex"]))
                return httpx.Response(200, json=page)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=osv_zip())
            gh_seen.append(url)
            headers = {"Link": next_link[url]} if url in next_link else {}
            return httpx.Response(200, json=pages[url], headers=headers)

        mock_http(handler)
        result = runner.invoke(app, ["sync-cache", "--source", "all"])
        assert result.exit_code == 0
        assert gh_seen == [url2]  # resumed from the cursor, not page 1
        assert nvd_seen == [0]  # NVD re-runs its normal pass
        assert "resuming github-advisory from stored cursor" in result.output
        # The resumed page is reported by its real number, not as page 1.
        # The checkpoint is the next URL to fetch (page 2), so the resumed
        # run reports page 2 for its first fetched page.
        assert "github-advisory: downloading page 2" in result.output
        assert "✓ github-advisory: page 2 downloaded" in result.output

        with CveDatabase(db_file) as db:
            assert db.count_cves() == 3
            assert db.get_resume_point("github-advisory") is None

    def test_osv_resume_skips_completed_ecosystems(self, tmp_path: Path, mock_http: MockHttp) -> None:
        db_file = tmp_path / "test.db"
        base = "https://storage.googleapis.com/osv-vulnerabilities"

        # Run 1: Alpha completes, Beta is interrupted (500 after retries).
        zips: list[str] = []

        def interrupting_handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="Alpha\nBeta\n")
            zips.append(url)
            if url.endswith("Beta/all.zip"):
                return httpx.Response(500, text="interrupted")
            return httpx.Response(200, content=osv_zip())

        mock_http(interrupting_handler)
        result = runner.invoke(app, ["sync-cache", "--source", "osv"])
        assert result.exit_code == 2  # interrupted run reports an error
        # Alpha succeeds once; Beta is retried 5 times (1 initial + 5 retries) then fails.
        assert zips == [f"{base}/Alpha/all.zip"] + [f"{base}/Beta/all.zip"] * 6

        with CveDatabase(db_file) as db:
            assert db.get_sync_state("osv") == ("", "")  # interrupted: no completion marker
            # One ecosystem completed before the interruption.
            assert db.get_resume_point("osv") == (1, None)

        # Run 2 (default = auto-resume): Beta must be re-downloaded, Alpha skipped.
        zips.clear()

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="Alpha\nBeta\n")
            zips.append(url)
            return httpx.Response(200, content=osv_zip())

        mock_http(handler)
        result = runner.invoke(app, ["sync-cache", "--source", "osv"])
        assert result.exit_code == 0
        assert zips == [f"{base}/Beta/all.zip"]
        assert "resuming osv from ecosystem 2" in result.output

        with CveDatabase(db_file) as db:
            assert db.get_sync_state("osv") is not None
            assert db.get_resume_point("osv") is None


class TestSyncCacheExits:
    """sync-cache early-exit and cache-summary failure paths (wess/cli/app.py)."""

    def test_unopenable_cache_db_exits_2(self, tmp_path: Path, write_engine_config) -> None:
        # A directory is not a file: the cache open fails before any HTTP.
        write_engine_config(db_path=tmp_path)
        result = runner.invoke(app, ["sync-cache", "--source", "nvd"])
        assert result.exit_code == 2
        assert "cannot open cache DB at" in result.output

    def test_github_checkpoint_without_cursor_gets_no_resume_line(self, tmp_path: Path, mock_http: MockHttp) -> None:
        # A stored checkpoint with a page count but no cursor (legacy shape)
        # neither resumes nor prints a resume line.
        with CveDatabase(tmp_path / "test.db") as db:
            db.set_resume_point("github-advisory", 1, None)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[gh_advisory("CVE-2024-1001", "requests")])

        mock_http(handler)
        result = runner.invoke(app, ["sync-cache", "--source", "github-advisory"])
        assert result.exit_code == 0
        assert "resuming github-advisory" not in result.output

    def test_cache_summary_read_failure_prints_unavailable(self, mock_http: MockHttp, monkeypatch) -> None:
        # The summary reads the cache through the still-open sync
        # connection.  A read failure there is report-only: an explicit
        # "cache summary unavailable" line replaces the summary block;
        # the sync table and the exit code are unaffected.
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[gh_advisory("CVE-2024-1001", "requests")])

        mock_http(handler)

        def boom(_self: CveDatabase) -> int:
            raise OSError("disk gone")

        monkeypatch.setattr(CveDatabase, "count_cves", boom)
        result = runner.invoke(app, ["sync-cache", "--source", "github-advisory"])
        assert result.exit_code == 0
        assert "cache summary unavailable" in result.output
        assert "Total CVEs in cache" not in result.output
        assert "sources:" not in result.output
        assert "Sync Result" in result.output
