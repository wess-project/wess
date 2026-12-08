"""Unit tests for the sync-cache CLI command (wess/cli/app.py)."""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from wess.cli.app import app
from wess.config.defaults import load_engine_default_data
from wess.db.models import CveDatabase

runner = CliRunner()


# Small page window so the resume fixtures only need two pages.  The cache
# knobs are engine-managed: the window and the DB path come from a redirected
# engine.yaml (the ``_engine_cache`` autouse fixture), not from CLI args or
# ``--config``.
TEST_PAGE_SIZE = 3


def _write_engine_config(
    tmp_path: Path,
    redirect_engine_config: Callable[[Path], Path],
    *,
    db_path: Path | None = None,
    **sync: Any,
) -> None:
    """Write a redirected engine.yaml with the CVE-cache knobs overridden.

    *db_path* replaces ``cache.db_path``; every *sync* keyword deep-merges
    into ``cache.sync`` (a dict override merges field-by-field, anything
    else replaces the key).  The cache knobs are engine-managed now, so a
    redirected engine.yaml is the only way to tune them.
    """
    data: dict[str, Any] = load_engine_default_data()
    if db_path is not None:
        data["cache"]["db_path"] = str(db_path)
    sync_section: dict[str, Any] = data["cache"]["sync"]
    for key, value in sync.items():
        if isinstance(value, dict) and isinstance(sync_section.get(key), dict):
            sync_section[key] = {**sync_section[key], **value}
        else:
            sync_section[key] = value
    path = tmp_path / "engine.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    redirect_engine_config(path)


@pytest.fixture(autouse=True)
def _engine_cache(tmp_path: Path, redirect_engine_config: Callable[[Path], Path]) -> Path:
    """Hand every test a fresh tmp CVE-cache DB and the small NVD page window."""
    _write_engine_config(
        tmp_path, redirect_engine_config, db_path=tmp_path / "test.db", nvd={"page_size": TEST_PAGE_SIZE}
    )
    return tmp_path / "test.db"


def _nvd_args(*extra: str) -> list[str]:
    """CLI arguments for an NVD run; the DB path and page window come from engine.yaml."""
    return ["sync-cache", "--source", "nvd", *extra]


def _nvd_page(vulns: list[dict[str, Any]], total: int) -> dict[str, Any]:
    return {"totalResults": total, "vulnerabilities": vulns}


def _osv_zip(*records: dict[str, Any]) -> bytes:
    """Build an in-memory OSV ecosystem dump (``all.zip``) from records."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for rec in records:
            zf.writestr(f"{rec.get('id', 'rec')}.json", json.dumps(rec))
    return buf.getvalue()


# Mutable holder so a single ``__init__`` patch can serve whichever handler the
# current test run installed.  Reading the handler at request time (not at
# ``__init__`` time) keeps re-mocking between runs within one test correct.
_MOCK_HANDLER: dict[str, Any] = {"handler": None}


def _mock_http(monkeypatch: pytest.MonkeyPatch, handler: Any) -> None:
    """Route every ``httpx.AsyncClient`` through a ``MockTransport``.

    The patch is installed once (idempotent) and reads ``handler`` from
    ``_MOCK_HANDLER`` at request time, so calling this again with a new
    handler takes effect for the next run without re-patching.
    """
    _MOCK_HANDLER["handler"] = handler
    if getattr(httpx.AsyncClient.__init__, "_wess_mock", False):
        return

    original_init = httpx.AsyncClient.__init__

    def patched_init(self: httpx.AsyncClient, *args: Any, **kwargs: Any) -> None:
        kwargs["transport"] = httpx.MockTransport(lambda req: _MOCK_HANDLER["handler"](req))
        original_init(self, *args, **kwargs)

    patched_init._wess_mock = True  # type: ignore[attr-defined]
    monkeypatch.setattr(httpx.AsyncClient, "__init__", patched_init)


def _github_advisory(cve_id: str, name: str, ecosystem: str = "pip") -> dict[str, Any]:
    # Real REST shape: flat cve_id, score under cvss_severities.cvss_v3.
    return {
        "cve_id": cve_id,
        "ghsa_id": f"GHSA-{cve_id[-4:]}",
        "severity": "high",
        "summary": f"Advisory for {name}",
        "published_at": "2024-01-01T00:00:00",
        "cvss_severities": {"cvss_v3": {"vector_string": None, "score": 7.5}},
        "vulnerabilities": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "vulnerable_version_range": ">= 1.0.0",
            }
        ],
    }


def _nvd_vuln(cve_id: str, vendor: str, product: str, version: str) -> dict[str, Any]:
    cve: dict[str, Any] = {
        "id": cve_id,
        "published": "2024-01-01T00:00:00",
        "lastModified": "2024-06-01T00:00:00",
        "descriptions": [{"lang": "en", "value": "Test"}],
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
    return {"cve": cve}


class TestSyncCacheCLI:
    def test_invalid_source_exits_2(self, tmp_path: Path) -> None:
        db_file = tmp_path / "test.db"
        result = runner.invoke(app, ["sync-cache", "--source", "invalid"])
        assert result.exit_code == 2
        assert "cli.sync_cache.source" in result.output
        assert "must be one of" in result.output
        assert not db_file.exists()

    def test_successful_nvd_sync(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        db_file = tmp_path / "test.db"
        vulns = [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")]
        page = _nvd_page(vulns, total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        # Monkey-patch httpx.AsyncClient to use MockTransport
        original_init = httpx.AsyncClient.__init__

        def patched_init(self: httpx.AsyncClient, *args: Any, **kwargs: Any) -> None:
            kwargs["transport"] = httpx.MockTransport(handler)
            original_init(self, *args, **kwargs)

        monkeypatch.setattr(httpx.AsyncClient, "__init__", patched_init)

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

    def test_sync_failure_exits_2(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="error")

        original_init = httpx.AsyncClient.__init__

        def patched_init(self: httpx.AsyncClient, *args: Any, **kwargs: Any) -> None:
            kwargs["transport"] = httpx.MockTransport(handler)
            original_init(self, *args, **kwargs)

        monkeypatch.setattr(httpx.AsyncClient, "__init__", patched_init)

        result = runner.invoke(app, ["sync-cache", "--source", "nvd"])
        assert result.exit_code == 2

    def test_invalid_sync_knob_in_engine_config_exits_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, redirect_engine_config: Callable[[Path], Path]
    ) -> None:
        # A bad feed knob must fail before any HTTP request, naming the field.
        _write_engine_config(tmp_path, redirect_engine_config, db_path=tmp_path / "test.db", nvd={"page_size": 0})
        result = runner.invoke(app, _nvd_args())
        assert result.exit_code == 2
        assert "cache.sync.nvd.page_size" in result.output

    def test_engine_config_sets_the_feed_endpoint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, redirect_engine_config: Callable[[Path], Path]
    ) -> None:
        requested: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested.append(str(request.url))
            return httpx.Response(200, json=_nvd_page([], total=0))

        _mock_http(monkeypatch, handler)
        _write_engine_config(
            tmp_path,
            redirect_engine_config,
            db_path=tmp_path / "test.db",
            nvd={"base_url": "https://nvd.example.test/cves", "page_size": 7},
        )
        result = runner.invoke(app, _nvd_args())
        assert result.exit_code == 0
        assert requested == ["https://nvd.example.test/cves?resultsPerPage=7&startIndex=0"]

    def test_successful_osv_sync(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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
        zip_bytes = _osv_zip(rec)

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=zip_bytes)

        _mock_http(monkeypatch, handler)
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

    def test_nvd_resume_skips_checkpointed_pages(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        db_file = tmp_path / "test.db"
        page1 = _nvd_page([_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=2 * TEST_PAGE_SIZE)
        page2 = _nvd_page([_nvd_vuln("CVE-2024-0002", "nginx", "nginx", "1.25.0")], total=2 * TEST_PAGE_SIZE)
        pages = {0: page1, TEST_PAGE_SIZE: page2}

        # Run 1: interrupt after the first page (page 2 returns 500).
        seen: list[int] = []

        def interrupting_handler(request: httpx.Request) -> httpx.Response:
            start = int(request.url.params["startIndex"])
            seen.append(start)
            if start >= TEST_PAGE_SIZE:
                return httpx.Response(500, text="interrupted")
            return httpx.Response(200, json=page1)

        _mock_http(monkeypatch, interrupting_handler)
        result = runner.invoke(app, _nvd_args())
        assert result.exit_code == 2  # interrupted run reports an error
        # Page 1 succeeds; page 2 is retried 5 times (1 initial + 5 retries) then fails.
        assert seen == [0] + [TEST_PAGE_SIZE] * 6

        with CveDatabase(db_file) as db:
            assert db.get_sync_state("nvd") == ("", "")  # interrupted: no completion marker
            assert db.get_resume_point("nvd") == (TEST_PAGE_SIZE, None)

        # Run 2 (default = auto-resume): must continue from the checkpoint.
        seen.clear()
        _mock_http(monkeypatch, self._nvd_paged_handler(pages, seen))
        result = runner.invoke(app, _nvd_args())
        assert result.exit_code == 0
        assert seen == [TEST_PAGE_SIZE]
        assert "resuming nvd from startIndex" in result.output

        with CveDatabase(db_file) as db:
            assert db.count_cves() == 2
            assert db.get_resume_point("nvd") is None  # cleared on completion

    def test_nvd_fresh_ignores_checkpoint(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        page1 = _nvd_page([_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=2 * TEST_PAGE_SIZE)
        page2 = _nvd_page([_nvd_vuln("CVE-2024-0002", "nginx", "nginx", "1.25.0")], total=2 * TEST_PAGE_SIZE)
        pages = {0: page1, TEST_PAGE_SIZE: page2}

        seen: list[int] = []
        _mock_http(monkeypatch, self._nvd_paged_handler(pages, seen))
        runner.invoke(app, _nvd_args())

        # --fresh restarts from page 1 even though a checkpoint exists.
        seen.clear()
        result = runner.invoke(app, _nvd_args("--fresh"))
        assert result.exit_code == 0
        assert seen == [0, TEST_PAGE_SIZE]
        assert "--fresh" in result.output

    def test_nvd_completed_run_clears_checkpoint(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        db_file = tmp_path / "test.db"
        page = _nvd_page([_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=1)

        _mock_http(monkeypatch, lambda request: httpx.Response(200, json=page))
        result = runner.invoke(app, ["sync-cache", "--source", "nvd"])
        assert result.exit_code == 0

        with CveDatabase(db_file) as db:
            assert db.get_sync_state("nvd") is not None
            assert db.get_resume_point("nvd") is None

    def test_github_resume_from_stored_cursor(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        db_file = tmp_path / "test.db"
        url1 = "https://api.github.com/advisories?per_page=100"
        url2 = "https://api.github.com/advisories?per_page=100&page=2"
        # Real REST shape: bare top-level array; cursor via the Link header.
        pages = {
            url1: [_github_advisory("CVE-2024-1001", "requests")],
            url2: [_github_advisory("CVE-2024-1002", "flask")],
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

        _mock_http(monkeypatch, interrupting_handler)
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

        _mock_http(monkeypatch, handler)
        result = runner.invoke(app, ["sync-cache", "--source", "github-advisory"])
        assert result.exit_code == 0
        assert seen == [url2]
        assert "resuming github-advisory from stored cursor" in result.output

        with CveDatabase(db_file) as db:
            assert db.count_cves() == 2
            assert db.get_resume_point("github-advisory") is None

    def test_all_source_resumes_github_from_stored_cursor(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``--source all`` (the default) must also resume GitHub from the
        stored cursor — not only the single-source ``github-advisory`` run."""
        db_file = tmp_path / "test.db"
        url1 = "https://api.github.com/advisories?per_page=100"
        url2 = "https://api.github.com/advisories?per_page=100&page=2"
        # Real REST shape: bare top-level array; cursor via the Link header.
        pages = {
            url1: [_github_advisory("CVE-2024-1001", "requests")],
            url2: [_github_advisory("CVE-2024-1002", "flask")],
        }
        next_link = {url1: f'<{url2}>; rel="next"'}
        nvd_page = _nvd_page([_nvd_vuln("CVE-2024-2001", "apache", "http-server", "2.4.49")], total=1)

        # Run 1: NVD completes, GitHub is interrupted after page 1.
        gh_seen: list[str] = []

        def interrupting_handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=nvd_page)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=_osv_zip())
            gh_seen.append(url)
            if url == url2:
                return httpx.Response(500, text="interrupted")
            return httpx.Response(200, json=pages[url1], headers={"Link": next_link[url1]})

        _mock_http(monkeypatch, interrupting_handler)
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
                return httpx.Response(200, json=nvd_page)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=_osv_zip())
            gh_seen.append(url)
            headers = {"Link": next_link[url]} if url in next_link else {}
            return httpx.Response(200, json=pages[url], headers=headers)

        _mock_http(monkeypatch, handler)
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

    def test_osv_resume_skips_completed_ecosystems(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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
            return httpx.Response(200, content=_osv_zip())

        _mock_http(monkeypatch, interrupting_handler)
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
            return httpx.Response(200, content=_osv_zip())

        _mock_http(monkeypatch, handler)
        result = runner.invoke(app, ["sync-cache", "--source", "osv"])
        assert result.exit_code == 0
        assert zips == [f"{base}/Beta/all.zip"]
        assert "resuming osv from ecosystem 2" in result.output

        with CveDatabase(db_file) as db:
            assert db.get_sync_state("osv") is not None
            assert db.get_resume_point("osv") is None
