"""End-to-end integration tests against a real headless Chromium.

These tests launch an actual browser (installed via
``uv run playwright install chromium``) and scan pages served by a local
fixture server. Deselect with ``-m "not integration"`` when the browser
binary is unavailable. The CLI slice (``TestCliIntegration``) additionally
drives the Typer entry point — argv -> config -> engine -> scan -> report —
end-to-end, pinning the public command surface a refactor must not change.
"""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import sqlite3
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any, override

import httpx
import pytest
import yaml
from builders import gh_advisory, nvd_page, nvd_vuln, osv_record
from helpers import make_console, make_finding
from playwright.async_api import Error as PlaywrightError
from playwright.async_api import async_playwright
from rich.console import Console
from test_online import make_router
from typer.testing import CliRunner

from wess.cli.app import app as wess_app
from wess.config.defaults import load_default_config_data, load_engine_default_data
from wess.config.engine_models import AppConfig
from wess.config.loading import load_engine_config
from wess.config.user_models import ScanConfig
from wess.core import browser as browser_mod
from wess.core import orchestrator as orchestrator_mod
from wess.core.browser import BrowserController
from wess.core.findings import Finding
from wess.core.orchestrator import run_scan as _run_scan_impl
from wess.core.report import render_html
from wess.core.scanner.posture import PostureFinding
from wess.core.scanner.storage import diff_lazy_findings, probe_lazy_storage, probe_web_storage
from wess.core.scanner.storage.lazy import LAZY_MUTATION_NOTE, LAZY_WRITE_NOTE

if TYPE_CHECKING:
    from conftest import FixtureServer, MockHttp

#: Shipped engine config snapshot for tests that read engine values directly
#: (the lazy-storage probe below). The run_scan wrapper loads fresh instead.
_ENGINE = load_engine_config()

#: Repo-root ``examples/``: the bundled demo page and its server — the demo
#: smoke test (``TestDemoSmoke``) drives them.
EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"


async def run_scan(cfg: ScanConfig, console: Console) -> int:
    """Wrap a ``ScanConfig`` with the shipped engine config for ``run_scan``.

    The orchestrator now takes an ``AppConfig`` container; integration tests
    build a ``ScanConfig`` via ``make_cfg``, so this shim keeps their call
    sites unchanged.

    Scans here run ``--offline``: the fixture pages are served by the local
    test server and the live feeds are never contacted — the online default
    is covered by the mocked-transport unit tests (``tests/test_online.py``).
    """
    scan = cfg.cli.scan.model_copy(update={"offline": True})
    cfg = cfg.model_copy(update={"cli": cfg.cli.model_copy(update={"scan": scan})})
    return await _run_scan_impl(AppConfig(scan=cfg, engine=load_engine_config()), console)


pytestmark = pytest.mark.integration

runner = CliRunner()


@pytest.fixture(autouse=True)
def _zero_lazy_settle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Zero the shipped lazy-probe settle delay for every scan in this module.

    The fixture pages are static — only ``lazy_storage.html`` writes late,
    and that test sets ``lazy_probe_settle_ms`` explicitly, so its override
    still wins over the patched base value.  Every other scan still runs
    the second-probe pass, just immediately: static pages have no lazy
    writes to catch, so the shipped 1 s sleep is pure test overhead.
    Mirrors conftest's ``_zero_sync_sleeps`` for the sync feeds.
    """

    def _fast_default_data() -> dict[str, Any]:
        data = load_default_config_data()
        data["storage"]["lazy_probe_settle_ms"] = 0
        return data

    monkeypatch.setattr("wess.config.loading.load_default_config_data", _fast_default_data)


@pytest.fixture
def wess_log_records() -> Iterator[list[str]]:
    """Collect log messages from the whole ``wess`` logger tree.

    ``setup_logging`` (invoked by the CLI tests in this module) leaves the
    ``wess`` logger with ``propagate=False``, so root-attached ``caplog``
    can miss these records depending on test order; a handler on the logger
    itself always sees them.
    """
    records: list[str] = []

    class _Collector(logging.Handler):
        @override
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    logger = logging.getLogger("wess")
    handler = _Collector()
    logger.addHandler(handler)
    try:
        yield records
    finally:
        logger.removeHandler(handler)


class TestBrowserIntegration:
    async def test_title_of_fixture_page(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/index.html")
        async with BrowserController() as ctrl:
            await ctrl.start(cfg)
            await ctrl.navigate(cfg.target_url)
            assert await ctrl.title() == "Wess Fixture Home"

    async def test_user_agent_is_set(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/index.html")
        async with BrowserController() as ctrl:
            await ctrl.start(cfg)
            await ctrl.navigate(cfg.target_url)
            ua = await ctrl.page.evaluate("() => navigator.userAgent")
            assert ua == cfg.user_agent

    async def test_navigate_completes_when_network_never_idles(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        # SPA-like page: /longpoll holds a connection open forever, so the
        # page never reaches "networkidle". navigate() must still complete
        # (it settles best-effort) instead of failing the scan. The short
        # timeout makes the swallowed networkidle wait fail fast rather
        # than holding the test for the full 30s default.
        cfg = make_cfg(f"{fixture_server.base_url}/longpoll.html", timeout_seconds=2)
        async with BrowserController() as ctrl:
            await ctrl.start(cfg)
            await ctrl.navigate(cfg.target_url)  # must not raise
            assert await ctrl.title() == "Long-Poll Fixture"

    async def test_404_page_loads_error_document(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        # Playwright does not raise on HTTP 404; the browser renders the
        # error page. (The orchestrator still returns 2 for unreachable
        # hosts, which is what the acceptance criteria require.)
        cfg = make_cfg(f"{fixture_server.base_url}/missing.html")
        async with BrowserController() as ctrl:
            await ctrl.start(cfg)
            await ctrl.navigate(cfg.target_url)
            assert "Error" in await ctrl.title()


class TestOrchestratorIntegration:
    async def test_scan_prints_title_and_returns_0(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/index.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        output = console.export_text()
        assert "Wess Fixture Home" in output
        assert "Scan complete" in output

    async def test_scan_unreachable_returns_2(self, make_cfg: Callable[..., ScanConfig]) -> None:
        cfg = make_cfg("http://127.0.0.1:1/", timeout_seconds=3)
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 2
        assert "error" in console.export_text()

    async def test_scan_404_completes(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        # HTTP 404 is a reachable page (browser renders the error doc);
        # only unreachable hosts/timeout yield exit 2 in v0.0.
        cfg = make_cfg(f"{fixture_server.base_url}/missing.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0

    async def test_scan_browser_start_failure_returns_2(
        self, fixture_server: FixtureServer, monkeypatch: pytest.MonkeyPatch, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        async def boom() -> Any:
            raise PlaywrightError("browser not installed")

        monkeypatch.setattr(browser_mod, "async_playwright", lambda: _BoomFactory(boom))
        cfg = make_cfg(f"{fixture_server.base_url}/index.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 2
        output = console.export_text()
        assert "failed to start browser" in output
        # The on-call context: the exception type and its message, not just
        # a bare (possibly empty) stringification.  The prefix derives from
        # the class itself (playwright's error class is named ``Error``).
        assert f"{PlaywrightError.__name__}: browser not installed" in output

    async def test_scan_error_names_the_failing_stage_and_cause(
        self, fixture_server: FixtureServer, monkeypatch: pytest.MonkeyPatch, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """A mid-scan crash reports the failing stage, the exception type
        and the root-cause message on the console — the on-call reader must
        not need the traceback to know which pass died and why."""

        async def boom(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("simulated walker crash")

        monkeypatch.setattr(orchestrator_mod, "walk_and_match", boom)
        cfg = make_cfg(f"{fixture_server.base_url}/index.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 2
        output = console.export_text()
        assert "Scan error" in output
        assert "during walk" in output
        assert "RuntimeError: simulated walker crash" in output

    async def test_min_confidence_filters_through_the_pipeline(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """cli.scan.min_confidence names a band; findings below its floor drop."""
        cfg = make_cfg(f"{fixture_server.base_url}/secret.html", **{"cli.scan.min_confidence": "high"})
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        output = console.export_text()
        # The high band's floor (0.8) keeps the 0.9 value-tier findings...
        assert "AKIATESTKEYFORUNITTEST"[: _ENGINE.secrets.preview_limit] in output
        assert "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"[: _ENGINE.secrets.preview_limit] in output
        # ...while the key tier (0.5), the AWS-example placeholder (0.3) and
        # the opaque-entropy blob (0.4) on the same page are dropped.
        assert "secret_key" not in output
        assert "wJalrXUtnFEMI" not in output

    async def test_unknown_min_confidence_band_exits_2(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        # The label is resolved against the engine's confidence_bands table
        # before any scan work: an unknown band fails fast, exit 2.
        cfg = make_cfg(f"{fixture_server.base_url}/index.html", **{"cli.scan.min_confidence": "bogus"})
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 2
        output = console.export_text()
        assert "unknown confidence band 'bogus'" in output
        assert "high, medium, low" in output

    async def test_min_severity_filters_through_the_pipeline(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """cli.scan.min_severity drops findings below the named level."""
        cfg = make_cfg(f"{fixture_server.base_url}/secret.html", **{"cli.scan.min_severity": "high"})
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        output = console.export_text()
        # The high-severity value-tier findings (0.9 confidence) survive...
        assert "AKIATESTKEYFORUNITTEST"[: _ENGINE.secrets.preview_limit] in output
        assert "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"[: _ENGINE.secrets.preview_limit] in output
        # ...while the key tier (medium, 0.5), the opaque-entropy blob
        # (medium, 0.4) and the AWS-example placeholder (info, 0.3) drop.
        assert "secret_key" not in output
        assert "wJalrXUtnFEMI" not in output

    async def test_min_confidence_and_min_severity_combine_through_the_pipeline(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """Both report filters apply: a finding survives only when it clears BOTH bars."""
        cfg = make_cfg(
            f"{fixture_server.base_url}/secret.html",
            **{"cli.scan.min_confidence": "medium", "cli.scan.min_severity": "high"},
        )
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        output = console.export_text()
        # The value tier (high, 0.9) clears both bars and survives...
        assert "AKIATESTKEYFORUNITTEST"[: _ENGINE.secrets.preview_limit] in output
        # ...the key tier (medium, 0.5) clears the confidence bar — the medium
        # band's floor is 0.5, inclusive — but not the severity one, so the
        # severity filter is what drops it here.
        assert "secret_key" not in output
        # The placeholder (info, 0.3) fails both bars.
        assert "wJalrXUtnFEMI" not in output


class _BoomFactory:
    def __init__(self, start_fn: Any) -> None:
        self._start_fn = start_fn

    def start(self) -> Any:
        return self._start_fn()


class TestFixturePages:
    """Pages used by later versions' acceptance tests exist and load."""

    async def test_secret_page_loads(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/secret.html")
        async with BrowserController() as ctrl:
            await ctrl.start(cfg)
            await ctrl.navigate(cfg.target_url)
            assert await ctrl.title() == "Secret Fixture Page"

    async def test_circular_page_loads_without_hanging(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/circular.html")
        async with BrowserController() as ctrl:
            await ctrl.start(cfg)
            await ctrl.navigate(cfg.target_url)
            assert await ctrl.title() == "Circular Refs Fixture"


class TestSecretDetection:
    """v0.1 acceptance criteria: in-browser JS secret detection."""

    async def test_secret_page_finds_akia_value(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        """Acceptance #1: window.apiKey = 'AKIA...' -> secret_value, confidence >= 0.9."""
        cfg = make_cfg(f"{fixture_server.base_url}/secret.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        output = console.export_text()
        assert "secret_value" in output
        assert "AKIATESTKEYFORUNITTEST"[: _ENGINE.secrets.preview_limit] in output

    async def test_secret_page_finds_key_pattern(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """window.apiKey matches the key pattern -> secret_key finding."""
        cfg = make_cfg(f"{fixture_server.base_url}/secret.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        output = console.export_text()
        assert "secret_key" in output

    async def test_secret_page_finds_base64_encoded_secret(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """window.encodedSecret = base64('sk-...') -> secret_value via the decoded view."""
        cfg = make_cfg(f"{fixture_server.base_url}/secret.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        output = console.export_text()
        assert "encodedSecret" in output
        assert "secret_value" in output
        assert "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"[: _ENGINE.secrets.preview_limit] in output

    async def test_iframe_secret_found(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        """follow_iframes: the walk crosses into a same-origin iframe's window."""
        cfg = make_cfg(f"{fixture_server.base_url}/iframe_secret.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        output = console.export_text()
        # The canary lives only in the child page: finding it proves the
        # walker traversed the iframe (a cross-origin child would be skipped).
        assert "AKIAIFRAMEWALKTEST1" in output

    async def test_circular_page_scans_without_hanging(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """Acceptance #2: circular refs (a.b = a) -> no hang/crash, completes in <5s."""
        import time

        cfg = make_cfg(f"{fixture_server.base_url}/circular.html")
        console = make_console()
        start = time.monotonic()
        code = await run_scan(cfg, console)
        elapsed = time.monotonic() - start
        assert code == 0
        assert elapsed < 5.0, f"scan took {elapsed:.1f}s (circular ref hang?)"

    async def test_shadow_dom_secret_found(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        """Acceptance #3: shadow DOM page with ghp_ secret -> secret found."""
        cfg = make_cfg(f"{fixture_server.base_url}/shadow.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        output = console.export_text()
        assert "secret_value" in output

    async def test_nested_shadow_root_penetration(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """Runtime coverage of the walker's shadow-root penetration branch.

        ``Object.keys`` on a ShadowRoot is empty, so the penetration has
        two halves: the key walk over script-attached properties on the
        root objects, and ``scanShadowDom`` over the DOM content —
        attribute values, text nodes, and nested shadow roots.  The
        fixture carries canaries in both halves at two nested levels and
        exposes the hosts on ``window``; all four must come back, and the
        location segments pin the DOM-content path (``.@name`` / ``.#text``).
        """
        cfg = make_cfg(f"{fixture_server.base_url}/nested_shadow.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        output = console.export_text()
        assert "AKIASHADOWLEVEL1AAAA"[: _ENGINE.secrets.preview_limit] in output  # gitleaks:allow — property on the level-1 root
        assert "AKIASHADOWLEVEL2BBBB"[: _ENGINE.secrets.preview_limit] in output  # gitleaks:allow — property on the nested root
        assert "AKIASHADOWDOMATTRAAAA"[: _ENGINE.secrets.preview_limit] in output  # gitleaks:allow — attribute value
        # The prose text node is a container value: its preview is the
        # node text's first `preview_limit` characters — the embedded
        # canary sits past the preview window at this cap.
        prose = "inner level 2 - deploy token AKIASHADOWDOMTEXTBBBB - do not ship"  # gitleaks:allow
        assert prose[: _ENGINE.secrets.preview_limit] in output
        assert "__outer.shadowRoot" in output  # the penetration path itself
        assert "@data-token" in output  # attribute location segment
        assert "#text" in output  # text-node location segment

    async def test_exclusion_pattern_suppresses_finding(
        self,
        fixture_server: FixtureServer,
        make_cfg: Callable[..., ScanConfig],
        write_engine_config: Callable[..., Path],
    ) -> None:
        """Acceptance #4: exclusion pattern suppresses the apiKey finding."""
        # exclusions are engine data: a user config cannot name ``secrets``,
        # so the override goes through a redirected engine config instead.
        data = load_engine_default_data()
        data["secrets"]["exclusions"] = ["placeholder"]
        write_engine_config(data)
        cfg = make_cfg(f"{fixture_server.base_url}/exclusions.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        output = console.export_text()
        # The apiKey value contains "placeholder" -> suppressed
        assert "not-a-real-secret" not in output

    async def test_high_entropy_non_secret_key_reported_as_opaque(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """Acceptance #6 (revised per the plan's gap #2): high-entropy string
        under non-secret key -> opaque finding, not silence."""
        cfg = make_cfg(f"{fixture_server.base_url}/exclusions.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        output = console.export_text()
        # buildId is high-entropy under a non-credential key: the opaque
        # tier reports it at medium confidence.
        assert "buildId" in output
        assert "Opaque high-entropy value" in " ".join(output.split())

    async def test_many_props_completes_under_5s(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """Acceptance #5: walker + matcher < 5s on 10,000 top-level window properties."""
        import time

        cfg = make_cfg(f"{fixture_server.base_url}/circular.html")
        console = make_console()
        start = time.monotonic()
        code = await run_scan(cfg, console)
        elapsed = time.monotonic() - start
        assert code == 0
        assert elapsed < 5.0, f"scan took {elapsed:.1f}s (10k props too slow?)"


class TestReportFileOutput:
    """Non-console output formats write a timestamped file to output_dir."""

    async def test_csv_writes_file(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/secret.html",
            output_format="csv",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        files = list((tmp_path / "reports").glob("*-scan-report.csv"))
        assert len(files) == 1
        content = files[0].read_text()
        assert "finding_type" in content
        assert "secret_value" in content
        assert "risk" in content
        # filename pattern: YYYY-MM-DD-HH-MM-SS-scan-report.csv
        import re

        assert re.match(r"^\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-scan-report\.csv$", files[0].name)

    async def test_json_writes_file(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/secret.html",
            output_format="json",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        import json

        data = json.loads(files[0].read_text())
        assert isinstance(data, dict)
        assert set(data.keys()) == {"findings", "postureFindings", "libraries"}
        assert len(data["findings"]) > 0
        assert "finding_type" in data["findings"][0]
        assert "risk" in data["findings"][0]

    async def test_html_writes_file(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/secret.html",
            output_format="html",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        files = list((tmp_path / "reports").glob("*-scan-report.html"))
        assert len(files) == 1
        content = files[0].read_text()
        assert "<!doctype html>" in content.lower()
        assert "<table>" in content
        assert "<th>Risk</th>" in content
        # Sort/search controls ship inline: no external scripts, no leaked internals.
        assert 'id="wess-search"' in content
        assert "<script>" in content
        assert "<script src" not in content.lower()
        assert "AKIA[A-Z0-9]" not in content

    async def test_console_writes_summary_but_no_report_file(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/secret.html",
            output_format="console",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        # The console renders to the terminal — but every scan also writes
        # its executive summary file: exactly one summary, no report file.
        written = list((tmp_path / "reports").glob("*"))
        assert [p for p in written if p.name.endswith("-scan-summary.txt")] != []
        assert [p for p in written if "-scan-report." in p.name] == []
        assert "Summary written" in console.export_text()

    async def test_summary_written_alongside_report(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/secret.html",
            output_format="csv",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        reports = list((tmp_path / "reports").glob("*-scan-report.csv"))
        summaries = list((tmp_path / "reports").glob("*-scan-summary.txt"))
        assert len(reports) == 1
        assert len(summaries) == 1
        # One scan, one timestamp stem: the two files sit side by side.
        stem = reports[0].name.removesuffix("-scan-report.csv")
        assert summaries[0].name == f"{stem}-scan-summary.txt"
        summary = summaries[0].read_text(encoding="utf-8")
        assert summary.startswith("WESS EXECUTIVE SUMMARY")
        assert "VERDICT:" in summary
        # The pointer line names the full report file — it wraps at 78
        # columns and the placeholder footnote may follow it, so compare
        # with all whitespace stripped.
        compact = "".join(summary.split())
        assert "".join(f"Full report: {reports[0]}".split()) in compact
        assert "Summary written" in console.export_text()

    async def test_output_dir_created_if_missing(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        nested = tmp_path / "a" / "b" / "reports"
        cfg = make_cfg(
            f"{fixture_server.base_url}/secret.html",
            output_format="csv",
            output_dir=nested,
        )
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        files = list(nested.glob("*-scan-report.csv"))
        assert len(files) == 1


class TestVulnScan:
    """v0.2: passive network capture yields header, path, and CVE findings."""

    async def test_apache_header_and_wp_admin_path(
        self,
        fixture_server: FixtureServer,
        tmp_path: Path,
        make_cfg: Callable[..., ScanConfig],
        write_engine_config: Callable[..., Path],
    ) -> None:
        """The /apache fixture serves an Apache Server header and references
        /wp-admin; a scan must yield vuln_header, vuln_path, and cve_match
        findings against the seeded CVE database."""
        from wess.db.models import CveDatabase, CveRow

        db_path = tmp_path / "cve.db"
        database = CveDatabase(db_path)
        database.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0001",
                    "Apache HTTP Server",
                    "2.4.0",
                    "2.4.50",
                    9.8,
                    "Remote code execution via mod_cgi",
                    "2024-01-15",
                    "nvd",
                    vendor="Apache",
                    product_name="HTTP Server",
                    severity_label="critical",
                )
            ]
        )
        database.close()

        # The cache location is engine-managed: point the engine config at the
        # seeded DB so the scan's offline CVE lookup finds it.
        engine_data = load_engine_default_data()
        engine_data["cache"]["db_path"] = str(db_path)
        write_engine_config(engine_data)

        cfg = make_cfg(f"{fixture_server.base_url}/apache.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        text = console.export_text()
        assert "vuln_header" in text
        assert "Apache/2.4.49" in text
        assert "vuln_path" in text
        assert "cve_match" in text
        assert "CVE-2024-0001" in text


class TestIdorScan:
    """The IDOR surface pass end to end: idor_reference findings over the
    captured request URLs and bodies, with the silent guards held."""

    async def test_idor_references_found_with_guards_held(
        self,
        fixture_server: FixtureServer,
        tmp_path: Path,
        make_cfg: Callable[..., ScanConfig],
    ) -> None:
        """The idor fixture carries a numeric path segment, an
        identifier-named parameter and a JSON body parameter; UUID values
        (path, query and body), pagination segments and credential-named
        parameters stay out of the IDOR report."""
        cfg = make_cfg(
            f"{fixture_server.base_url}/idor.html",
            output_format="json",
            output_dir=str(tmp_path),
        )
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0, console.export_text()
        reports = sorted(tmp_path.glob("*-scan-report.json"))  # noqa: ASYNC240 — tiny test directory
        assert len(reports) == 1
        data = json.loads(reports[0].read_text())
        idor = [f for f in data["findings"] if f["finding_type"] == "idor_reference"]
        assert len(idor) == 3
        details = " | ".join(f["detail"] for f in idor)
        assert "numeric path segment '1001'" in details
        assert "query parameter 'invoice_id'='42'" in details
        assert "in request body: body parameter 'invoice_id'='42'" in details
        locations = " | ".join(f["location"] for f in idor)
        # The silent guards: unguessable identifiers, pagination segments
        # and credential-named parameters are not IDOR references.
        assert "550e8400" not in locations
        assert "/page/2" not in locations
        assert "api_key" not in locations
        # The unguessable-identifier guard holds inside request bodies too:
        # the UUID body posts to /api/users and stays silent.
        assert not any(location.endswith("/api/users") for location in locations.split(" | "))


class TestBodySecretScan:
    """The request-body secret pass end to end: a secret-format value in a
    JSON body field, a multipart form field and an XML element are
    reported; a plain-text body stays out."""

    async def test_body_secret_found_plain_text_silent(
        self,
        fixture_server: FixtureServer,
        tmp_path: Path,
        make_cfg: Callable[..., ScanConfig],
    ) -> None:
        """The body fixture carries a secret-format value in a JSON field,
        a multipart form field and an XML element; the plain-text POST
        carries no secret shape."""
        cfg = make_cfg(
            f"{fixture_server.base_url}/body_secrets.html",
            output_format="json",
            output_dir=str(tmp_path),
        )
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0, console.export_text()
        reports = sorted(tmp_path.glob("*-scan-report.json"))  # noqa: ASYNC240 — tiny test directory
        assert len(reports) == 1
        data = json.loads(reports[0].read_text())
        body = [f for f in data["findings"] if f["finding_type"] == "body_secret"]
        assert len(body) == 3
        assert {f["location"] for f in body} == {
            "network:body:notify_key",
            "network:body:upload_ref",
            "network:body:req.notify_key",
        }
        assert all(f["severity"] == "high" and f["detail"] == "Value matches known secret format" for f in body)


class TestHeaderSecretScan:
    """The request-header secret pass end to end: a secret-format value in
    a custom request header is reported; a JWT-shaped value is left to the
    token tier."""

    async def test_header_secret_found_jwt_left_to_token_tier(
        self,
        fixture_server: FixtureServer,
        tmp_path: Path,
        make_cfg: Callable[..., ScanConfig],
    ) -> None:
        """The header fixture carries a secret-format value in a custom
        header and a JWT in Authorization; only the former is a
        header_secret."""
        cfg = make_cfg(
            f"{fixture_server.base_url}/header_secrets.html",
            output_format="json",
            output_dir=str(tmp_path),
        )
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0, console.export_text()
        reports = sorted(tmp_path.glob("*-scan-report.json"))  # noqa: ASYNC240 — tiny test directory
        assert len(reports) == 1
        data = json.loads(reports[0].read_text())
        hdr = [f for f in data["findings"] if f["finding_type"] == "header_secret"]
        assert len(hdr) == 1
        assert hdr[0]["location"] == "network:x-notify-key"
        assert hdr[0]["severity"] == "high"
        assert hdr[0]["detail"] == "Value matches known secret format"
        # The JWT-shaped Authorization value is left to the token-analysis
        # tier: no header_secret rides it.
        assert all(f["location"] != "network:authorization" for f in hdr)


class TestParallelSyncScan:
    """``sync-cache`` and ``scan`` share one
    cache DB concurrently — the cache file stays in WAL mode and a scan's
    CVE lookups succeed while a sync-side write transaction is open."""

    def test_sync_cache_leaves_db_in_wal_mode(
        self,
        tmp_path: Path,
        mock_http: MockHttp,
        write_engine_config: Callable[..., Path],
    ) -> None:
        """Run ``wess sync-cache`` once, then the cache file reports
        ``PRAGMA journal_mode`` = ``wal`` to every later connection.

        A sync ``def`` test: the CLI drives the sync with ``asyncio.run``,
        which refuses to nest inside the async tests' running event loop
        (same reason as ``TestCliIntegration``)."""
        from builders import nvd_page, nvd_vuln

        db_path = tmp_path / "cve_cache.db"
        write_engine_config(db_path=db_path)
        page = nvd_page([nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=1)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        # mock_http patched AsyncClient.__init__ in this process; the CLI's
        # sync builds its own client, which the patch serves.
        mock_http(handler)
        result = runner.invoke(wess_app, ["sync-cache", "--source", "nvd"])
        assert result.exit_code == 0, result.output

        conn = sqlite3.connect(db_path)
        try:
            assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
            assert conn.execute("SELECT COUNT(*) FROM server_cves").fetchone()[0] == 1
        finally:
            conn.close()

    async def test_scan_reads_cache_while_write_transaction_is_open(
        self,
        fixture_server: FixtureServer,
        tmp_path: Path,
        make_cfg: Callable[..., ScanConfig],
        write_engine_config: Callable[..., Path],
        wess_log_records: list[str],
    ) -> None:
        """A real scan against the apache fixture completes with its
        ``cve_match`` findings while a sync-side writer holds an open,
        uncommitted write transaction over the whole scan: no
        ``database is locked`` warning from either side.  Holding the
        transaction deterministically guarantees the overlap described
        (a live concurrent sync would hit the same window)."""
        from wess.db.models import CveDatabase, CveRow

        db_path = tmp_path / "cve.db"
        database = CveDatabase(db_path)
        database.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0001",
                    "Apache HTTP Server",
                    "2.4.0",
                    "2.4.50",
                    9.8,
                    "Remote code execution via mod_cgi",
                    "2024-01-15",
                    "nvd",
                    vendor="Apache",
                    product_name="HTTP Server",
                    severity_label="critical",
                )
            ]
        )
        database.close()

        engine_data = load_engine_default_data()
        engine_data["cache"]["db_path"] = str(db_path)
        write_engine_config(engine_data)

        # The sync-side writer: an open write transaction (uncommitted rows)
        # spanning the entire scan, like a `sync-cache` mid-upsert.
        writer = sqlite3.connect(db_path, timeout=30.0)
        writer.execute("BEGIN")
        writer.executemany(
            "INSERT INTO server_cves (cve_id, product, source) VALUES (?, ?, ?)",
            [(f"CVE-2025-{i:06d}", "nginx/nginx", "osv") for i in range(5000)],
        )

        cfg = make_cfg(f"{fixture_server.base_url}/apache.html")
        console = make_console()
        code = await run_scan(cfg, console)
        try:
            assert code == 0
            text = console.export_text()
            # The scan's CVE lookups succeeded against the hot DB…
            assert "cve_match" in text
            assert "CVE-2024-0001" in text
            # …without ever hitting a lock (neither the DB open nor the
            # per-lookup paths logged one).
            assert not [m for m in wess_log_records if "database is locked" in m]
        finally:
            writer.commit()
            writer.close()

        # The writer's rows committed; a fresh reader sees them.
        reader = CveDatabase(db_path)
        try:
            assert len(reader.lookup_product("nginx/nginx")) == 5000
        finally:
            reader.close()


class TestCookieAudit:
    """Phase 1 client-side storage audit: the cookie surface."""

    async def test_script_set_token_cookie_found(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """cookies.html sets auth_token via document.cookie: entropy secret + missing-HttpOnly flag."""
        cfg = make_cfg(f"{fixture_server.base_url}/cookies.html")
        console = make_console()
        code = await run_scan(cfg, console)
        assert code == 0
        text = console.export_text()
        assert "storage_secret" in text
        assert "cookie_flags" in text
        assert "cookie:auth_token" in text
        assert "(script-set)" in text
        # Boring server-set cookies (HttpOnly session id, plain prefs) and a
        # script-set theme cookie stay finding-free.
        assert "php_session_id" not in text
        assert "cookie:theme" not in text
        assert "cookie:prefs" not in text

    async def test_long_lived_cookie_flagged(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        """cookies.html sets a max-age cookie past the 365-day limit: the expiry check flags it."""
        cfg = make_cfg(f"{fixture_server.base_url}/cookies.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "cookie:stale_theme" in text
        # Console wraps long details; collapse whitespace so the threshold phrase is checked intact.
        assert "over the 365-day limit" in " ".join(text.split())

    async def test_server_cookie_without_samesite_flagged(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """legacy_pref sends no SameSite: the jar says Lax, the captured header reveals the absence."""
        cfg = make_cfg(f"{fixture_server.base_url}/cookies.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "cookie:legacy_pref" in text
        assert "no SameSite attribute" in text

    async def test_storage_disabled_suppresses_audit(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/cookies.html", storage={"enabled": False})
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "storage_secret" not in text
        assert "cookie_flags" not in text

    async def test_cookie_surface_deselected_suppresses_audit(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/cookies.html", storage={"surfaces": []})
        console = make_console()
        assert await run_scan(cfg, console) == 0
        assert "storage_secret" not in console.export_text()

    async def test_cookie_check_flags_off_keeps_secrets(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/cookies.html", storage={"cookie_check_flags": False})
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "storage_secret" in text
        assert "cookie_flags" not in text


class TestWebStorageProbe:
    """Phase 3 client-side storage audit: the Web Storage surface."""

    async def test_web_storage_secrets_found(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        """localStorage/sessionStorage canaries across every matcher tier."""
        cfg = make_cfg(f"{fixture_server.base_url}/storage.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        # Key + value tiers on the planted AWS key.
        assert "localStorage:apiKey" in text
        assert "AKIATESTKEYFORUNITTEST"[: _ENGINE.secrets.preview_limit] in text
        # Gated entropy tier under a credential-like key.
        assert "localStorage:auth_token" in text
        # Opaque tier under a non-credential key.
        assert "localStorage:buildId" in text
        # Value tier on the decoded view of the base64-wrapped secret, plus
        # the opaque tier on the raw blob.
        assert "sessionStorage:ref" in text
        assert "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"[: _ENGINE.secrets.preview_limit] in text
        # Clean value under a clean key stays silent.
        assert "localStorage:theme" not in text

    async def test_web_storage_surface_deselected_suppresses_probe(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/storage.html", storage={"surfaces": ["cookies"]})
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "storage_secret" not in text
        assert "localStorage:apiKey" not in text

    async def test_cross_origin_frame_storage_found(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """A cross-origin iframe's storage is probed in that frame's own context."""
        cfg = make_cfg(f"{fixture_server.base_url}/storage_frame.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        # The child frame's finding carries its origin as a location suffix.
        # The finding line wraps after the location token (it fits under 80
        # columns), so the token stays intact for the substring check.
        assert "sessionStorage:child_ref@http://localhost" in text


class TestIndexedDbProbe:
    """Phase 4 client-side storage audit: the IndexedDB surface."""

    async def test_indexeddb_secrets_found(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        """Record values, Blob payloads and CryptoKeys across every probe path."""
        cfg = make_cfg(f"{fixture_server.base_url}/indexeddb.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        # Object record: secret under a credential key (key + value tiers).
        assert "indexeddb:appdb/sessions/u1/token" in text
        assert "AKIATESTKEYFORUNITTEST"[: _ENGINE.secrets.preview_limit] in text
        assert "indexeddb:appdb/sessions/u2/apiKey" in text
        # Scalar record value: matched at the record location.
        assert "indexeddb:appdb/tokens/raw" in text
        assert "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"[: _ENGINE.secrets.preview_limit] in text
        # Blob payload: sliced under the cap, then matched.
        assert "indexeddb:appdb/blobs/b1/file" in text
        # CryptoKey: presence finding; the key material never crosses.
        assert "indexeddb:appdb/keys/k1" in text
        assert "<CryptoKey>" in text
        # Clean value under a clean key stays silent.
        assert "indexeddb:appdb/sessions/u1/theme" not in text

    async def test_indexeddb_surface_deselected_suppresses_probe(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/indexeddb.html", storage={"surfaces": ["cookies"]})
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "indexeddb:" not in text
        assert "storage_secret" not in text


class TestCacheProbe:
    """Phase 5 client-side storage audit: the Cache API surface."""

    async def test_cache_secrets_found(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        """Query params, credential headers and body excerpts across every probe path."""
        cfg = make_cfg(f"{fixture_server.base_url}/cache.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        # Every finding location carries the cache-surface prefix. Long
        # locations wrap after the location token (each fits under 80
        # columns), so short suffixes stay intact for the substring checks.
        assert "cache:wess-fixture" in text
        # Query parameter: key tier on the name, value tier on the AKIA
        # value; the query value never enters a location.
        assert "api/data?api_key" in text
        assert "AKIATESTKEYFORUNITTEST"[: _ENGINE.secrets.preview_limit] in text
        # High-entropy value under a credential-shaped parameter: the gated
        # entropy tier fires on the name.
        assert "download?token" in text
        assert "High-entropy value" in text
        # Credential header on the cached response.
        assert "response-headers/x-api-key" in text
        # Body excerpt: the secret lives inside a text-ish body under the cap.
        assert "data.json/body" in text
        assert "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"[: _ENGINE.secrets.preview_limit] in text
        # Suspicious cached path: the probe-native vuln_path type.
        assert "vuln_path" in text
        assert "suspicious path pattern" in text
        # Clean entry: a clean query parameter under a clean name stays silent.
        assert "style.css" not in text

    async def test_cache_surface_deselected_suppresses_probe(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/cache.html", storage={"surfaces": ["cookies"]})
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "cache:" not in text
        assert "storage_secret" not in text


class TestOpfsProbe:
    """Phase 5 client-side storage audit: the OPFS surface."""

    async def test_opfs_secrets_found(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        """File contents across every probe path: value tier, nested dirs, over-cap excerpts."""
        cfg = make_cfg(f"{fixture_server.base_url}/opfs.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        # Every finding location carries the opfs prefix. Short location
        # tokens stay intact for the substring checks.
        assert "opfs:notes.txt" in text
        # The file content is the value: the preview is the content's
        # first `preview_limit` characters, so the canary appears inside
        # the "api_key="-prefixed prefix.
        assert "api_key=AKIATESTKEYFORUNITTEST"[: _ENGINE.secrets.preview_limit] in text
        # Nested directory: the walk joins the path into the location.
        assert "opfs:config/settings.json" in text
        assert "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"[: _ENGINE.secrets.preview_limit] in text
        # Over-cap file: the excerpt under the byte cap is matched.
        assert "opfs:big2.txt" in text
        # Extension gate, NUL sniff, invalid UTF-8, past-cap content and
        # clean prose stay finding-free.
        assert "opfs:image.bin" not in text
        assert "opfs:fake.txt" not in text
        assert "opfs:broken.txt" not in text
        assert "opfs:big.txt" not in text
        assert "readme.md" not in text

    async def test_opfs_surface_deselected_suppresses_probe(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/opfs.html", storage={"surfaces": ["cookies"]})
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "opfs:" not in text
        assert "storage_secret" not in text


class TestSwProbe:
    """Phase 6 client-side storage audit: the Service Worker + Push surfaces."""

    async def test_service_worker_registration_script_and_control(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """Registration enumerated, controlled page flagged, worker script scanned."""
        cfg = make_cfg(f"{fixture_server.base_url}/sw.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        # The registration is enumerated at its scope …
        assert "service_worker" in text
        assert "sw:" in text
        # … the page it controls is flagged …
        assert "sw:controller" in text
        # … and its script is fetched and scanned: the value-tier finding
        # lands at the script URL.  (The preview is the script's leading
        # characters, capped — the canary itself stays out.)
        assert "storage_secret" in text
        assert "sw.js" in text
        # The push half runs too, but a local fixture cannot hold a real
        # push subscription (PushManager.subscribe needs a push service),
        # so no push_subscription finding is expected.
        assert "push_subscription" not in text

    async def test_sw_surface_deselected_suppresses_probe(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/sw.html", storage={"surfaces": ["cookies"]})
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "sw:" not in text
        assert "service_worker" not in text
        assert "storage_secret" not in text


class TestTokenAnalysis:
    """Phase 7 client-side storage audit: JWT token analysis across surfaces."""

    async def test_jwt_tokens_decoded_across_surfaces(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """localStorage + cookie + network canaries; dedup folds same-value findings."""
        cfg = make_cfg(f"{fixture_server.base_url}/tokens.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        # The alg=none canary: the localStorage and cookie copies of the
        # same token fold into one finding carrying a cross-reference.
        assert "token_analysis" in text
        assert "alg=none" in text
        assert "also reported at" in text
        # The HS256 tokens: at the preview cap they share one preview (the
        # JWT header prefix), so the sensitive-claims copy and the network
        # copy fold into the expired keeper — its detail survives, its
        # cross-reference list carries both folded locations, and the
        # correlation pass ties the stored value back to the captured
        # header.  The annotation wraps mid-phrase at the console width,
        # so it is checked on whitespace-normalized text.
        assert "exp=1600000000" in text
        assert "network:authorization" in text
        assert "localStorage:jwt_sensitive" in text
        flat = " ".join(text.split())
        assert "also observed in a captured" in flat
        # The clean token (signed, future exp) stays silent.
        assert "jwt_clean" not in text

    async def test_storage_disabled_suppresses_token_analysis(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/tokens.html", storage={"enabled": False})
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "token_analysis" not in text
        assert "alg=none" not in text


class TestPosture:
    """Phase 7 client-side storage audit: the Posture surface."""

    async def test_child_frame_blocked_features_reported(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """The iframe's camera/microphone restrictions surface as posture findings."""
        cfg = make_cfg(f"{fixture_server.base_url}/posture_frame.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        # The child frame's findings carry its origin as a location suffix
        # (the finding line wraps after the location token, so the token
        # stays intact for the substring check).
        assert "feature-policy:camera@http://localhost" in text
        assert "feature-policy:microphone@http://localhost" in text
        # A fresh context grants nothing: no permission findings.
        assert "permission:" not in text
        # The fixture server is a secure context (127.0.0.1 / localhost), so
        # the insecure-context finding does not fire.
        assert "Page is not a secure context" not in text
        # Posture observations are reported as their own set, under their own
        # heading, not mixed into the findings list. The exact count depends on
        # the browser's default iframe policy, so only the heading is checked.
        assert "Posture Findings (" in text

    async def test_posture_surface_deselected_suppresses_probe(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/posture_frame.html", storage={"surfaces": ["cookies"]})
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "feature-policy:" not in text
        assert "permission_posture" not in text

    async def test_posture_flag_disabled_suppresses_probe(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/posture_frame.html", storage={"posture_enabled": False})
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "feature-policy:" not in text
        assert "permission_posture" not in text


class TestQuotaInventory:
    """Phase 8 client-side storage audit: the quota/persistence inventory."""

    async def test_usage_finding_at_zero_threshold(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """Threshold 0 reports the usage inventory on every scan."""
        cfg = make_cfg(
            f"{fixture_server.base_url}/storage.html",
            storage={"surfaces": ["web_storage", "quota"], "quota_usage_threshold": 0},
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "storage_quota" in text
        assert "quota:usage" in text
        # A fresh context holds the best-effort bucket: no persistence
        # finding, and no secret elevated by persistence.
        assert "quota:persistence" not in text
        assert "persistent storage: survives" not in text

    async def test_threshold_above_usage_suppresses_the_finding(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/storage.html",
            storage={"surfaces": ["quota"], "quota_usage_threshold": 1},
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "quota:usage" not in text

    async def test_surface_deselected_suppresses_probe(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/storage.html",
            storage={"surfaces": ["cookies"], "quota_usage_threshold": 0},
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        assert "quota:usage" not in text
        assert "storage_quota" not in text


class TestLazyStorageProbe:
    """The lazy/SPA second-probe pass — storage written after the
    initial snapshot is caught by the settle-delay re-probe and diff."""

    async def test_second_probe_catches_lazy_write_and_mutation(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """Deterministic: snapshot → script-written change → re-probe → diff."""
        cfg = make_cfg(f"{fixture_server.base_url}/storage.html", storage={"lazy_probe_settle_ms": 0})
        async with BrowserController() as ctrl:
            await ctrl.start(cfg)
            await ctrl.navigate(cfg.target_url)
            first = await probe_web_storage(ctrl.page, _ENGINE.secrets, _ENGINE.probe_limits)
            assert first, "the fixture's canaries must give the snapshot something to diff against"
            # The SPA writes after the snapshot: a new key and a rotated value.
            canary = "ghp_aB3dE5gH7iJ9kL1mN4pQ6rS8tU0vW2xY4z6B"  # gitleaks:allow
            cap = _ENGINE.secrets.preview_limit
            await ctrl.page.evaluate(
                "() => {"
                " sessionStorage.setItem('refresh_token', 'Q2w3e4r5t6y7u8i9o0p1a2s3d4f5g6h7j8k9l0');"  # gitleaks:allow
                " localStorage.setItem('apiKey', '" + canary + "');"  # gitleaks:allow
                " }"
            )
            second = await probe_lazy_storage(
                ctrl.page, _ENGINE.secrets, _ENGINE.network, cfg.storage, _ENGINE.probe_limits, _ENGINE.finding_scoring
            )
            lazy = diff_lazy_findings(first, second)
            writes = [f for f in lazy if f["detail"].endswith(LAZY_WRITE_NOTE)]
            mutations = [f for f in lazy if f["detail"].endswith(LAZY_MUTATION_NOTE)]
            # The unseen key is a lazy write; the rotated value at a known
            # location is a mutation.
            assert {f["location"] for f in writes} == {"sessionStorage:refresh_token"}
            assert {f["location"] for f in mutations} == {"localStorage:apiKey"}
            assert any(f["value_preview"] == canary[:cap] for f in mutations)
            # Unchanged canaries are the same observation twice: skipped.
            locations = {f["location"] for f in lazy}
            assert "localStorage:buildId" not in locations
            assert "localStorage:auth_token" not in locations
            assert "sessionStorage:ref" not in locations

    async def test_scan_reports_lazy_write_and_mutation(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        """End-to-end: the fixture's 2500 ms writes land inside the settle window."""
        cfg = make_cfg(
            f"{fixture_server.base_url}/lazy_storage.html",
            output_format="json",
            output_dir=tmp_path / "reports",
            storage={"lazy_probe_settle_ms": 4000},
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        import json

        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        by_location: dict[str, list[dict[str, Any]]] = {}
        for f in data["findings"]:
            by_location.setdefault(f["location"], []).append(f)
        # The initial snapshot's finding is reported (once, without a lazy note).
        assert "localStorage:apiKey" in by_location
        assert not any(LAZY_WRITE_NOTE in f["detail"] for f in by_location["localStorage:apiKey"])
        # The lazy write and the mutation are reported, annotated.
        assert any(LAZY_WRITE_NOTE in f["detail"] for f in by_location.get("sessionStorage:refresh_token", []))
        mutated = by_location.get("localStorage:session_token", [])
        assert any(LAZY_MUTATION_NOTE in f["detail"] for f in mutated)
        cap = _ENGINE.secrets.preview_limit
        assert any(f["value_preview"] == "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"[:cap] for f in mutated)

    async def test_lazy_probe_disabled_skips_the_second_pass(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/lazy_storage.html",
            output_format="json",
            output_dir=tmp_path / "reports",
            storage={"lazy_probe_enabled": False},
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        import json

        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        locations = {f["location"] for f in data["findings"]}
        # The initial snapshot still runs...
        assert "localStorage:apiKey" in locations
        # ...but there is no second pass: no lazy notes, and the scan ends
        # before the fixture's 2500 ms writes land.
        assert not any("lazy second probe" in f["detail"] for f in data["findings"])
        assert "sessionStorage:refresh_token" not in locations


class TestEscapeSurfaces:
    """The escape surfaces (beacon / cross_tab / postmessage): what the page
    itself sends across the boundary is reported, and deselecting the
    surfaces silences the whole pass."""

    async def test_scan_reports_escape_findings(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/escapes.html", output_format="json", output_dir=tmp_path / "reports")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        import json

        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        by_location: dict[str, list[dict[str, Any]]] = {}
        for f in data["findings"]:
            by_location.setdefault(f["location"], []).append(f)
        base = fixture_server.base_url
        cap = _ENGINE.secrets.preview_limit
        # Beacon endpoint query parameter: the api_key name + the AKIA value
        # (key tier + value tier, same preview — dedup folded them).
        query = by_location["beacon:" + base + "/collect?api_key"]
        assert any(f["finding_type"] == "beacon_exposure" and f["value_preview"] == "AKIATESTKEYFORUNITTEST"[:cap] for f in query)
        # Beacon payload.
        payload = by_location["beacon:" + base + "/telemetry/payload"]
        assert any(
            f["finding_type"] == "beacon_exposure" and f["value_preview"] == "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"[:cap]
            for f in payload
        )
        # Cross-tab: the channel observation, the message match, the storage listener.
        channel = by_location["broadcast:session-sync"]
        # The JSON report excludes matched_pattern: pin the observations on
        # their detail text.
        assert any("delivered to every same-origin tab" in f["detail"] for f in channel)
        # The high tier's preview is the stringified message, truncated at
        # the cap — the token's leading characters still show.
        ghp_pat = "ghp_aB3dE5gH7iJ9kL1mN4pQ6rS8tU0vW2xY4z6B"  # gitleaks:allow
        sent = json.dumps({"access_token": ghp_pat}, separators=(",", ":"))
        assert any(f["severity"] == "high" and f["value_preview"] == sent[:cap] for f in channel)
        assert any("cross-tab storage events" in f["detail"] for f in by_location["storage-event:listener"])
        # Wildcard postMessage: the aggregate observation counts 2 messages.
        wild = by_location["postmessage:*"]
        assert any("2 message(s)" in f["detail"] for f in wild)
        assert any(
            f["finding_type"] == "wildcard_postmessage" and f["value_preview"] == "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"[:cap]
            for f in wild
        )

    async def test_escape_surfaces_disabled(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/escapes.html",
            output_format="json",
            output_dir=tmp_path / "reports",
            storage={"surfaces": ["cookies"]},
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        import json

        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        # No escape surface enabled: no instrumentation, no escape findings.
        assert not any(
            f["location"].startswith(("beacon:", "broadcast:", "postmessage:", "storage-event:")) for f in data["findings"]
        )
        assert not any(
            f["finding_type"] in {"beacon_exposure", "cross_tab_leak", "wildcard_postmessage"} for f in data["findings"]
        )


class TestUrlQueryScan:
    """Phase 7 request-URL query scanning: secrets riding record URLs."""

    async def test_url_query_findings(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/url_secrets.html",
            output_format="json",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0

        import json

        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        by_location: dict[str, list[dict[str, Any]]] = {}
        for f in data["findings"]:
            by_location.setdefault(f["location"], []).append(f)
        base = fixture_server.base_url
        cap = _ENGINE.secrets.preview_limit
        # The img request: key tier + value tier, same preview — folded by dedup.
        track = by_location[base + "/track?api_key"]
        assert any(
            f["finding_type"] == "url_secret" and f["value_preview"] == "AKIATESTKEYFORUNITTEST"[:cap] and f["severity"] == "high"
            for f in track
        )
        # The fetch: a JWT in a query parameter keeps token_analysis.
        session = by_location[base + "/api/session?jwt"]
        assert any(f["finding_type"] == "token_analysis" and f["severity"] == "high" for f in session)


class TestLibraryInventory:
    """The JS library inventory: names + versions from records and runtime globals."""

    async def test_library_inventory(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/libraries.html",
            output_format="json",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0

        import json

        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        # The CDN-path-shaped script (the URL is the fingerprint), the
        # versioned-filename script, the served license banner, and the
        # probed runtime globals are all identified.
        libs = {(lib["name"], lib["version"]): lib["source_url"] for lib in data["libraries"]}
        assert ("fakelib", "1.2.3") in libs
        assert libs[("fakelib", "1.2.3")].endswith("/ajax/libs/fakelib/1.2.3/fakelib.js")
        assert ("mylib", "1.2.3") in libs
        assert libs[("mylib", "1.2.3")].endswith("/assets/mylib.js")
        assert ("react", "18.2.0") in libs
        assert libs[("react", "18.2.0")] == f"{fixture_server.base_url}/libraries.html"
        assert ("lodash", "4.17.21") in libs
        assert ("jquery", "3.7.1") in libs
        assert libs[("jquery", "3.7.1")].endswith("/static/js/jquery-3.7.1.js")


class TestFindingRanking:
    """The report ranking contract (README: Output formats): findings are
    ordered by descending ``(severity, confidence)`` — severity dominates and
    confidence only breaks ties within one severity level — in every format."""

    async def test_console_ranks_findings_by_severity_then_confidence(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/secret.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        output = console.export_text()
        # The deterministic fixture page + the shipped engine yield exactly
        # eight findings — seven counted plus one demoted placeholder: the
        # count header and the severity summary line are user-visible output
        # a refactor must not change.
        assert "7 finding(s) (+1 placeholder/example value(s) — demoted, not counted)" in output
        assert "Scan complete — 3 high, 3 medium, 1 info" in output
        assert "1 placeholder/example value(s) detected and excluded" in output
        # Every finding renders its risk_mapping text as a ``risk:`` line.
        assert output.count("risk:") == 8
        # Descending (severity, confidence), pinned by anchor order: the 0.9
        # value tier leads, the 0.6 opaque tier follows inside the same
        # severity, the key tier and the placeholder trail. Anchors are the
        # type+location tokens, not the rendered column alignment.
        marks = [
            "secret_value at apiKey",
            "secret_value at encodedSecret (confidence high)",
            "secret_value at encodedSecret (confidence medium)",
            "secret_key at apiKey",
            "secret_key at config.aws_secret",
            "secret_key at encodedSecret",
            "vuln_header at",
            "secret_placeholder at config.aws_secret",
        ]
        positions: list[int] = []
        for mark in marks:
            assert mark in output, mark
            positions.append(output.index(mark))
        assert positions == sorted(positions)

    async def test_json_report_keeps_the_ranked_order(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/secret.html",
            output_format="json",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        import json

        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        # The exact ranked sequence for the deterministic fixture page: the
        # JSON array carries the same (severity, confidence) order the console
        # prints, confidence as its band label (ranking still compares the
        # numeric scores — the labels only shape what the report shows).
        assert [(f["severity"], f["confidence"], f["finding_type"], f["location"]) for f in data["findings"]] == [
            ("high", "high", "secret_value", "apiKey"),
            ("high", "high", "secret_value", "encodedSecret"),
            ("high", "medium", "secret_value", "encodedSecret"),
            ("medium", "medium", "secret_key", "apiKey"),
            ("medium", "medium", "secret_key", "config.aws_secret"),
            ("medium", "medium", "secret_key", "encodedSecret"),
            ("info", "high", "vuln_header", f"{fixture_server.base_url}/secret.html"),
            ("info", "low", "secret_placeholder", "config.aws_secret"),
        ]
        # Page-context findings are never third-party.
        assert all(f["third_party"] is False for f in data["findings"])


class TestPlaceholderTallyConsistency:
    """The console's closing tally and the executive summary's verdict count
    the same set: demoted placeholder findings are footnoted on both surfaces
    and counted on neither.  (They used to disagree — the console counted
    placeholders, the summary lifted them out.)"""

    async def test_console_and_summary_agree_when_a_placeholder_fires(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig], tmp_path: Path
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/secret.html", output_dir=tmp_path / "reports")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        output = console.export_text()
        summaries = list((tmp_path / "reports").glob("*-scan-summary.txt"))
        assert len(summaries) == 1
        summary = summaries[0].read_text()
        # The fixture page's eight findings: seven counted, one demoted
        # placeholder — the same seven on both surfaces, the same footnote.
        assert "7 finding(s) (+1 placeholder/example value(s) — demoted, not counted)" in output
        assert "VERDICT: 7 finding(s) — 3 high, 3 medium, 1 info" in summary
        console_tally = output.split("Scan complete — ")[1].splitlines()[0]
        summary_tally = summary.split("VERDICT: 7 finding(s) — ")[1].splitlines()[0]
        assert console_tally == summary_tally == "3 high, 3 medium, 1 info"
        assert "Note: 1 placeholder/example value(s) detected and excluded" in output


class TestEmptyScan:
    """A scan that finds nothing reports it plainly (README: Output formats):
    the console says so in its own words, and the file formats emit the empty
    sets. The engine's network lists are emptied and the CVE cache points at
    a missing DB so the fixture server's ``Server`` header cannot contribute
    a finding — the scan itself is genuinely clean."""

    @pytest.fixture(autouse=True)
    def quiet_engine(self, write_engine_config: Callable[..., Path], tmp_path: Path) -> None:
        data = load_engine_default_data()
        data["network"]["fingerprint_headers"] = []
        data["network"]["suspicious_paths"] = []
        data["cache"]["db_path"] = str(tmp_path / "missing-cve.db")
        write_engine_config(data)

    async def test_console_reports_a_clean_scan(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/index.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        output = console.export_text()
        assert "✓ No security findings detected" in output
        assert "Scan complete — no findings" in output
        # Empty sets render no sections at all.
        assert "Posture Findings" not in output
        assert "JavaScript Libraries" not in output

    async def test_json_report_reports_empty_sets(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/index.html",
            output_format="json",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        import json

        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        assert data["findings"] == []
        assert data["postureFindings"] == []
        assert data["libraries"] == []

    async def test_html_report_renders_the_empty_state(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/index.html",
            output_format="html",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        files = list((tmp_path / "reports").glob("*-scan-report.html"))
        assert len(files) == 1
        content = files[0].read_text()
        # The empty-state paragraph stands in for the findings table, and no
        # named section is rendered for an empty posture set or inventory.
        assert "No security findings detected." in content
        assert "<h2>Posture Findings</h2>" not in content
        assert "<h2>JavaScript Libraries</h2>" not in content

    async def test_csv_report_emits_only_the_header(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/index.html",
            output_format="csv",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        files = list((tmp_path / "reports").glob("*-scan-report.csv"))
        assert len(files) == 1
        content = files[0].read_text()
        # Header row only: the labelled posture/library sections are omitted
        # when their sets are empty.
        lines = content.strip().splitlines()
        assert len(lines) == 1
        assert lines[0].startswith("finding_type,severity,confidence,location,detail,value_preview,risk,third_party,")
        assert "Posture Findings" not in content
        assert "JavaScript Libraries" not in content


class TestThirdPartyMarking:
    """Every finding carries the ``third_party`` flag: the storage finding
    from the cross-origin child frame (``localhost`` vs the ``127.0.0.1``
    target host) is third-party; the page-context network finding is not."""

    async def test_json_flags_cross_origin_findings(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/storage_frame.html",
            output_format="json",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        import json

        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        # The child frame's finding carries its origin as an @-suffix and is
        # flagged third-party (the dedup pass folded the duplicate
        # observations into the one flagged finding).
        child = [f for f in data["findings"] if f["location"].startswith("sessionStorage:child_ref@")]
        assert child, "the cross-origin frame's storage canary must be found"
        assert all(f["third_party"] is True for f in child)
        # The page-context network finding (located at the 127.0.0.1 target)
        # is first-party.
        headers = [f for f in data["findings"] if f["finding_type"] == "vuln_header"]
        assert headers
        assert all(f["third_party"] is False for f in headers)

    async def test_console_marks_third_party_findings(
        self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(f"{fixture_server.base_url}/storage_frame.html")
        console = make_console()
        assert await run_scan(cfg, console) == 0
        text = console.export_text()
        # The marker trails the confidence label on the flagged line; the
        # first-party network finding carries none — exactly one marker.
        assert text.count("(third-party domain)") == 1
        assert "sessionStorage:child_ref@http://localhost" in text


class TestReportSetSections:
    """Posture findings and the JS library inventory are separate named sets
    in every format — never mixed into the findings list."""

    async def test_json_posture_entries_carry_only_the_slim_model(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/posture_frame.html",
            output_format="json",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        import json

        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        posture = data["postureFindings"]
        # The exact count depends on the browser's default iframe policy; the
        # slim model contract does not: three keys, no severity/confidence.
        assert posture, "the fixture frame's blocked features must surface"
        assert all(sorted(p.keys()) == ["detail", "finding_type", "location"] for p in posture)
        # The regular set never mixes in posture observations.
        assert all(f["finding_type"] != "permission_posture" for f in data["findings"])

    async def test_csv_appends_labelled_posture_section(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/posture_frame.html",
            output_format="csv",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        files = list((tmp_path / "reports").glob("*-scan-report.csv"))
        assert len(files) == 1
        content = files[0].read_text()
        # After the findings block: a label row, the slim header, one row per
        # observation.
        assert "Posture Findings\nfinding_type,location,detail\n" in content
        assert "permission_posture,feature-policy:" in content

    async def test_html_renders_the_posture_section(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/posture_frame.html",
            output_format="html",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        files = list((tmp_path / "reports").glob("*-scan-report.html"))
        assert len(files) == 1
        content = files[0].read_text()
        assert "<h2>Posture Findings</h2>" in content
        assert "permission_posture" in content
        # The child frame's origin suffix survives into the Location column.
        assert "feature-policy:camera@http://localhost" in content

    async def test_csv_appends_labelled_library_section(
        self,
        fixture_server: FixtureServer,
        tmp_path: Path,
        make_cfg: Callable[..., ScanConfig],
        write_engine_config: Callable[..., Path],
    ) -> None:
        # Hermetic: the engine's CVE cache points at a missing DB, so no
        # cve_match row depends on the developer's synced cache.
        write_engine_config(db_path=tmp_path / "missing-cve.db")
        cfg = make_cfg(
            f"{fixture_server.base_url}/libraries.html",
            output_format="csv",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        files = list((tmp_path / "reports").glob("*-scan-report.csv"))
        assert len(files) == 1
        content = files[0].read_text()
        assert "JavaScript Libraries\nname,version,source_url\n" in content
        assert "fakelib,1.2.3," in content
        assert "jquery,3.7.1," in content

    async def test_html_renders_the_library_section(
        self,
        fixture_server: FixtureServer,
        tmp_path: Path,
        make_cfg: Callable[..., ScanConfig],
        write_engine_config: Callable[..., Path],
    ) -> None:
        write_engine_config(db_path=tmp_path / "missing-cve.db")
        cfg = make_cfg(
            f"{fixture_server.base_url}/libraries.html",
            output_format="html",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        files = list((tmp_path / "reports").glob("*-scan-report.html"))
        assert len(files) == 1
        content = files[0].read_text()
        assert "<h2>JavaScript Libraries</h2>" in content
        assert "fakelib" in content


class TestValuePreviewPolicy:
    """Value previews never carry more than the configured ``preview_limit`` —
    the preview policy every value-bearing surface shares — in the JSON report too."""

    async def test_previews_are_capped_at_the_preview_limit(
        self, fixture_server: FixtureServer, tmp_path: Path, make_cfg: Callable[..., ScanConfig]
    ) -> None:
        cfg = make_cfg(
            f"{fixture_server.base_url}/tokens.html",
            output_format="json",
            output_dir=tmp_path / "reports",
        )
        console = make_console()
        assert await run_scan(cfg, console) == 0
        import json

        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        previews = [f["value_preview"] for f in data["findings"] if f["value_preview"]]
        cap = _ENGINE.secrets.preview_limit
        assert previews
        assert all(len(p) <= cap for p in previews)
        # The JWT canaries are longer than the cap: at least one preview sits
        # exactly at it (truncated, never passed through whole).
        assert any(len(p) == cap for p in previews)


class TestMaxDepthPruning:
    """``walker.max_depth`` prunes the graph walk: the canary three levels
    under ``window`` (a.b.c.apiKey) is reached at the default depth and never
    reached at depth 2."""

    async def test_max_depth_prunes_the_walk(self, fixture_server: FixtureServer, make_cfg: Callable[..., ScanConfig]) -> None:
        url = f"{fixture_server.base_url}/deep.html"
        console = make_console()
        assert await run_scan(make_cfg(url, **{"walker.max_depth": 2}), console) == 0
        shallow = console.export_text()
        assert "AKIATESTKEYFORUNITTEST"[: _ENGINE.secrets.preview_limit] not in shallow
        assert "a.b.c.apiKey" not in shallow

        console = make_console()
        assert await run_scan(make_cfg(url), console) == 0
        deep = console.export_text()
        assert "AKIATESTKEYFORUNITTEST"[: _ENGINE.secrets.preview_limit] in deep
        assert "a.b.c.apiKey" in deep


class TestReportScript:
    """Behavioral coverage of the inlined report UI script
    (``report_script.js``): column sorting (text and numeric ``data-sort``
    keys), keyboard activation, the search filter, the no-match notice,
    zebra striping, and the severity color bands.

    The script is a document-centric IIFE — a Node DOM stub would cost more
    than driving the real browser — so it is exercised here against the
    rendered report in real Chromium.
    """

    async def test_sort_search_and_severity_colors(self, tmp_path: Path) -> None:
        findings: list[Finding | PostureFinding] = [
            make_finding(
                finding_type="secret_value", severity="high", confidence=0.9, location="window.apiKey", value_preview="AAA-1"
            ),
            make_finding(
                finding_type="cve_match",
                severity="critical",
                confidence=0.95,
                location="Server: Jetty(12.0.9)",
                value_preview="BBB-2",
            ),
            make_finding(
                finding_type="cookie_flags", severity="low", confidence=0.4, location="cookie:session", value_preview="CCC-3"
            ),
        ]
        html = render_html(findings, "http://example.test/", bands=load_engine_config().confidence_bands)
        report = tmp_path / "report.html"
        report.write_text(html)

        async with async_playwright() as pw:
            browser = await pw.chromium.launch()
            try:
                page = await browser.new_page()
                await page.goto(report.as_uri())

                async def column(index: int) -> list[str]:
                    js = f"() => Array.from(document.querySelectorAll('tbody tr')).map(r => r.cells[{index}].textContent)"
                    result: list[str] = await page.evaluate(js)
                    return result

                # Text column: insertion order, then alphabetical, then reversed.
                assert await column(1) == ["secret_value", "cve_match", "cookie_flags"]
                await page.click("thead th:nth-child(2)")
                assert await column(1) == ["cookie_flags", "cve_match", "secret_value"]
                assert await page.get_attribute("thead th:nth-child(2)", "class") == "sort-asc"
                assert await page.get_attribute("thead th:nth-child(2)", "aria-sort") == "ascending"
                await page.click("thead th:nth-child(2)")
                assert await column(1) == ["secret_value", "cve_match", "cookie_flags"]
                assert await page.get_attribute("thead th:nth-child(2)", "class") == "sort-desc"
                assert await page.get_attribute("thead th:nth-child(2)", "aria-sort") == "descending"

                # Numeric data-sort column: severity rank, 0 = most severe first.
                await page.click("thead th:nth-child(1)")
                assert await column(0) == ["CRITICAL", "HIGH", "LOW"]

                # Severity cells carry the band color inline.
                colors = await page.evaluate(
                    "() => Array.from(document.querySelectorAll('tbody tr td:first-child')).map(c => c.getAttribute('style'))"
                )
                assert "#dc2626" in colors[0]
                assert "#ea580c" in colors[1]
                assert "#0891b2" in colors[2]

                # Keyboard activation on the focused header toggles direction.
                await page.focus("thead th:nth-child(1)")
                await page.press("thead th:nth-child(1)", "Enter")
                assert await column(0) == ["LOW", "HIGH", "CRITICAL"]

                # Zebra striping on visible rows.
                alts = await page.evaluate(
                    "() => Array.from(document.querySelectorAll('tbody tr')).map(r => r.classList.contains('alt'))"
                )
                assert alts == [False, True, False]

                # Search filter: every term must appear in the row text.
                await page.fill("#wess-search", "critical")
                assert await page.text_content("#wess-status") == "Showing 1 of 3 finding(s) matching the filter."
                hidden = await page.evaluate("() => Array.from(document.querySelectorAll('tbody tr')).map(r => r.hidden)")
                assert hidden == [True, True, False]  # current order: LOW, HIGH, CRITICAL

                # No-match notice, then a full restore on clearing.
                await page.fill("#wess-search", "zzz-nothing")
                assert await page.is_visible("#wess-nomatch")
                assert await page.text_content("#wess-status") == "Showing 0 of 3 finding(s) matching the filter."
                await page.fill("#wess-search", "")
                assert await page.text_content("#wess-status") == "Showing 3 of 3 finding(s)."
                hidden = await page.evaluate("() => Array.from(document.querySelectorAll('tbody tr')).map(r => r.hidden)")
                assert hidden == [False, False, False]
            finally:
                await browser.close()


#: The advisories the live feeds carry for the demo banner's ``gunicorn/19.4.5``
#: (``Server: gunicorn/19.4.5``, see examples/serve.py), re-expressed as the
#: three feeds' own API payloads.  TestDemoSmoke serves them through mocked
#: transports so the demo's online scan fires its cve_match findings without a
#: synced cache or the network.
_GUNICORN_NVD = nvd_page(
    [
        nvd_vuln(
            "CVE-2018-1000164",
            "gunicorn",
            "gunicorn",
            "19.4.5",
            score=7.5,
            desc="gunicorn 19.4.5 CRLF header injection in process_headers (fixed in 19.5.0).",
        ),
    ],
    total=1,
)
_GUNICORN_GITHUB = [
    gh_advisory(
        "CVE-2018-1000164",
        "gunicorn",
        range_str="< 19.5.0",
        ghsa_id="GHSA-32pc-xphx-q4f6",
        summary="gunicorn CRLF header injection",
    ),
    gh_advisory(
        "CVE-2024-6827",
        "gunicorn",
        range_str="< 22.0.0",
        ghsa_id="GHSA-hc5x-x2vx-497g",
        summary="gunicorn HTTP request/response smuggling",
    ),
    gh_advisory(
        "CVE-2024-1135",
        "gunicorn",
        range_str="< 22.0.0",
        ghsa_id="GHSA-w3h3-4rj7-4ph4",
        summary="gunicorn request smuggling endpoint-restriction bypass",
    ),
]
_GUNICORN_OSV = {
    "vulns": [
        osv_record(
            "PYSEC-2018-1001",
            aliases=["CVE-2018-1000164"],
            name="gunicorn",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "19.5.0"}]}],
        ),
        osv_record(
            "PYSEC-2024-1002",
            aliases=["CVE-2024-6827"],
            name="gunicorn",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "22.0.0"}]}],
        ),
        osv_record(
            "PYSEC-2024-1003",
            aliases=["CVE-2024-1135"],
            name="gunicorn",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "22.0.0"}]}],
        ),
        osv_record(
            "MAL-2025-4832",
            aliases=["GHSA-vc52-4cmq-ffrw"],
            ecosystem="npm",
            name="gunicorn",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
        ),
    ]
}


class TestDemoSmoke:
    """The bundled ``examples/`` demo: the README's "every finding type fires"
    claim, turned into a build failure.

    Serves the demo with its own server (``examples/serve.py``) and scans it
    the way ``make demo`` does — online — with the live-feed queries the
    banner's ``gunicorn/19.4.5`` triggers answered by mocked transports
    serving the advisories the feeds carry for that version.  Asserts every
    ``risk_mapping`` key except ``default`` produced at least one finding in
    the JSON report.
    """

    async def test_demo_fires_every_risk_mapping_type(
        self,
        make_cfg: Callable[..., ScanConfig],
        mock_http: MockHttp,
        tmp_path: Path,
    ) -> None:
        # Online scan against mocked feeds: mock_http routes the orchestrator's
        # feed client — it builds its own httpx.AsyncClient — through a
        # MockTransport answering each feed's gunicorn query with the
        # advisories the live feeds carry for 19.4.5, so the cve_match findings
        # fire with no synced cache and no network.
        mock_http(make_router(_GUNICORN_NVD, _GUNICORN_GITHUB, _GUNICORN_OSV))

        # Serve the demo page on a free port (the posture child frame derives
        # its port from ``location``, so any port works).
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port: int = s.getsockname()[1]
        serve_log = tmp_path / "serve.log"
        with serve_log.open("wb") as fh:
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                str(EXAMPLES_DIR / "serve.py"),
                "--port",
                str(port),
                stdout=fh,
                stderr=fh,
            )
        try:
            deadline = time.monotonic() + 15
            ready = False
            while time.monotonic() < deadline:
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.25).close()
                    ready = True
                    break
                except OSError:
                    await asyncio.sleep(0.1)
            if not ready:
                proc.kill()
                await proc.wait()
                pytest.fail(f"examples/serve.py did not become ready:\n{serve_log.read_text()}")

            cfg = make_cfg(f"http://localhost:{port}/", output_format="json", output_dir=str(tmp_path))
            console = make_console()
            # The module's run_scan wrapper forces --offline (its fixture pages
            # are local and the feeds must not be contacted); this test mirrors
            # ``make demo`` and scans online, so it drives the orchestrator
            # directly — cfg defaults to online (default.yaml ships offline:false).
            code = await _run_scan_impl(AppConfig(scan=cfg, engine=load_engine_config()), console)
            assert code == 0, console.export_text()
        finally:
            proc.terminate()
            await proc.wait()

        reports = sorted(tmp_path.glob("*-scan-report.json"))  # noqa: ASYNC240 — tiny test directory
        assert len(reports) == 1
        data = json.loads(reports[0].read_text())
        fired = {f["finding_type"] for f in data["findings"]} | {p["finding_type"] for p in data["postureFindings"]}
        expected = set(load_engine_config().risk_mapping.model_dump()) - {"default"}
        missing = expected - fired
        assert not missing, f"demo report is missing finding types: {sorted(missing)}"


class TestCliIntegration:
    """End-to-end CLI coverage (the real Typer entry point, not the orchestrator directly).

    The unit CLI tests mock the orchestrator; these run the full stack —
    argv -> config load -> engine load -> browser -> orchestrator -> report —
    against the real fixture server and headless Chromium.  The CLI command
    drives the scan with ``asyncio.run`` internally, which refuses to nest
    inside the async tests' running event loop — so these run as sync tests.
    """

    def test_scan_command_runs_end_to_end(self, fixture_server: FixtureServer) -> None:
        result = runner.invoke(wess_app, ["scan", "--offline", f"{fixture_server.base_url}/index.html"])
        assert result.exit_code == 0
        assert "Wess Fixture Home" in result.output
        assert "Scan complete" in result.output

    def test_scan_command_writes_json_report(self, fixture_server: FixtureServer, tmp_path: Path) -> None:
        result = runner.invoke(
            wess_app,
            [
                "scan",
                "--offline",
                f"{fixture_server.base_url}/secret.html",
                "--output-format",
                "json",
                "--output",
                str(tmp_path / "reports"),
            ],
        )
        assert result.exit_code == 0
        import json

        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        assert any(f["finding_type"] == "secret_value" for f in data["findings"])

    def test_scan_command_unreachable_returns_2(self) -> None:
        result = runner.invoke(wess_app, ["scan", "http://127.0.0.1:1/", "--timeout", "3"])
        assert result.exit_code == 2
        assert "error" in result.output

    def test_scan_command_unknown_min_confidence_returns_2(self, fixture_server: FixtureServer) -> None:
        # Fast fail: the band is resolved before any browser work.
        result = runner.invoke(wess_app, ["scan", f"{fixture_server.base_url}/index.html", "--min-confidence", "bogus"])
        assert result.exit_code == 2
        assert "unknown confidence band 'bogus'" in result.output

    def test_scan_command_empty_url_returns_2(self) -> None:
        result = runner.invoke(wess_app, ["scan", ""])
        assert result.exit_code == 2
        assert "target_url must not be empty" in result.output

    def test_show_config_command_prints_valid_yaml(self) -> None:
        result = runner.invoke(wess_app, ["show-config"])
        assert result.exit_code == 0
        data = yaml.safe_load(result.output)
        assert isinstance(data, dict)
        assert "target_url" in data

    def test_packaged_entry_point_runs(self) -> None:
        # `python -m wess.cli.app` exercises the same module + main() guard
        # the console script resolves to; a refactor that moves the CLI
        # module or drops the guard fails here.
        import subprocess  # nosec B404
        import sys

        # B603: argv is fixed (sys.executable, module, --help); no untrusted input.
        result = subprocess.run(  # nosec B603
            [sys.executable, "-m", "wess.cli.app", "--help"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert result.returncode == 0
        assert "scan" in result.stdout

    def test_config_file_drives_the_pipeline(self, fixture_server: FixtureServer, tmp_path: Path) -> None:
        # The --config file reaches the full pipeline: its output_format and
        # output_dir steer the report the real scan writes.
        import json

        cfg_path = tmp_path / "scan.yaml"
        cfg_path.write_text(
            yaml.safe_dump(
                {
                    "output_dir": str(tmp_path / "from-file"),
                    "storage": {"lazy_probe_settle_ms": 0},
                    "cli": {"scan": {"output_format": "json"}},
                }
            )
        )
        result = runner.invoke(
            wess_app, ["scan", "--offline", "--config", str(cfg_path), f"{fixture_server.base_url}/secret.html"]
        )
        assert result.exit_code == 0
        files = list((tmp_path / "from-file").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        assert any(f["finding_type"] == "secret_value" for f in data["findings"])

    def test_cli_flags_override_config_file_values(self, fixture_server: FixtureServer, tmp_path: Path) -> None:
        # A flag actually given wins over the config file: the file's
        # output_format and output_dir are both replaced.
        cfg_path = tmp_path / "scan.yaml"
        cfg_path.write_text(
            yaml.safe_dump(
                {
                    "output_dir": str(tmp_path / "from-file"),
                    "storage": {"lazy_probe_settle_ms": 0},
                    "cli": {"scan": {"output_format": "json"}},
                }
            )
        )
        result = runner.invoke(
            wess_app,
            [
                "scan",
                "--offline",
                "--config",
                str(cfg_path),
                "--output-format",
                "csv",
                "--output",
                str(tmp_path / "from-flag"),
                f"{fixture_server.base_url}/secret.html",
            ],
        )
        assert result.exit_code == 0
        files = list((tmp_path / "from-flag").glob("*-scan-report.csv"))
        assert len(files) == 1
        # The config file's output_dir saw no report: the flag replaced it.
        assert not (tmp_path / "from-file").exists() or not list((tmp_path / "from-file").glob("*"))

    def test_invalid_config_file_exits_2_without_scanning(self, fixture_server: FixtureServer, tmp_path: Path) -> None:
        # Validation aborts before any scan work: every violation is
        # enumerated, and the scan banner never prints.
        cfg_path = tmp_path / "bad.yaml"
        cfg_path.write_text("walker:\n  max_depth: 99\n")
        result = runner.invoke(wess_app, ["scan", "--config", str(cfg_path), f"{fixture_server.base_url}/index.html"])
        assert result.exit_code == 2
        assert "config validation failed with 1 violation(s)" in result.output
        assert "walker.max_depth" in result.output
        assert "No scan was started." in result.output
        assert "Wess scanning" not in result.output

    def test_verbose_flag_raises_the_log_level(self, fixture_server: FixtureServer) -> None:
        # INFO records (navigation, walk completion) surface through the real
        # logging setup only with -v; the default WARNING level hides them.
        url = f"{fixture_server.base_url}/index.html"
        quiet = runner.invoke(wess_app, ["scan", "--offline", url])
        assert quiet.exit_code == 0
        assert "Navigating to" not in quiet.output
        assert "JS walk complete" not in quiet.output
        loud = runner.invoke(wess_app, ["scan", "--offline", "-v", url])
        assert loud.exit_code == 0
        assert "Navigating to" in loud.output
        assert "JS walk complete" in loud.output

    def test_storage_surface_flag_replaces_the_configured_list(self, fixture_server: FixtureServer) -> None:
        # The repeatable flag replaces the shipped surfaces list: the Web
        # Storage canaries stay unprobed when only cookies is selected.
        result = runner.invoke(
            wess_app, ["scan", "--offline", f"{fixture_server.base_url}/storage.html", "--storage-surface", "cookies"]
        )
        assert result.exit_code == 0
        assert "localStorage:apiKey" not in result.output

    def test_storage_surface_flag_is_repeatable(self, fixture_server: FixtureServer) -> None:
        result = runner.invoke(
            wess_app,
            [
                "scan",
                "--offline",
                f"{fixture_server.base_url}/cookies.html",
                "--storage-surface",
                "cookies",
                "--storage-surface",
                "web_storage",
            ],
        )
        assert result.exit_code == 0
        assert "cookie:auth_token" in result.output

    def test_no_storage_disables_the_audit(self, fixture_server: FixtureServer) -> None:
        result = runner.invoke(wess_app, ["scan", "--offline", f"{fixture_server.base_url}/cookies.html", "--no-storage"])
        assert result.exit_code == 0
        assert "storage_secret" not in result.output
        assert "cookie_flags" not in result.output


class TestOnlineScanWiring:
    """The production ``run_scan`` wiring the offline-forced integration
    tests cannot see: online mode builds the lookup, the stages query the
    feeds through the process-wide ``httpx.AsyncClient`` (mocked here),
    and the seeded rows reach the report.  The lookup and stage behaviour
    themselves are unit-tested (``test_online.py``,
    ``test_orchestrator.py``); this pins the end-to-end path — a missing
    ``online=`` on the context once shipped as silently-zero CVE
    findings."""

    def test_online_scan_queries_feeds_and_reports_seeded_cve(
        self, fixture_server: FixtureServer, mock_http: MockHttp, tmp_path: Path
    ) -> None:
        rec = osv_record(
            "OSV-WIRING-1",
            aliases=["CVE-2025-00001"],
            ecosystem="npm",
            name="jquery",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.8.0"}]}],
        )
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            url = str(request.url)
            if "osv" in url:
                return httpx.Response(200, json={"vulns": [rec]})
            if "github" in url:
                return httpx.Response(200, json=[])
            return httpx.Response(200, json={"vulnerabilities": []})  # NVD

        mock_http(handler)
        result = runner.invoke(
            wess_app,
            [
                "scan",
                "--output-format",
                "json",
                "--output",
                str(tmp_path / "reports"),
                f"{fixture_server.base_url}/libraries.html",
            ],
        )
        assert result.exit_code == 0

        # The Server header fingerprint queried NVD exactly once, and the
        # identified library queried both package feeds.
        nvd_reqs = [r for r in requests if "nvd" in str(r.url)]
        osv_reqs = [r for r in requests if "osv" in str(r.url)]
        gh_reqs = [r for r in requests if "github" in str(r.url)]
        assert len(nvd_reqs) == 1
        assert any(json.loads(r.content).get("package", {}).get("name") == "jquery" for r in osv_reqs)
        assert any(r.url.params.get("affects") == "jquery" for r in gh_reqs)

        # The seeded OSV row reached the report as a cve_match finding.
        files = list((tmp_path / "reports").glob("*-scan-report.json"))
        assert len(files) == 1
        data = json.loads(files[0].read_text())
        cve_findings = [f for f in data["findings"] if f["finding_type"] == "cve_match"]
        assert any("CVE-2025-00001" in f["detail"] for f in cve_findings)
