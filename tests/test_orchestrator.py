"""Unit tests for the scan orchestration helpers (``wess/core/orchestrator.py``).

The end-to-end scan flow is covered by ``test_integration.py``; this file
pins the pure helper behavior and the stage registry in isolation.
"""

from __future__ import annotations

import inspect
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from builders import osv_record
from helpers import ENGINE_CONFIG, make_console, make_finding
from rich.console import Console

from wess.config.engine_models import AppConfig
from wess.config.loading import load_engine_config
from wess.config.user_models import ScanConfig
from wess.core import orchestrator
from wess.core.findings import Finding
from wess.core.network import NetworkInterceptor
from wess.core.orchestrator import (
    SYNC_CACHE_STEPS,
    _gate_violations,
    _hollow_gate_refusal,
    _postprocess,
    _report_filename,
    _severity_summary,
    _Stage,
    _summary_filename,
    _summary_notes,
    _write_report,
    run_scan,
)
from wess.core.scanner.libraries import Library
from wess.core.scanner.storage.inventory import InventoryResult
from wess.core.scanner.vuln import _Fingerprint
from wess.db.models import CveDatabase, CveRow
from wess.db.online import OnlineCveLookup, PackageQuery, ProductQuery

if TYPE_CHECKING:
    from conftest import FixtureServer, MockHttp


class TestStageRegistry:
    """The pipeline order is a correctness contract: the escape
    instrumentation before navigation, capture before collection,
    mark-third-party before postprocess (a fold inherits the flag),
    posture after the storage surfaces, filters last.
    ``test_integration.py`` covers the assembled scan end to end; these
    pins cover the registry itself.
    """

    def test_stage_order(self) -> None:
        assert [stage.name for stage in orchestrator.STAGES] == [
            "escape_instrumentation",
            "navigate",
            "walk",
            "vuln_match",
            "libraries",
            "storage",
            "mark_third_party",
            "posture",
            "postprocess",
            "sort",
            "filter",
        ]

    def test_every_stage_is_an_async_pass_over_the_context(self) -> None:
        for stage in orchestrator.STAGES:
            assert inspect.iscoroutinefunction(stage.run)


def build_ctx(
    make_cfg: Callable[..., ScanConfig],
    *,
    online: OnlineCveLookup | None = None,
    **overrides: Any,
) -> tuple[orchestrator.ScanContext, AsyncMock, MagicMock]:
    """A ScanContext with mocked scan handles — the stage-level unit-test
    fixture: stages read the context, never the browser.

    Returns the context plus the typed mock handles installed on it — the
    ``AsyncMock`` the controller's ``add_init_script`` and the
    ``MagicMock`` vuln matcher — so the stage tests assert on the mocks
    themselves instead of reaching through the ``BrowserController``- and
    ``VulnMatcher``-typed fields (which pyrefly flags as missing
    ``MagicMock`` attributes).  *online* installs the online CVE lookup
    (a mock in the stage tests); ``None`` is the offline mode.
    """
    config = make_cfg("https://example.com", **overrides)
    controller = MagicMock()
    init_script = AsyncMock()
    controller.add_init_script = init_script
    matcher = MagicMock()
    ctx = orchestrator.ScanContext(
        config=config,
        engine=ENGINE_CONFIG,
        url=config.target_url,
        min_confidence=0.0,
        console=make_console(),
        controller=controller,
        interceptor=MagicMock(),
        vuln_matcher=matcher,
        online=online,
    )
    return ctx, init_script, matcher


class TestEscapeInstrumentationStage:
    """The stage-level unit tests the registry exists to enable: the
    init-script gate with a mocked controller."""

    async def test_installs_the_init_script_when_an_escape_surface_is_enabled(self, make_cfg: Callable[..., ScanConfig]) -> None:
        ctx, init_script, _ = build_ctx(make_cfg, **{"storage.surfaces": ["web_storage", "beacon"]})
        await orchestrator._stage_escape_instrumentation(ctx)
        init_script.assert_awaited_once()

    async def test_a_scan_that_audits_no_escape_never_patches_the_page(self, make_cfg: Callable[..., ScanConfig]) -> None:
        ctx, init_script, _ = build_ctx(make_cfg, **{"storage.surfaces": ["web_storage"]})
        await orchestrator._stage_escape_instrumentation(ctx)
        init_script.assert_not_awaited()

    async def test_storage_disabled_never_patches_the_page(self, make_cfg: Callable[..., ScanConfig]) -> None:
        ctx, init_script, _ = build_ctx(make_cfg, **{"storage.enabled": False, "storage.surfaces": ["beacon"]})
        await orchestrator._stage_escape_instrumentation(ctx)
        init_script.assert_not_awaited()


class TestVulnMatchStage:
    """The online seeding the ``vuln_match`` stage does before the match
    pass runs: the fingerprinted products are queried against NVD and
    seeded into the matcher's in-memory cache.  Offline, nothing is
    queried and the matcher reads the cache file as built."""

    async def test_online_mode_seeds_products_before_matching(self, make_cfg: Callable[..., ScanConfig]) -> None:
        online = MagicMock()
        online.add_products = AsyncMock()
        ctx, _, matcher = build_ctx(make_cfg, online=online)
        record = MagicMock()
        ctx.interceptor.records = [record]
        # Child mocks built via the ``return_value=`` keyword, not attribute
        # assignment: vulture reads ``matcher.x.return_value = ...`` as an
        # unused ``return_value`` attribute (no repo code reads it — only the
        # mock framework does, at runtime).
        matcher.header_fingerprints = MagicMock(
            return_value=[
                (record, _Fingerprint(product="Jetty", version="9.4.9", header_name="server", header_value="Jetty/9.4.9"))
            ]
        )
        matcher.match = MagicMock(return_value=[])

        await orchestrator._stage_vuln_match(ctx)

        online.add_products.assert_awaited_once_with([ProductQuery("Jetty", "9.4.9")])
        matcher.match.assert_called_once_with([record])

    async def test_offline_mode_never_queries_the_feeds(self, make_cfg: Callable[..., ScanConfig]) -> None:
        ctx, _, matcher = build_ctx(make_cfg)
        await orchestrator._stage_vuln_match(ctx)
        matcher.header_fingerprints.assert_not_called()
        matcher.match.assert_called_once()


class TestLibrariesStage:
    """The online seeding the ``libraries`` stage does before the library
    CVE pass runs."""

    async def test_online_mode_seeds_packages_before_matching(
        self, make_cfg: Callable[..., ScanConfig], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(orchestrator, "evaluate_library_probe", AsyncMock(return_value=[]))
        lib = Library(name="jquery", version="3.3.1", source_url="https://cdn.example.com/jquery-3.3.1.min.js")
        monkeypatch.setattr(orchestrator, "identify_libraries", MagicMock(return_value=[lib]))
        online = MagicMock()
        online.add_packages = AsyncMock()
        ctx, _, matcher = build_ctx(make_cfg, online=online)
        matcher.match_libraries = MagicMock(return_value=[])

        await orchestrator._stage_libraries(ctx)

        online.add_packages.assert_awaited_once_with([PackageQuery("jquery", "3.3.1")])
        matcher.match_libraries.assert_called_once_with([lib])

    async def test_offline_mode_never_queries_the_feeds(
        self, make_cfg: Callable[..., ScanConfig], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(orchestrator, "evaluate_library_probe", AsyncMock(return_value=[]))
        monkeypatch.setattr(orchestrator, "identify_libraries", MagicMock(return_value=[]))
        ctx, _, matcher = build_ctx(make_cfg)
        await orchestrator._stage_libraries(ctx)
        matcher.match_libraries.assert_called_once_with([])


class TestOfflineCveCacheWarning:
    """The offline cache open: a cache that cannot supply CVE data — missing,
    unusable, or holding zero rows — warns on the live console (shown
    whatever ``--output-format`` is) with the copy-pasteable steps to
    populate it; a populated cache stays silent.
    """

    def test_missing_cache_returns_none_and_warns_with_the_populate_steps(self, write_engine_config, tmp_path: Path) -> None:
        db_path = tmp_path / "absent" / "cve_cache.db"
        write_engine_config(db_path=db_path)
        console = make_console()

        db = orchestrator._open_offline_cve_db(load_engine_config(), console)

        assert db is None
        text = console.export_text()
        # Rich wraps at the console width and folds long words: match phrases
        # on whitespace-normalized text, the (unfolded) path on whitespace-free.
        words = " ".join(text.split())
        assert "warning" in words
        assert "is missing or unusable" in words
        assert str(db_path) in "".join(text.split())
        # The steps must be copy-pasteable: the exact command, on its own line.
        assert f"{orchestrator.SYNC_CACHE_STEPS}" in text

    def test_zero_row_cache_warns_it_is_empty(self, write_engine_config, tmp_path: Path) -> None:
        db_path = tmp_path / "cve_cache.db"
        CveDatabase(db_path).close()  # schema only, zero CVE rows
        write_engine_config(db_path=db_path)
        console = make_console()

        db = orchestrator._open_offline_cve_db(load_engine_config(), console)

        assert db is not None
        assert db.count_cves() == 0
        db.close()
        text = console.export_text()
        words = " ".join(text.split())
        assert "warning" in words
        assert "is empty" in words
        assert str(db_path) in "".join(text.split())
        assert orchestrator.SYNC_CACHE_STEPS in words

    def test_populated_cache_is_silent(self, write_engine_config, tmp_path: Path) -> None:
        db_path = tmp_path / "cve_cache.db"
        database = CveDatabase(db_path)
        database.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "", "", "nvd")])
        write_engine_config(db_path=db_path)
        console = make_console()

        db = orchestrator._open_offline_cve_db(load_engine_config(), console)

        assert db is not None
        assert db.count_cves() == 1
        db.close()
        assert console.export_text() == ""


class TestSeveritySummary:
    def test_empty(self) -> None:
        assert _severity_summary([]) == "no findings"

    def test_single_severity(self) -> None:
        findings = [make_finding(severity="high"), make_finding(severity="high")]
        assert _severity_summary(findings) == "2 high"

    def test_multiple_severities_ordered(self) -> None:
        findings = [
            make_finding(severity="low"),
            make_finding(severity="critical"),
            make_finding(severity="high"),
            make_finding(severity="critical"),
        ]
        assert _severity_summary(findings) == "2 critical, 1 high, 1 low"

    def test_all_severities(self) -> None:
        findings = [
            make_finding(severity="critical"),
            make_finding(severity="high"),
            make_finding(severity="medium"),
            make_finding(severity="low"),
            make_finding(severity="info"),
        ]
        assert _severity_summary(findings) == "1 critical, 1 high, 1 medium, 1 low, 1 info"


class TestReportFilename:
    def test_format_and_timestamp(self) -> None:
        ts = datetime(2026, 12, 8, 14, 30, 45, tzinfo=UTC)
        assert _report_filename("csv", ts) == "2026-12-08-14-30-45-scan-report.csv"

    @pytest.mark.parametrize("fmt", ["csv", "json", "html"])
    def test_matches_the_integration_file_pattern(self, fmt: str) -> None:
        # The same shape test_integration.py's file-output tests regex-pin.
        name = _report_filename(fmt, datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC))
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-scan-report\." + fmt, name)


class TestSummaryFilename:
    def test_format_and_timestamp(self) -> None:
        ts = datetime(2026, 12, 8, 14, 30, 45, tzinfo=UTC)
        assert _summary_filename(ts) == "2026-12-08-14-30-45-scan-summary.txt"

    def test_shares_the_report_stem(self) -> None:
        # One scan writes its two files side by side: identical stem.
        ts = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        stem = _report_filename("csv", ts).removesuffix("-scan-report.csv")
        assert _summary_filename(ts) == f"{stem}-scan-summary.txt"

    def test_matches_the_integration_file_pattern(self) -> None:
        # The same shape test_integration.py's file-output tests regex-pin.
        name = _summary_filename(datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC))
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-scan-summary\.txt", name)


class TestWriteReport:
    def test_writes_content_and_prints_path(self, tmp_path: Path) -> None:
        out_dir = tmp_path / "nested" / "reports"  # mkdir creates the parents
        console = Console(record=True, file=None)
        path = _write_report(out_dir, "r.csv", "a,b\n1,2", console)
        assert path == out_dir / "r.csv"
        assert path.read_text(encoding="utf-8") == "a,b\n1,2"
        assert "Report written" in console.export_text()

    def test_unwritable_output_dir_raises(self, tmp_path: Path) -> None:
        blocker = tmp_path / "blocked"
        blocker.write_text("not a directory")
        with pytest.raises(FileExistsError, match="File exists"):
            _write_report(blocker, "r.csv", "x", Console(record=True, file=None))

    def test_custom_label_names_the_artifact(self, tmp_path: Path) -> None:
        console = Console(record=True, file=None)
        _write_report(tmp_path, "s.txt", "text", console, label="Summary written")
        assert "Summary written" in console.export_text()
        assert "Report written" not in console.export_text()


class TestSummaryNotes:
    """The executive summary's coverage notes: only the detectable blind
    spot earns a line — an offline scan whose cache cannot supply CVE data
    skipped every component-vulnerability lookup.  Online runs query the
    live feeds and carry no note."""

    def test_offline_without_cache_notes_the_skipped_lookups(self, make_cfg: Callable[..., ScanConfig]) -> None:
        config = make_cfg("https://example.com", **{"cli.scan.offline": True})
        notes = _summary_notes(config, None)
        assert len(notes) == 1
        assert "CVE lookups were skipped" in notes[0]
        # The note must carry the copy-pasteable populate command.
        assert orchestrator.SYNC_CACHE_STEPS in notes[0]

    def test_offline_with_zero_row_cache_notes_the_skipped_lookups(
        self, make_cfg: Callable[..., ScanConfig], tmp_path: Path
    ) -> None:
        database = CveDatabase(tmp_path / "cve_cache.db")  # schema only, zero CVE rows
        try:
            config = make_cfg("https://example.com", **{"cli.scan.offline": True})
            notes = _summary_notes(config, database)
        finally:
            database.close()
        assert len(notes) == 1
        assert "CVE lookups were skipped" in notes[0]

    def test_offline_with_populated_cache_has_no_note(self, make_cfg: Callable[..., ScanConfig], tmp_path: Path) -> None:
        database = CveDatabase(tmp_path / "cve_cache.db")
        database.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "", "", "nvd")])
        try:
            config = make_cfg("https://example.com", **{"cli.scan.offline": True})
            notes = _summary_notes(config, database)
        finally:
            database.close()
        assert notes == []

    def test_online_scan_has_no_note_even_without_a_db(self, make_cfg: Callable[..., ScanConfig]) -> None:
        config = make_cfg("https://example.com")
        assert _summary_notes(config, None) == []


class TestHollowGateRefusal:
    """The gate guard: a gated offline scan refuses a cache that cannot supply
    CVE data; every other combination proceeds."""

    def test_gated_offline_missing_cache_refuses(self, make_cfg: Callable[..., ScanConfig], tmp_path: Path) -> None:
        config = make_cfg("https://example.com", **{"cli.scan.offline": True, "cli.scan.fail_on": "high"})
        assert _hollow_gate_refusal(config, tmp_path / "cve_cache.db") == "is missing or unusable"

    def test_gated_offline_empty_cache_refuses(self, make_cfg: Callable[..., ScanConfig], tmp_path: Path) -> None:
        database = CveDatabase(tmp_path / "cve_cache.db")  # schema only: zero CVE rows
        try:
            config = make_cfg("https://example.com", **{"cli.scan.offline": True, "cli.scan.fail_on": "high"})
            assert _hollow_gate_refusal(config, tmp_path / "cve_cache.db") == "is empty"
        finally:
            database.close()

    def test_gated_offline_populated_cache_proceeds(self, make_cfg: Callable[..., ScanConfig], tmp_path: Path) -> None:
        database = CveDatabase(tmp_path / "cve_cache.db")
        database.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "", "", "nvd")])
        try:
            config = make_cfg("https://example.com", **{"cli.scan.offline": True, "cli.scan.fail_on": "high"})
            assert _hollow_gate_refusal(config, tmp_path / "cve_cache.db") is None
        finally:
            database.close()

    def test_ungated_offline_hollow_cache_proceeds(self, make_cfg: Callable[..., ScanConfig], tmp_path: Path) -> None:
        # No gate: the lenient pre-sync behaviour stands — a console warning
        # and the summary's coverage note, never a refusal.
        config = make_cfg("https://example.com", **{"cli.scan.offline": True})
        assert _hollow_gate_refusal(config, tmp_path / "cve_cache.db") is None

    def test_gated_online_hollow_cache_proceeds(self, make_cfg: Callable[..., ScanConfig], tmp_path: Path) -> None:
        # Online scans query the live feeds; the local cache is irrelevant.
        config = make_cfg("https://example.com", **{"cli.scan.fail_on": "high"})
        assert _hollow_gate_refusal(config, tmp_path / "cve_cache.db") is None


class TestGateViolations:
    """The --fail-on gate counts the reported set: at or above the level,
    demoted placeholder values excluded."""

    def test_counts_findings_at_or_above_fail_on(self) -> None:
        findings = [
            make_finding(severity="critical"),
            make_finding(severity="high"),
            make_finding(severity="medium"),
            make_finding(severity="info"),
        ]
        assert [f.severity for f in _gate_violations(findings, "high")] == ["critical", "high"]
        assert [f.severity for f in _gate_violations(findings, "critical")] == ["critical"]
        assert len(_gate_violations(findings, "info")) == 4

    def test_placeholder_findings_never_gate(self) -> None:
        findings = [
            make_finding(finding_type="secret_placeholder", severity="info", confidence=0.3),
            make_finding(severity="high"),
        ]
        assert [f.severity for f in _gate_violations(findings, "info")] == ["high"]


class TestRunScanGateWiring:
    """run_scan's gate and guard wiring — the exit codes and console lines CI reads.

    The browser, the interceptor and the stage pipeline are patched out and
    a fake stage injects findings, so these tests pin what ``run_scan``
    itself does around the pipeline: the guard's fail-fast before the
    browser starts, the gate after the report and summary are written, and
    the code each verdict returns.
    """

    @staticmethod
    def _patch_runtime(monkeypatch: pytest.MonkeyPatch, severities: tuple[str, ...]) -> MagicMock:
        """Patch out browser, interceptor and stages; a fake stage injects *severities*."""
        browser = MagicMock(return_value=AsyncMock())
        monkeypatch.setattr(orchestrator, "BrowserController", browser)
        monkeypatch.setattr(orchestrator, "NetworkInterceptor", MagicMock())

        async def _inject(ctx: Any) -> None:
            ctx.findings.extend(make_finding(severity=s) for s in severities)

        monkeypatch.setattr(orchestrator, "STAGES", (_Stage("inject", _inject),))
        return browser

    async def test_violation_exits_1_after_the_gate_line(
        self,
        fixture_server: FixtureServer,
        make_cfg: Callable[..., ScanConfig],
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        self._patch_runtime(monkeypatch, ("high", "medium"))
        config = make_cfg(f"{fixture_server.base_url}/index.html", **{"cli.scan.fail_on": "high", "output_dir": str(tmp_path)})
        console = make_console()
        code = await run_scan(AppConfig(scan=config, engine=ENGINE_CONFIG), console)
        assert code == 1
        out = console.export_text()
        assert "Gate failed: 1 finding(s) at or above high" in out
        assert "Scan complete" in out  # the verdict follows the completed scan
        assert "Summary written" in out  # the artifacts survive a failed gate

    async def test_clean_set_exits_0_with_the_pass_line(
        self,
        fixture_server: FixtureServer,
        make_cfg: Callable[..., ScanConfig],
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        self._patch_runtime(monkeypatch, ("medium", "info"))
        config = make_cfg(f"{fixture_server.base_url}/index.html", **{"cli.scan.fail_on": "high", "output_dir": str(tmp_path)})
        console = make_console()
        code = await run_scan(AppConfig(scan=config, engine=ENGINE_CONFIG), console)
        assert code == 0
        assert "Gate passed: no finding(s) at or above high" in console.export_text()

    async def test_gate_off_prints_no_gate_line(
        self,
        fixture_server: FixtureServer,
        make_cfg: Callable[..., ScanConfig],
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        self._patch_runtime(monkeypatch, ("high",))
        config = make_cfg(f"{fixture_server.base_url}/index.html", **{"output_dir": str(tmp_path)})  # fail_on: none default
        console = make_console()
        code = await run_scan(AppConfig(scan=config, engine=ENGINE_CONFIG), console)
        assert code == 0
        assert "Gate" not in console.export_text()

    async def test_gated_offline_hollow_cache_refuses_before_the_browser(
        self,
        fixture_server: FixtureServer,
        make_cfg: Callable[..., ScanConfig],
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        write_engine_config: Callable[..., Path],
    ) -> None:
        browser = self._patch_runtime(monkeypatch, ("high",))
        write_engine_config(db_path=tmp_path / "nope.db")
        config = make_cfg(
            f"{fixture_server.base_url}/index.html",
            **{"cli.scan.offline": True, "cli.scan.fail_on": "high", "output_dir": str(tmp_path)},
        )
        console = make_console()
        code = await run_scan(AppConfig(scan=config, engine=load_engine_config()), console)
        assert code == 2
        out = console.export_text()
        assert "gate refused" in out
        assert SYNC_CACHE_STEPS in out  # the printed fix is the sync step
        browser.assert_not_called()  # fail-fast: the browser never starts

    async def test_gated_offline_populated_cache_reaches_the_gate(
        self,
        fixture_server: FixtureServer,
        make_cfg: Callable[..., ScanConfig],
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        write_engine_config: Callable[..., Path],
    ) -> None:
        browser = self._patch_runtime(monkeypatch, ("high",))
        db_path = tmp_path / "cve_cache.db"
        database = CveDatabase(db_path)
        database.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "", "", "nvd")])
        write_engine_config(db_path=db_path)
        config = make_cfg(
            f"{fixture_server.base_url}/index.html",
            **{"cli.scan.offline": True, "cli.scan.fail_on": "high", "output_dir": str(tmp_path)},
        )
        console = make_console()
        try:
            code = await run_scan(AppConfig(scan=config, engine=load_engine_config()), console)
        finally:
            database.close()
        assert code == 1  # a usable cache: the scan runs and the gate fails on the high
        out = console.export_text()
        assert "gate refused" not in out
        browser.assert_called_once()

    async def test_ungated_offline_hollow_cache_is_not_refused(
        self,
        fixture_server: FixtureServer,
        make_cfg: Callable[..., ScanConfig],
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        write_engine_config: Callable[..., Path],
    ) -> None:
        browser = self._patch_runtime(monkeypatch, ())
        write_engine_config(db_path=tmp_path / "nope.db")
        config = make_cfg(f"{fixture_server.base_url}/index.html", **{"cli.scan.offline": True, "output_dir": str(tmp_path)})
        console = make_console()
        code = await run_scan(AppConfig(scan=config, engine=load_engine_config()), console)
        assert code == 0
        out = console.export_text()
        assert "gate refused" not in out
        assert "warning:" in out  # the lenient pre-sync warning stands, ungated
        browser.assert_called_once()


class TestPostprocessPersistenceElevation:
    """_postprocess runs the persistence-elevation pass when the inventory
    says any origin holds a persistent bucket, and leaves severities alone
    when none does."""

    @staticmethod
    def _run(make_cfg: Callable[..., ScanConfig], persisted: dict[str, bool]) -> list[Finding]:
        config = make_cfg("https://example.com")
        interceptor = NetworkInterceptor(ENGINE_CONFIG.network)
        inventory = InventoryResult(findings=[], persisted=persisted, main_origin="https://example.com")
        finding = make_finding(finding_type="storage_secret", severity="high", location="localStorage:tok")
        return _postprocess([finding], interceptor, config, ENGINE_CONFIG, inventory)

    def test_granted_persistence_elevates_the_secret(self, make_cfg: Callable[..., ScanConfig]) -> None:
        out = self._run(make_cfg, {"https://example.com": True})
        assert out[0].severity == "critical"
        assert "persistent storage" in out[0].detail

    def test_denied_persistence_leaves_the_secret_alone(self, make_cfg: Callable[..., ScanConfig]) -> None:
        out = self._run(make_cfg, {"https://example.com": False})
        assert out[0].severity == "high"
        assert "persistent storage" not in out[0].detail


class TestLibraryCveWiring:
    """The ``libraries`` stage's end-to-end CVE contract, in both modes.

    Online, the inventoried packages are queried against the live feeds
    and the rows seed the throwaway in-memory cache the matcher reads;
    offline, the synced file cache backs the same pass.
    :class:`TestLibrariesStage` pins the stage's call contract against a
    mocked matcher and ``test_vuln.py`` the matcher's range rules; these
    tests run the real stage, the real lookup (over a mocked transport)
    and the real matcher, so a break in the wiring — the wrong cache
    handed to the matcher, a feed query that never runs, a match that
    never reaches the report — fails here in whichever mode it lands.
    """

    _LIB = Library(name="jquery", version="3.3.1", source_url="https://code.jquery.com/jquery-3.3.1.min.js")

    def _patch_runtime(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Browser, interceptor and pipeline down to the real libraries stage."""
        monkeypatch.setattr(orchestrator, "BrowserController", MagicMock(return_value=AsyncMock()))
        monkeypatch.setattr(orchestrator, "NetworkInterceptor", MagicMock())
        monkeypatch.setattr(orchestrator, "STAGES", (_Stage("libraries", orchestrator._stage_libraries),))
        monkeypatch.setattr(orchestrator, "evaluate_library_probe", AsyncMock(return_value=[]))
        monkeypatch.setattr(orchestrator, "identify_libraries", MagicMock(return_value=[self._LIB]))

    @staticmethod
    def _report(tmp_path: Path) -> dict[str, Any]:
        (report,) = list(tmp_path.glob("*-scan-report.json"))
        data: dict[str, Any] = json.loads(report.read_text())
        return data

    async def test_online_scan_matches_libraries_against_the_live_feeds(
        self,
        fixture_server: FixtureServer,
        make_cfg: Callable[..., ScanConfig],
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        mock_http: MockHttp,
    ) -> None:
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

        mock_http(handler)  # the client run_scan builds routes through the mock transport
        self._patch_runtime(monkeypatch)
        config = make_cfg(f"{fixture_server.base_url}/index.html", "json", **{"output_dir": str(tmp_path)})

        code = await run_scan(AppConfig(scan=config, engine=ENGINE_CONFIG), make_console())

        assert code == 0
        # Both package feeds were queried for the inventoried package — and
        # only those: the NVD products pass is not part of this stage.
        osv = next(r for r in requests if "osv" in str(r.url))
        assert json.loads(osv.content) == {"package": {"name": "jquery", "ecosystem": "npm"}, "version": "3.3.1"}
        github = next(r for r in requests if "github" in str(r.url))
        assert github.url.params["affects"] == "jquery"
        assert github.url.params["ecosystem"] == "npm"
        assert not any("nvd" in str(r.url) for r in requests)
        # The match the feeds returned reached the report...
        data = self._report(tmp_path)
        matches = [f for f in data["findings"] if f["finding_type"] == "cve_match"]
        assert len(matches) == 1
        finding = matches[0]
        assert finding["location"] == self._LIB.source_url
        assert finding["detail"].startswith("jquery@3.3.1 is affected by CVE-2019-11358")
        assert finding["cve"]["cve_id"] == "CVE-2019-11358"
        # ...alongside the inventory entry it was made against.
        assert len(data["libraries"]) == 1
        lib = data["libraries"][0]
        assert (lib["name"], lib["version"], lib["source_url"]) == ("jquery", "3.3.1", self._LIB.source_url)

    async def test_offline_scan_matches_libraries_against_the_synced_cache(
        self,
        fixture_server: FixtureServer,
        make_cfg: Callable[..., ScanConfig],
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        write_engine_config: Callable[..., Path],
        mock_http: MockHttp,
    ) -> None:
        db_path = tmp_path / "cve_cache.db"
        database = CveDatabase(db_path)
        database.upsert_cves(
            [
                CveRow(
                    "CVE-2019-11358",
                    "npm/jquery",
                    "",
                    "3.4.0",
                    6.1,
                    "XSS via htmlPrefilter",
                    "2020-04-29",
                    "osv",
                    ecosystem="npm",
                    package_name="jquery",
                    severity_label="MODERATE",
                )
            ]
        )
        write_engine_config(db_path=db_path)
        # A feed query in offline mode is the bug this test exists to catch.
        mock_http(lambda _request: pytest.fail("offline scan queried a CVE feed"))
        self._patch_runtime(monkeypatch)
        config = make_cfg(
            f"{fixture_server.base_url}/index.html", "json", **{"cli.scan.offline": True, "output_dir": str(tmp_path)}
        )
        console = make_console()
        try:
            code = await run_scan(AppConfig(scan=config, engine=load_engine_config()), console)
        finally:
            database.close()

        assert code == 0
        data = self._report(tmp_path)
        matches = [f for f in data["findings"] if f["finding_type"] == "cve_match"]
        assert len(matches) == 1
        finding = matches[0]
        assert finding["location"] == self._LIB.source_url
        assert finding["detail"] == "jquery@3.3.1 is affected by CVE-2019-11358 | CVSS 6.1 | MODERATE | XSS via htmlPrefilter"
        assert finding["cve"]["cve_id"] == "CVE-2019-11358"
        assert len(data["libraries"]) == 1
        lib = data["libraries"][0]
        assert (lib["name"], lib["version"], lib["source_url"]) == ("jquery", "3.3.1", self._LIB.source_url)
