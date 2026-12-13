"""Unit tests for the scan orchestration helpers (``wess/core/orchestrator.py``).

The end-to-end scan flow is covered by ``test_integration.py``; this file
pins the pure helper behavior and the stage registry in isolation.
"""

from __future__ import annotations

import inspect
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from helpers import ENGINE_CONFIG, make_console, make_finding
from rich.console import Console

from wess.config.user_models import ScanConfig
from wess.core import orchestrator
from wess.core.orchestrator import _report_filename, _severity_summary, _write_report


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


def build_ctx(make_cfg: Callable[..., ScanConfig], **overrides: Any) -> tuple[orchestrator.ScanContext, AsyncMock]:
    """A ScanContext with mocked scan handles — the stage-level unit-test
    fixture: stages read the context, never the browser.

    Returns the context plus the ``AsyncMock`` installed as the
    controller's ``add_init_script`` handle — typed, so the stage tests
    assert on the mock itself instead of reaching through the
    ``BrowserController``-typed field.
    """
    config = make_cfg("https://example.com", **overrides)
    controller = MagicMock()
    init_script = AsyncMock()
    controller.add_init_script = init_script
    ctx = orchestrator.ScanContext(
        config=config,
        engine=ENGINE_CONFIG,
        url=config.target_url,
        min_confidence=0.0,
        console=make_console(),
        controller=controller,
        interceptor=MagicMock(),
        vuln_matcher=MagicMock(),
    )
    return ctx, init_script


class TestEscapeInstrumentationStage:
    """The stage-level unit tests the registry exists to enable: the
    init-script gate with a mocked controller."""

    async def test_installs_the_init_script_when_an_escape_surface_is_enabled(self, make_cfg: Callable[..., ScanConfig]) -> None:
        ctx, init_script = build_ctx(make_cfg, **{"storage.surfaces": ["web_storage", "beacon"]})
        await orchestrator._stage_escape_instrumentation(ctx)
        init_script.assert_awaited_once()

    async def test_a_scan_that_audits_no_escape_never_patches_the_page(self, make_cfg: Callable[..., ScanConfig]) -> None:
        ctx, init_script = build_ctx(make_cfg, **{"storage.surfaces": ["web_storage"]})
        await orchestrator._stage_escape_instrumentation(ctx)
        init_script.assert_not_awaited()

    async def test_storage_disabled_never_patches_the_page(self, make_cfg: Callable[..., ScanConfig]) -> None:
        ctx, init_script = build_ctx(make_cfg, **{"storage.enabled": False, "storage.surfaces": ["beacon"]})
        await orchestrator._stage_escape_instrumentation(ctx)
        init_script.assert_not_awaited()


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
