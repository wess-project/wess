"""Unit tests for the scan orchestration helpers (``wess/core/orchestrator.py``).

The end-to-end scan flow is covered by ``test_integration.py``; this file
pins the pure helper behavior in isolation.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from helpers import make_finding
from rich.console import Console

from wess.core.orchestrator import _report_filename, _severity_summary, _write_report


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
