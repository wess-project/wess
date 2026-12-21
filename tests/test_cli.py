"""Unit tests for the CLI: exit codes, show-config output, flag wiring.

Uses Typer's CliRunner; the scan path is mocked so no browser launches.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, patch

import pytest
import yaml
from rich.console import Console
from typer.testing import CliRunner

import wess.cli.app as wess_cli_app
from wess.cli.app import app, main
from wess.config.defaults import load_engine_default_data

if TYPE_CHECKING:
    from conftest import FixtureServer

wess_cli_app_file = wess_cli_app.__file__

runner = CliRunner()


class TestShowConfig:
    def test_prints_merged_yaml(self) -> None:
        result = runner.invoke(app, ["show-config"])
        assert result.exit_code == 0
        data = yaml.safe_load(result.output)
        assert data["target_url"] == ""
        assert data["timeout_seconds"] == 30
        assert data["walker"]["max_depth"] == 8
        assert data["cli"]["scan"]["output_format"] == "console"
        assert data["cli"]["sync_cache"] == {"source": "all", "fresh": False}

    def test_with_config_file(self, tmp_path: Path) -> None:
        p = tmp_path / "c.yaml"
        p.write_text("target_url: https://from-file.com\ntimeout_seconds: 7\n")
        result = runner.invoke(app, ["show-config", "--config", str(p)])
        assert result.exit_code == 0
        data = yaml.safe_load(result.output)
        assert data["target_url"] == "https://from-file.com"
        assert data["timeout_seconds"] == 7

    def test_bad_config_exits_2(self, tmp_path: Path) -> None:
        p = tmp_path / "bad.yaml"
        # ``secrets`` is engine data: naming it in a user file is a hard error.
        p.write_text("target_url: https://x\nsecrets:\n  key_patterns: ['token']\n")
        result = runner.invoke(app, ["show-config", "--config", str(p)])
        assert result.exit_code == 2
        assert "config error" in result.output

    def test_missing_config_exits_2(self) -> None:
        result = runner.invoke(app, ["show-config", "--config", "/nonexistent/cfg.yaml"])
        assert result.exit_code == 2
        assert "not found" in result.output

    def test_missing_default_yaml_exits_2(self, redirect_default_config, tmp_path: Path) -> None:
        redirect_default_config(tmp_path / "nonexistent.yaml")
        result = runner.invoke(app, ["show-config"])
        assert result.exit_code == 2
        assert "Default config file not found" in result.output


class TestScanFlagWiring:
    def _scan(self, fixture_server: FixtureServer, *extra: str) -> Any:
        target = f"{fixture_server.base_url}/index.html"
        with patch("wess.cli.app.run_scan", new=AsyncMock(return_value=0)) as mock_scan:
            result = runner.invoke(app, ["scan", target, *extra])
        return result, mock_scan

    def test_exit_code_propagates(self, fixture_server: FixtureServer) -> None:
        with patch("wess.cli.app.run_scan", new=AsyncMock(return_value=2)):
            result = runner.invoke(app, ["scan", f"{fixture_server.base_url}/index.html"])
        assert result.exit_code == 2

    def test_incomplete_risk_mapping_exits_2(self, fixture_server: FixtureServer, write_engine_config) -> None:
        data = load_engine_default_data()
        # every key is required, non-empty
        data["risk_mapping"] = {"vuln_header": "only one key"}
        write_engine_config(data)
        with patch("wess.cli.app.run_scan", new=AsyncMock(return_value=0)) as mock_scan:
            result = runner.invoke(app, ["scan", f"{fixture_server.base_url}/index.html"])
        assert result.exit_code == 2
        assert "risk_mapping" in result.output
        mock_scan.assert_not_awaited()

    def test_url_and_flags_merged_into_config(self, fixture_server: FixtureServer) -> None:
        result, mock_scan = self._scan(fixture_server, "--timeout", "9", "--max-depth", "5")
        assert result.exit_code == 0
        cfg = mock_scan.call_args.args[0].scan
        assert cfg.target_url == f"{fixture_server.base_url}/index.html"
        assert cfg.timeout_seconds == 9
        assert cfg.walker.max_depth == 5

    def test_headless_flag(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server, "--no-headless")
        assert mock_scan.call_args.args[0].scan.headless is False

    def test_offline_flag(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server, "--offline")
        assert mock_scan.call_args.args[0].scan.cli.scan.offline is True

    def test_offline_default_is_online(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server)
        assert mock_scan.call_args.args[0].scan.cli.scan.offline is False

    def test_offline_config_file_merged(self, fixture_server: FixtureServer, tmp_path: Path) -> None:
        p = tmp_path / "c.yaml"
        p.write_text("cli:\n  scan:\n    offline: true\n", encoding="utf-8")
        result, mock_scan = self._scan(fixture_server, "--config", str(p))
        assert result.exit_code == 0
        assert mock_scan.call_args.args[0].scan.cli.scan.offline is True

    def test_output_dir_flag(self, fixture_server: FixtureServer, tmp_path: Path) -> None:
        _result, mock_scan = self._scan(fixture_server, "--output", str(tmp_path / "reports"))
        assert mock_scan.call_args.args[0].scan.output_dir == tmp_path / "reports"

    def test_output_format_flag(self, fixture_server: FixtureServer) -> None:
        for fmt in ("console", "csv", "json", "html"):
            _result, mock_scan = self._scan(fixture_server, "--output-format", fmt)
            assert mock_scan.call_args.args[0].scan.cli.scan.output_format == fmt

    def test_output_format_default_is_console(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server)
        assert mock_scan.call_args.args[0].scan.cli.scan.output_format == "console"

    def test_min_confidence_flag(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server, "--min-confidence", "medium")
        assert mock_scan.call_args.args[0].scan.cli.scan.min_confidence == "medium"

    def test_min_confidence_default_is_low(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server)
        assert mock_scan.call_args.args[0].scan.cli.scan.min_confidence == "low"

    def test_numeric_min_confidence_config_exits_2(self, fixture_server: FixtureServer, tmp_path: Path) -> None:
        # The band-label switch is breaking: a config still holding the old
        # numeric threshold fails validation instead of scanning.
        p = tmp_path / "c.yaml"
        p.write_text("cli:\n  scan:\n    min_confidence: 0.6\n")
        result, mock_scan = self._scan(fixture_server, "--config", str(p))
        assert result.exit_code == 2
        assert "confidence band label" in result.output
        mock_scan.assert_not_awaited()

    def test_min_severity_flag(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server, "--min-severity", "high")
        assert mock_scan.call_args.args[0].scan.cli.scan.min_severity == "high"

    def test_min_severity_default_is_info(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server)
        assert mock_scan.call_args.args[0].scan.cli.scan.min_severity == "info"

    def test_unknown_min_severity_exits_2(self, fixture_server: FixtureServer) -> None:
        # The scale is fixed in code, so an unknown level fails config
        # validation at load — no scan starts.
        result, mock_scan = self._scan(fixture_server, "--min-severity", "bogus")
        assert result.exit_code == 2
        assert "must be one of" in result.output
        mock_scan.assert_not_awaited()

    def test_min_confidence_and_min_severity_combine(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server, "--min-confidence", "high", "--min-severity", "medium")
        cfg = mock_scan.call_args.args[0].scan
        assert cfg.cli.scan.min_confidence == "high"
        assert cfg.cli.scan.min_severity == "medium"

    def test_fail_on_flag(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server, "--fail-on", "high")
        assert mock_scan.call_args.args[0].scan.cli.scan.fail_on == "high"

    def test_fail_on_default_is_none(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server)
        assert mock_scan.call_args.args[0].scan.cli.scan.fail_on == "none"

    def test_unknown_fail_on_exits_2(self, fixture_server: FixtureServer) -> None:
        # The gate scale is the fixed severity scale plus "none", so an
        # unknown level fails config validation at load — no scan starts.
        result, mock_scan = self._scan(fixture_server, "--fail-on", "bogus")
        assert result.exit_code == 2
        assert "must be one of" in result.output
        mock_scan.assert_not_awaited()

    def test_config_file_merged(self, fixture_server: FixtureServer, tmp_path: Path) -> None:
        p = tmp_path / "c.yaml"
        p.write_text("timeout_seconds: 42\n")
        result, mock_scan = self._scan(fixture_server, "--config", str(p))
        assert result.exit_code == 0
        assert mock_scan.call_args.args[0].scan.timeout_seconds == 42

    def test_bad_config_file_exits_2(self, fixture_server: FixtureServer, tmp_path: Path) -> None:
        p = tmp_path / "bad.yaml"
        p.write_text("storage:\n  quota_usage_threshold: 1.5\n", encoding="utf-8")
        result = runner.invoke(app, ["scan", f"{fixture_server.base_url}/index.html", "--config", str(p)])
        assert result.exit_code == 2
        assert "config validation failed" in result.output
        assert "quota_usage_threshold" in result.output

    def test_multiple_violations_all_printed_and_scan_not_started(self, fixture_server: FixtureServer, tmp_path: Path) -> None:
        p = tmp_path / "bad.yaml"
        p.write_text(
            "timeout_seconds: -1\nwalker:\n  max_depth: 99\nstorage:\n  quota_usage_threshold: 1.5\n",
            encoding="utf-8",
        )
        with patch("wess.cli.app.run_scan", new_callable=AsyncMock) as mock_scan:
            result = runner.invoke(app, ["scan", f"{fixture_server.base_url}/index.html", "--config", str(p)])
        assert result.exit_code == 2
        assert "3 violation(s)" in result.output
        assert "timeout_seconds" in result.output
        assert "max_depth" in result.output
        assert "quota_usage_threshold" in result.output
        assert "No scan was started" in result.output
        mock_scan.assert_not_awaited()

    def test_max_depth_flag_out_of_range_exits_2(self, fixture_server: FixtureServer) -> None:
        with patch("wess.cli.app.run_scan", new_callable=AsyncMock) as mock_scan:
            result = runner.invoke(app, ["scan", f"{fixture_server.base_url}/index.html", "--max-depth", "33"])
        assert result.exit_code == 2
        assert "max_depth" in result.output
        mock_scan.assert_not_awaited()

    def test_empty_target_url_exits_2(self) -> None:
        # The empty default.yaml value means "not set"; the scan command is
        # where that becomes an error, before any config or browser work.
        with patch("wess.cli.app.run_scan", new_callable=AsyncMock) as mock_scan:
            result = runner.invoke(app, ["scan", ""])
        assert result.exit_code == 2
        assert "target_url must not be empty" in result.output
        mock_scan.assert_not_awaited()

    def test_unknown_output_format_exits_2(self, fixture_server: FixtureServer) -> None:
        result, mock_scan = self._scan(fixture_server, "--output-format", "bogus")
        assert result.exit_code == 2
        assert "cli.scan.output_format" in result.output
        assert "bogus" in result.output
        mock_scan.assert_not_awaited()

    def test_no_storage_flag(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server, "--no-storage")
        assert mock_scan.call_args.args[0].scan.storage.enabled is False

    def test_storage_flag_untouched_keeps_config(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server)
        assert mock_scan.call_args.args[0].scan.storage.enabled is True

    def test_storage_surface_flag_replaces_surfaces(self, fixture_server: FixtureServer) -> None:
        _result, mock_scan = self._scan(fixture_server, "--storage-surface", "cookies", "--storage-surface", "quota")
        assert mock_scan.call_args.args[0].scan.storage.surfaces == ["cookies", "quota"]

    def test_storage_surface_flag_overrides_config_file(self, fixture_server: FixtureServer, tmp_path: Path) -> None:
        p = tmp_path / "c.yaml"
        p.write_text("storage:\n  surfaces: [cookies]\n", encoding="utf-8")
        _result, mock_scan = self._scan(fixture_server, "--config", str(p), "--storage-surface", "posture")
        assert mock_scan.call_args.args[0].scan.storage.surfaces == ["posture"]

    def test_unknown_storage_surface_exits_2(self, fixture_server: FixtureServer) -> None:
        result, mock_scan = self._scan(fixture_server, "--storage-surface", "quota_probe")
        assert result.exit_code == 2
        assert "storage.surfaces" in result.output
        mock_scan.assert_not_awaited()

    def test_verbose_counts_into_setup_logging(self, fixture_server: FixtureServer) -> None:
        # -v/-vv are the only per-run logging knob (not config): each
        # occurrence increments the count handed to setup_logging.
        target = f"{fixture_server.base_url}/index.html"
        with (
            patch("wess.cli.app.setup_logging", return_value=Console()) as mock_setup,
            patch("wess.cli.app.run_scan", new=AsyncMock(return_value=0)),
        ):
            result = runner.invoke(app, ["scan", target, "-v"])
            assert result.exit_code == 0
            mock_setup.assert_called_once_with(1)
            mock_setup.reset_mock()
            result = runner.invoke(app, ["scan", target, "-v", "-v"])
            assert result.exit_code == 0
            mock_setup.assert_called_once_with(2)


class TestSyncCache:
    def test_invalid_source_exits_2(self) -> None:
        result = runner.invoke(app, ["sync-cache", "--source", "bogus"])
        assert result.exit_code == 2
        assert "cli.sync_cache.source" in result.output
        assert "bogus" in result.output

    def test_help_shows_source_option(self) -> None:
        result = runner.invoke(app, ["sync-cache", "--help"])
        assert result.exit_code == 0
        # ensure the assertion below works both on local dev machines and on cicd runners
        plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
        assert "--source" in plain


class TestHelp:
    def test_root_help_lists_commands(self) -> None:
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        for cmd in ("scan", "show-config", "sync-cache"):
            assert cmd in result.output

    def test_no_args_shows_help(self) -> None:
        # no_args_is_help prints help to stderr and exits 2 (Typer convention).
        result = runner.invoke(app, [])
        assert result.exit_code == 2
        assert "scan" in (result.output + (result.stderr or ""))


class TestMain:
    """The console-script entry point (main) and the __main__ guard."""

    def test_main_invokes_app(self, monkeypatch) -> None:
        calls: list[int] = []
        monkeypatch.setattr("wess.cli.app.app", lambda: calls.append(1))
        main()
        assert calls == [1]

    def test_main_guard_runs_app_as_script(self, monkeypatch) -> None:
        # Running the module as a script (python wess/cli/app.py) must reach
        # the __main__ guard, which calls main(). Patch argv so the guard's
        # app() invocation is --help (prints help, exits 0).
        import runpy

        monkeypatch.setattr("sys.argv", ["wess", "--help"])
        with pytest.raises(SystemExit) as exc_info:
            runpy.run_path(str(Path(wess_cli_app_file)), run_name="__main__")
        assert exc_info.value.code == 0
