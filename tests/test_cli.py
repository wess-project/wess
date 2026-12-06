"""Unit tests for the CLI: exit codes, show-config output, authorization gate.

Uses Typer's CliRunner; the scan path is mocked so no browser launches.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import yaml
from typer.testing import CliRunner

from wess.cli.app import app
from wess.config.defaults import load_default_config_data

runner = CliRunner()


class TestShowConfig:
    def test_prints_merged_yaml(self) -> None:
        result = runner.invoke(app, ["show-config"])
        assert result.exit_code == 0
        data = yaml.safe_load(result.output)
        assert data["target_url"] == ""
        assert data["timeout_seconds"] == 30
        assert data["walker"]["max_depth"] == 8
        assert "Server" in data["network"]["fingerprint_headers"]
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
        p.write_text("target_url: https://x\nsecrets:\n  key_patterns: ['(?P<n>x)']\n")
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


class TestScanAuthorization:
    def test_missing_flag_exits_2(self) -> None:
        result = runner.invoke(app, ["scan", "https://example.com"])
        assert result.exit_code == 2
        assert "--confirm-authorization is required" in result.output

    def test_empty_inline_text_exits_2(self) -> None:
        result = runner.invoke(app, ["scan", "https://example.com", "--confirm-authorization", "   "])
        assert result.exit_code == 2
        assert "empty" in result.output

    def test_empty_file_exits_2(self, tmp_path: Path) -> None:
        p = tmp_path / "auth.txt"
        p.write_text("")
        result = runner.invoke(app, ["scan", "https://example.com", "--confirm-authorization", str(p)])
        assert result.exit_code == 2

    def test_nonexistent_file_treated_as_inline_text(self) -> None:
        # A path that doesn't exist is interpreted as inline text (non-empty),
        # so the authorization gate passes and the scan proceeds.
        with patch("wess.cli.app.run_scan", new=AsyncMock(return_value=0)) as mock_scan:
            result = runner.invoke(
                app,
                [
                    "scan",
                    "https://example.com",
                    "--confirm-authorization",
                    "/no/such/file.txt",
                ],
            )
        assert result.exit_code == 0
        mock_scan.assert_awaited_once()

    def test_file_with_content_passes(self, tmp_path: Path) -> None:
        p = tmp_path / "auth.txt"
        p.write_text("I have written permission from the owner of example.com")
        with patch("wess.cli.app.run_scan", new=AsyncMock(return_value=0)) as mock_scan:
            result = runner.invoke(
                app,
                [
                    "scan",
                    "https://example.com",
                    "--confirm-authorization",
                    str(p),
                ],
            )
        assert result.exit_code == 0
        mock_scan.assert_awaited_once()


class TestScanFlagWiring:
    def _scan(self, *extra: str) -> Any:
        with patch("wess.cli.app.run_scan", new=AsyncMock(return_value=0)) as mock_scan:
            result = runner.invoke(
                app,
                ["scan", "https://example.com", "--confirm-authorization", "ok", *extra],
            )
        return result, mock_scan

    def test_exit_code_propagates(self) -> None:
        with patch("wess.cli.app.run_scan", new=AsyncMock(return_value=2)):
            result = runner.invoke(app, ["scan", "https://example.com", "--confirm-authorization", "ok"])
        assert result.exit_code == 2

    def test_incomplete_risk_mapping_exits_2(self, write_default_config: Any) -> None:
        data = load_default_config_data()
        data["risk_mapping"] = {"secret_key": "only one key"}  # every key is required, non-empty
        write_default_config(data)
        with patch("wess.cli.app.run_scan", new=AsyncMock(return_value=0)) as mock_scan:
            result = runner.invoke(app, ["scan", "https://example.com", "--confirm-authorization", "ok"])
        assert result.exit_code == 2
        assert "risk_mapping" in result.output
        mock_scan.assert_not_awaited()

    def test_url_and_flags_merged_into_config(self) -> None:
        result, mock_scan = self._scan("--timeout", "9", "--request-delay", "250", "--max-depth", "5")
        assert result.exit_code == 0
        cfg = mock_scan.call_args.args[0]
        assert cfg.target_url == "https://example.com"
        assert cfg.timeout_seconds == 9
        assert cfg.request_delay_ms == 250
        assert cfg.walker.max_depth == 5

    def test_headless_flag(self) -> None:
        _result, mock_scan = self._scan("--no-headless")
        assert mock_scan.call_args.args[0].headless is False

    def test_active_flag(self) -> None:
        _result, mock_scan = self._scan("--active")
        assert mock_scan.call_args.args[0].active is True

    def test_output_dir_flag(self, tmp_path: Path) -> None:
        _result, mock_scan = self._scan("--output", str(tmp_path / "reports"))
        assert mock_scan.call_args.args[0].output_dir == tmp_path / "reports"

    def test_output_format_flag(self) -> None:
        for fmt in ("console", "csv", "json", "html"):
            _result, mock_scan = self._scan("--output-format", fmt)
            assert mock_scan.call_args.args[0].cli.scan.output_format == fmt

    def test_output_format_default_is_console(self) -> None:
        _result, mock_scan = self._scan()
        assert mock_scan.call_args.args[0].cli.scan.output_format == "console"

    def test_config_file_merged(self, tmp_path: Path) -> None:
        p = tmp_path / "c.yaml"
        p.write_text("timeout_seconds: 42\n")
        result, mock_scan = self._scan("--config", str(p))
        assert result.exit_code == 0
        assert mock_scan.call_args.args[0].timeout_seconds == 42

    def test_bad_config_file_exits_2(self, tmp_path: Path) -> None:
        p = tmp_path / "bad.yaml"
        p.write_text("secrets:\n  entropy_threshold: -1\n", encoding="utf-8")
        result = runner.invoke(
            app,
            [
                "scan",
                "https://example.com",
                "--confirm-authorization",
                "ok",
                "--config",
                str(p),
            ],
        )
        assert result.exit_code == 2
        assert "config validation failed" in result.output
        assert "entropy_threshold" in result.output

    def test_multiple_violations_all_printed_and_scan_not_started(self, tmp_path: Path) -> None:
        p = tmp_path / "bad.yaml"
        p.write_text(
            "timeout_seconds: -1\nwalker:\n  max_depth: 99\nsecrets:\n  entropy_threshold: 12\n",
            encoding="utf-8",
        )
        with patch("wess.cli.app.run_scan", new_callable=AsyncMock) as mock_scan:
            result = runner.invoke(
                app,
                [
                    "scan",
                    "https://example.com",
                    "--confirm-authorization",
                    "ok",
                    "--config",
                    str(p),
                ],
            )
        assert result.exit_code == 2
        assert "3 violation(s)" in result.output
        assert "timeout_seconds" in result.output
        assert "max_depth" in result.output
        assert "entropy_threshold" in result.output
        assert "No scan was started" in result.output
        mock_scan.assert_not_awaited()

    def test_max_depth_flag_out_of_range_exits_2(self) -> None:
        with patch("wess.cli.app.run_scan", new_callable=AsyncMock) as mock_scan:
            result = runner.invoke(
                app,
                [
                    "scan",
                    "https://example.com",
                    "--confirm-authorization",
                    "ok",
                    "--max-depth",
                    "33",
                ],
            )
        assert result.exit_code == 2
        assert "max_depth" in result.output
        mock_scan.assert_not_awaited()

    def test_empty_target_url_exits_2(self) -> None:
        # The empty default.yaml value means "not set"; the scan command is
        # where that becomes an error, before any config or browser work.
        with patch("wess.cli.app.run_scan", new_callable=AsyncMock) as mock_scan:
            result = runner.invoke(
                app,
                ["scan", "", "--confirm-authorization", "ok"],
            )
        assert result.exit_code == 2
        assert "target_url must not be empty" in result.output
        mock_scan.assert_not_awaited()

    def test_unknown_output_format_exits_2(self) -> None:
        result, mock_scan = self._scan("--output-format", "bogus")
        assert result.exit_code == 2
        assert "cli.scan.output_format" in result.output
        assert "bogus" in result.output
        mock_scan.assert_not_awaited()

    def test_no_storage_flag(self) -> None:
        _result, mock_scan = self._scan("--no-storage")
        assert mock_scan.call_args.args[0].storage.enabled is False

    def test_storage_flag_untouched_keeps_config(self) -> None:
        _result, mock_scan = self._scan()
        assert mock_scan.call_args.args[0].storage.enabled is True

    def test_storage_surface_flag_replaces_surfaces(self) -> None:
        _result, mock_scan = self._scan("--storage-surface", "cookies", "--storage-surface", "quota")
        assert mock_scan.call_args.args[0].storage.surfaces == ["cookies", "quota"]

    def test_storage_surface_flag_overrides_config_file(self, tmp_path: Path) -> None:
        p = tmp_path / "c.yaml"
        p.write_text("storage:\n  surfaces: [cookies]\n", encoding="utf-8")
        _result, mock_scan = self._scan("--config", str(p), "--storage-surface", "posture")
        assert mock_scan.call_args.args[0].storage.surfaces == ["posture"]

    def test_unknown_storage_surface_exits_2(self) -> None:
        result, mock_scan = self._scan("--storage-surface", "quota_probe")
        assert result.exit_code == 2
        assert "storage.surfaces" in result.output
        mock_scan.assert_not_awaited()


class TestSyncCache:
    def test_invalid_source_exits_2(self) -> None:
        result = runner.invoke(app, ["sync-cache", "--source", "bogus"])
        assert result.exit_code == 2
        assert "cli.sync_cache.source" in result.output
        assert "bogus" in result.output

    def test_help_shows_source_option(self) -> None:
        result = runner.invoke(app, ["sync-cache", "--help"])
        assert result.exit_code == 0
        assert "--source" in result.output
        assert "--db-path" in result.output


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
