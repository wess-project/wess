"""Unit tests for the sync-cache CLI command (wess/cli/app.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from wess.cli.app import app
from wess.db.models import CveDatabase

runner = CliRunner()


def _nvd_page(vulns: list[dict[str, Any]], total: int) -> dict[str, Any]:
    return {"totalResults": total, "vulnerabilities": vulns}


def _nvd_vuln(cve_id: str, vendor: str, product: str, version: str) -> dict[str, Any]:
    return {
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
                                "cpe23Uri": f"cpe:2.3:a:{vendor}:{product}:{version}:-:*:*:*:*:*:*",
                            }
                        ]
                    }
                ]
            }
        ],
    }


class TestSyncCacheCLI:
    def test_invalid_source_exits_2(self, tmp_path: Path) -> None:
        db_file = tmp_path / "test.db"
        result = runner.invoke(app, ["sync-cache", "--source", "invalid", "--db-path", str(db_file)])
        assert result.exit_code == 2
        assert "unknown source" in result.output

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

        result = runner.invoke(app, ["sync-cache", "--source", "nvd", "--db-path", str(db_file)])
        assert result.exit_code == 0
        # The provenance sample line references the CVE id (in the label and URL);
        # individual rows are not printed.
        assert "e.g. CVE-2024-0001" in result.output
        assert "Sync Result" in result.output
        assert "Total CVEs in cache: 1" in result.output
        assert "sources: nvd=1" in result.output

        with CveDatabase(db_file) as db:
            rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        assert rows[0].source == "nvd"
        assert rows[0].ghsa_id is None

    def test_sync_failure_exits_2(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        db_file = tmp_path / "test.db"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="error")

        original_init = httpx.AsyncClient.__init__

        def patched_init(self: httpx.AsyncClient, *args: Any, **kwargs: Any) -> None:
            kwargs["transport"] = httpx.MockTransport(handler)
            original_init(self, *args, **kwargs)

        monkeypatch.setattr(httpx.AsyncClient, "__init__", patched_init)

        result = runner.invoke(app, ["sync-cache", "--source", "nvd", "--db-path", str(db_file)])
        assert result.exit_code == 2

    def test_db_path_override(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        custom_db = tmp_path / "custom" / "cache.db"
        vulns = [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")]
        page = _nvd_page(vulns, total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        original_init = httpx.AsyncClient.__init__

        def patched_init(self: httpx.AsyncClient, *args: Any, **kwargs: Any) -> None:
            kwargs["transport"] = httpx.MockTransport(handler)
            original_init(self, *args, **kwargs)

        monkeypatch.setattr(httpx.AsyncClient, "__init__", patched_init)

        result = runner.invoke(app, ["sync-cache", "--source", "nvd", "--db-path", str(custom_db)])
        assert result.exit_code == 0
        assert custom_db.exists()
