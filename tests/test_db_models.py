"""Unit tests for the CVE cache database layer (wess/db/models.py)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from wess.db.models import CveDatabase, CveRow


@pytest.fixture
def db(tmp_path: Path) -> CveDatabase:
    d = CveDatabase(tmp_path / "test.db")
    yield d
    d.close()


class TestSchema:
    def test_tables_created(self, db: CveDatabase) -> None:
        tables = {row[0] for row in db._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"server_cves", "sync_state"} <= tables

    def test_indexes_created(self, db: CveDatabase) -> None:
        idx = {row[0] for row in db._conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        assert "idx_cve_product" in idx


class TestUpsert:
    def test_insert_new_rows(self, db: CveDatabase) -> None:
        rows = [
            CveRow("CVE-2024-0001", "Apache HTTP Server", "2.4.0", "2.4.49", 9.8, "RCE", "2024-01-01", "nvd"),
            CveRow("CVE-2024-0002", "Apache HTTP Server", "2.4.0", "2.4.50", 7.5, "Auth bypass", "2024-02-01", "nvd"),
        ]
        assert db.upsert_cves(rows) == 2
        assert db.count_cves() == 2

    def test_upsert_updates_existing(self, db: CveDatabase) -> None:
        row = CveRow("CVE-2024-0001", "Apache HTTP Server", "2.4.0", "2.4.49", 9.8, "RCE", "2024-01-01", "nvd")
        db.upsert_cves([row])
        updated = CveRow(
            "CVE-2024-0001", "Apache HTTP Server", "2.4.0", "2.4.50", 9.8, "RCE (updated)", "2024-01-01", "nvd"
        )
        db.upsert_cves([updated])
        assert db.count_cves() == 1
        results = db.lookup_cves("Apache HTTP Server", "2.4.49")
        assert len(results) == 1
        assert results[0].description == "RCE (updated)"

    def test_upsert_returns_inserted_count(self, db: CveDatabase) -> None:
        rows = [CveRow(f"CVE-2024-{i:04d}", "Product", "", "", None, "", "", "nvd") for i in range(5)]
        assert db.upsert_cves(rows) == 5
        # Re-inserting the same rows still counts as "inserted" (upsert).
        assert db.upsert_cves(rows) == 5
        assert db.count_cves() == 5

    def test_upsert_empty_list(self, db: CveDatabase) -> None:
        assert db.upsert_cves([]) == 0


class TestProvenance:
    def test_source_stored_and_returned(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                CveRow("CVE-2024-0001", "P", "", "", 5.0, "", "", "nvd"),
                CveRow("CVE-2024-0002", "P", "", "", 5.0, "", "", "github-advisory", "GHSA-abcd-efgh-ijkl"),
            ]
        )
        rows = {r.cve_id: r for r in db.lookup_cves("P", "1.0")}
        assert rows["CVE-2024-0001"].source == "nvd"
        assert rows["CVE-2024-0001"].ghsa_id is None
        assert rows["CVE-2024-0002"].source == "github-advisory"
        assert rows["CVE-2024-0002"].ghsa_id == "GHSA-abcd-efgh-ijkl"

    def test_dual_source_nvd_then_github(self, db: CveDatabase) -> None:
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "NVD desc", "", "nvd")])
        db.upsert_cves(
            [CveRow("CVE-2024-0001", "P", "", "", 5.0, "GH desc", "", "github-advisory", "GHSA-abcd-efgh-ijkl")]
        )
        rows = db.lookup_cves("P", "1.0")
        assert len(rows) == 1
        assert rows[0].source == "nvd+github-advisory"
        assert rows[0].ghsa_id == "GHSA-abcd-efgh-ijkl"

    def test_dual_source_github_then_nvd(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [CveRow("CVE-2024-0001", "P", "", "", 5.0, "GH desc", "", "github-advisory", "GHSA-abcd-efgh-ijkl")]
        )
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "NVD desc", "", "nvd")])
        rows = db.lookup_cves("P", "1.0")
        assert len(rows) == 1
        assert rows[0].source == "nvd+github-advisory"
        assert rows[0].ghsa_id == "GHSA-abcd-efgh-ijkl"

    def test_ghsa_id_survives_nvd_resync(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [CveRow("CVE-2024-0001", "P", "", "", 5.0, "GH desc", "", "github-advisory", "GHSA-abcd-efgh-ijkl")]
        )
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "NVD desc", "", "nvd")])
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "NVD desc v2", "", "nvd")])
        rows = db.lookup_cves("P", "1.0")
        assert rows[0].ghsa_id == "GHSA-abcd-efgh-ijkl"
        assert rows[0].source == "nvd+github-advisory"

    def test_same_source_resync_keeps_source(self, db: CveDatabase) -> None:
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "v1", "", "nvd")])
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "v2", "", "nvd")])
        rows = db.lookup_cves("P", "1.0")
        assert rows[0].source == "nvd"
        assert rows[0].description == "v2"

    def test_nvd_url(self) -> None:
        row = CveRow("CVE-2024-0001", "P", "", "", None, "", "", "nvd")
        assert row.nvd_url() == "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"

    def test_github_advisory_url(self) -> None:
        row = CveRow("CVE-2024-0001", "P", "", "", None, "", "", "github-advisory", "GHSA-abcd-efgh-ijkl")
        assert row.github_advisory_url() == "https://github.com/advisories/GHSA-abcd-efgh-ijkl"

    def test_github_advisory_url_none_without_ghsa(self) -> None:
        row = CveRow("CVE-2024-0001", "P", "", "", None, "", "", "nvd")
        assert row.github_advisory_url() is None


class TestLookup:
    @pytest.fixture(autouse=True)
    def _populate(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                CveRow("CVE-2024-0001", "Apache HTTP Server", "2.4.0", "2.4.49", 9.8, "RCE", "2024-01-01", "nvd"),
                CveRow(
                    "CVE-2024-0002", "Apache HTTP Server", "2.4.49", "2.4.50", 7.5, "Auth bypass", "2024-02-01", "nvd"
                ),
                CveRow("CVE-2024-0003", "Apache HTTP Server", "", "", 5.0, "All versions", "2024-03-01", "nvd"),
                CveRow("CVE-2024-0004", "Nginx", "1.0", "1.24", 8.1, "Nginx vuln", "2024-04-01", "nvd"),
            ]
        )

    def test_exact_match(self, db: CveDatabase) -> None:
        results = db.lookup_cves("Apache HTTP Server", "2.4.49")
        ids = {r.cve_id for r in results}
        # CVE-2024-0001: min=2.4.0, max=2.4.49 → 2.4.49 >= 2.4.0 AND 2.4.49 < 2.4.49 → False
        assert "CVE-2024-0001" not in ids
        # CVE-2024-0002: min=2.4.49, max=2.4.50 → 2.4.49 >= 2.4.49 AND 2.4.49 < 2.4.50 → True
        assert "CVE-2024-0002" in ids
        # CVE-2024-0003: no bounds → always matches
        assert "CVE-2024-0003" in ids

    def test_version_in_range(self, db: CveDatabase) -> None:
        results = db.lookup_cves("Apache HTTP Server", "2.4.10")
        ids = {r.cve_id for r in results}
        assert "CVE-2024-0001" in ids  # 2.4.0 <= 2.4.10 < 2.4.49
        assert "CVE-2024-0002" not in ids  # 2.4.10 < 2.4.49 (min)
        assert "CVE-2024-0003" in ids

    def test_version_below_range(self, db: CveDatabase) -> None:
        results = db.lookup_cves("Apache HTTP Server", "2.3.99")
        ids = {r.cve_id for r in results}
        assert "CVE-2024-0001" not in ids  # 2.3.99 < 2.4.0
        assert "CVE-2024-0003" in ids  # all versions

    def test_version_above_range(self, db: CveDatabase) -> None:
        results = db.lookup_cves("Apache HTTP Server", "2.5.0")
        ids = {r.cve_id for r in results}
        assert "CVE-2024-0001" not in ids  # 2.5.0 >= 2.4.49
        assert "CVE-2024-0002" not in ids  # 2.5.0 >= 2.4.50
        assert "CVE-2024-0003" in ids  # all versions

    def test_different_product(self, db: CveDatabase) -> None:
        results = db.lookup_cves("Nginx", "1.20")
        ids = {r.cve_id for r in results}
        assert ids == {"CVE-2024-0004"}

    def test_no_match(self, db: CveDatabase) -> None:
        assert db.lookup_cves("Unknown Product", "1.0") == []


class TestSyncState:
    def test_set_and_get(self, db: CveDatabase) -> None:
        assert db.get_sync_state("nvd") is None
        db.set_sync_state("nvd", "2024-06-01T00:00:00", "2024-05-01T00:00:00")
        state = db.get_sync_state("nvd")
        assert state is not None
        assert state[0] == "2024-06-01T00:00:00"
        assert state[1] == "2024-05-01T00:00:00"

    def test_upsert_state(self, db: CveDatabase) -> None:
        db.set_sync_state("nvd", "2024-06-01", "2024-05-01")
        db.set_sync_state("nvd", "2024-06-02", "2024-05-02")
        state = db.get_sync_state("nvd")
        assert state is not None
        assert state[0] == "2024-06-02"

    def test_multiple_sources(self, db: CveDatabase) -> None:
        db.set_sync_state("nvd", "2024-06-01")
        db.set_sync_state("github-advisory", "2024-06-02")
        assert db.get_sync_state("nvd") is not None
        assert db.get_sync_state("github-advisory") is not None
        assert db.get_sync_state("nvd")[0] == "2024-06-01"
        assert db.get_sync_state("github-advisory")[0] == "2024-06-02"

    def test_default_last_mod_date(self, db: CveDatabase) -> None:
        db.set_sync_state("nvd", "2024-06-01")
        state = db.get_sync_state("nvd")
        assert state is not None
        assert state[1] == ""


class TestContextManager:
    def test_context_manager_closes(self, tmp_path: Path) -> None:
        path = tmp_path / "ctx.db"
        with CveDatabase(path) as d:
            d.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", None, "", "", "nvd")])
        # After close, the file should still exist and be readable.
        conn = sqlite3.connect(path)
        assert conn.execute("SELECT COUNT(*) FROM server_cves").fetchone()[0] == 1
        conn.close()


class TestVersionComparison:
    """Test the _parse_version logic indirectly through lookup_cves."""

    def test_semver_ordering(self, tmp_path: Path) -> None:
        db = CveDatabase(tmp_path / "v.db")
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "1.2.3", "1.2.10", 5.0, "", "", "nvd")])
        # 1.2.9 should match (1.2.3 <= 1.2.9 < 1.2.10)
        assert len(db.lookup_cves("P", "1.2.9")) == 1
        # 1.2.10 should NOT match (not < 1.2.10)
        assert len(db.lookup_cves("P", "1.2.10")) == 0
        # 1.2.2 should NOT match (< 1.2.3)
        assert len(db.lookup_cves("P", "1.2.2")) == 0
        db.close()

    def test_numeric_vs_string_comparison(self, tmp_path: Path) -> None:
        db = CveDatabase(tmp_path / "v2.db")
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "1.9.0", "1.10.0", 5.0, "", "", "nvd")])
        # 1.9.5 should match; string comparison would say "1.9.5" > "1.10.0"
        # but numeric comparison says 9 < 10, so it matches.
        assert len(db.lookup_cves("P", "1.9.5")) == 1
        db.close()

    def test_empty_version_matches_unbounded(self, tmp_path: Path) -> None:
        db = CveDatabase(tmp_path / "v3.db")
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "", "", "nvd")])
        assert len(db.lookup_cves("P", "1.0")) == 1
        assert len(db.lookup_cves("P", "99.99")) == 1
        db.close()
