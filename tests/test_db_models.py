"""Unit tests for the CVE cache database layer (wess/db/models.py)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from wess.db.models import CveDatabase, CveRow, _parse_version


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
        updated = CveRow("CVE-2024-0001", "Apache HTTP Server", "2.4.0", "2.4.50", 9.8, "RCE (updated)", "2024-01-01", "nvd")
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


class TestSummaryApi:
    """The reads the CLI's post-sync cache report is built from (wess/cli/app.py)."""

    def test_count_by_source_groups_rows_per_feed(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                CveRow("CVE-2024-0001", "P", "", "", 5.0, "", "", "nvd"),
                CveRow("CVE-2024-0002", "P", "", "", 5.0, "", "", "nvd"),
                CveRow("CVE-2024-0003", "P", "", "", 5.0, "", "", "osv"),
            ]
        )
        assert db.count_by_source() == {"nvd": 2, "osv": 1}

    def test_count_by_source_empty_cache(self, db: CveDatabase) -> None:
        assert db.count_by_source() == {}

    def test_sample_row_is_the_lowest_cve_id(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                CveRow("CVE-2024-0002", "P", "", "", 5.0, "", "", "nvd"),
                CveRow("CVE-2024-0001", "P", "", "", 7.5, "desc", "2024-01-01", "github-advisory", "GHSA-abcd-efgh-ijkl"),
            ]
        )
        row = db.sample_row()
        assert row is not None
        assert row.cve_id == "CVE-2024-0001"
        assert row.source == "github-advisory"
        assert row.ghsa_id == "GHSA-abcd-efgh-ijkl"
        assert row.nvd_url() == "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"

    def test_sample_row_empty_cache(self, db: CveDatabase) -> None:
        assert db.sample_row() is None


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
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "GH desc", "", "github-advisory", "GHSA-abcd-efgh-ijkl")])
        rows = db.lookup_cves("P", "1.0")
        assert len(rows) == 1
        assert rows[0].source == "nvd+github-advisory"
        assert rows[0].ghsa_id == "GHSA-abcd-efgh-ijkl"

    def test_dual_source_github_then_nvd(self, db: CveDatabase) -> None:
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "GH desc", "", "github-advisory", "GHSA-abcd-efgh-ijkl")])
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "NVD desc", "", "nvd")])
        rows = db.lookup_cves("P", "1.0")
        assert len(rows) == 1
        assert rows[0].source == "nvd+github-advisory"
        assert rows[0].ghsa_id == "GHSA-abcd-efgh-ijkl"

    def test_ghsa_id_survives_nvd_resync(self, db: CveDatabase) -> None:
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "GH desc", "", "github-advisory", "GHSA-abcd-efgh-ijkl")])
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

    def test_dual_source_nvd_then_osv(self, db: CveDatabase) -> None:
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "NVD desc", "", "nvd")])
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "OSV desc", "", "osv")])
        rows = db.lookup_cves("P", "1.0")
        assert len(rows) == 1
        assert rows[0].source == "nvd+osv"

    def test_dual_source_osv_then_github(self, db: CveDatabase) -> None:
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "OSV desc", "", "osv")])
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "GH desc", "", "github-advisory", "GHSA-abcd-efgh-ijkl")])
        rows = db.lookup_cves("P", "1.0")
        assert len(rows) == 1
        assert rows[0].source == "github-advisory+osv"
        assert rows[0].ghsa_id == "GHSA-abcd-efgh-ijkl"

    def test_triple_source_accumulates_in_feed_order(self, db: CveDatabase) -> None:
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "O", "", "osv")])
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "G", "", "github-advisory", "GHSA-abcd-efgh-ijkl")])
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "N", "", "nvd")])
        rows = db.lookup_cves("P", "1.0")
        assert rows[0].source == "nvd+github-advisory+osv"

    def test_existing_pair_kept_when_third_feed_arrives(self, db: CveDatabase) -> None:
        """A re-sync of a feed already in the pair keeps the spelling; the
        third feed upgrades it only when it actually arrives."""
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "N", "", "nvd")])
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "G", "", "github-advisory", "GHSA-abcd-efgh-ijkl")])
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "N v2", "", "nvd")])
        rows = db.lookup_cves("P", "1.0")
        assert rows[0].source == "nvd+github-advisory"
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "", "", 5.0, "O", "", "osv")])
        rows = db.lookup_cves("P", "1.0")
        assert rows[0].source == "nvd+github-advisory+osv"
        assert rows[0].ghsa_id == "GHSA-abcd-efgh-ijkl"

    def test_nvd_url(self) -> None:
        row = CveRow("CVE-2024-0001", "P", "", "", None, "", "", "nvd")
        assert row.nvd_url() == "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"

    def test_github_advisory_url(self) -> None:
        row = CveRow("CVE-2024-0001", "P", "", "", None, "", "", "github-advisory", "GHSA-abcd-efgh-ijkl")
        assert row.github_advisory_url() == "https://github.com/advisories/GHSA-abcd-efgh-ijkl"

    def test_github_advisory_url_none_without_ghsa(self) -> None:
        row = CveRow("CVE-2024-0001", "P", "", "", None, "", "", "nvd")
        assert row.github_advisory_url() is None

    def test_osv_url_from_ghsa(self) -> None:
        row = CveRow("CVE-2024-0001", "P", "", "", None, "", "", "github-advisory", "GHSA-abcd-efgh-ijkl")
        assert row.osv_url() == "https://osv.dev/vulnerability/GHSA-abcd-efgh-ijkl"

    def test_osv_url_from_advisory_keyed_row(self) -> None:
        row = CveRow("PYSEC-2024-0001", "P", "", "", None, "", "", "osv")
        assert row.osv_url() == "https://osv.dev/vulnerability/PYSEC-2024-0001"

    def test_osv_url_none_for_cve_only_row(self) -> None:
        row = CveRow("CVE-2024-0001", "P", "", "", None, "", "", "nvd")
        assert row.osv_url() is None


class TestLookup:
    @pytest.fixture(autouse=True)
    def _populate(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                CveRow("CVE-2024-0001", "Apache HTTP Server", "2.4.0", "2.4.49", 9.8, "RCE", "2024-01-01", "nvd"),
                CveRow("CVE-2024-0002", "Apache HTTP Server", "2.4.49", "2.4.50", 7.5, "Auth bypass", "2024-02-01", "nvd"),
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

    def test_exact_match_min_equals_max(self, db: CveDatabase) -> None:
        # version_min == version_max is an exact match (the dominant NVD CPE
        # pattern): only the stored version is affected.
        db.upsert_cves([CveRow("CVE-2024-0001", "apache httpd", "2.4.49", "2.4.49", 9.8, "desc", "2024-01-01", "nvd")])
        assert len(db.lookup_cves("apache httpd", "2.4.49")) == 1
        # A newer version does NOT match an exact-match row.
        assert db.lookup_cves("apache httpd", "2.4.50") == []
        assert db.lookup_cves("apache httpd", "2.4.48") == []

    def test_version_max_inclusive(self, db: CveDatabase) -> None:
        # version_max_inclusive=1 → the upper bound is inclusive.
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0001",
                    "apache httpd",
                    "2.4.0",
                    "2.4.49",
                    9.8,
                    "desc",
                    "2024-01-01",
                    "nvd",
                    version_max_inclusive=True,
                )
            ]
        )
        # The inclusive upper bound itself matches.
        assert len(db.lookup_cves("apache httpd", "2.4.49")) == 1
        # One past it does not.
        assert db.lookup_cves("apache httpd", "2.4.50") == []
        assert db.lookup_cves("apache httpd", "2.3.0") == []

    def test_lookup_product_returns_all_versions(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                CveRow("CVE-2024-0001", "apache httpd", "2.4.0", "2.4.49", 9.8, "desc", "2024-01-01", "nvd"),
                CveRow("CVE-2024-0002", "apache httpd", "2.4.50", "2.4.51", 7.5, "desc", "2024-01-02", "nvd"),
                CveRow("CVE-2024-0003", "nginx", "1.0.0", "1.20.0", 7.5, "desc", "2024-01-03", "nvd"),
            ]
        )
        results = db.lookup_product("apache httpd")
        assert {r.cve_id for r in results} == {"CVE-2024-0001", "CVE-2024-0002"}
        assert db.lookup_product("nonexistent") == []

    def test_multi_product_cve(self, db: CveDatabase) -> None:
        # A CVE affecting two products is stored as two rows (composite PK).
        # Uses distinct CVE IDs to avoid colliding with the autouse fixture.
        before = db.count_cves()
        db.upsert_cves(
            [
                CveRow("CVE-2024-9001", "apache httpd", "2.4.0", "2.4.49", 9.8, "desc", "2024-01-01", "nvd"),
                CveRow("CVE-2024-9001", "tomcat", "9.0.0", "9.0.50", 9.8, "desc", "2024-01-01", "nvd"),
            ]
        )
        assert db.count_cves() == before + 2  # delta, independent of fixture data
        assert len(db.lookup_cves("apache httpd", "2.4.48")) == 1
        assert len(db.lookup_cves("tomcat", "9.0.49")) == 1

    def test_incomparable_bounds_skip_the_row(self, db: CveDatabase) -> None:
        # An RPM EVR bound (digit-tuple fallback) against an upstream
        # header version (packaging Version) is incomparable: range
        # membership cannot be established, so the row is skipped — not
        # crashed on, not matched (the AlmaLinux/nginx shape).
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-6001",
                    "AlmaLinux:8/nginx",
                    "",
                    "1:1.18.0-3.module_el8.5.0+36",
                    7.5,
                    "desc",
                    "2024-01-01",
                    "osv",
                    ecosystem="AlmaLinux:8",
                    package_name="nginx",
                )
            ]
        )
        assert db.lookup_cves("AlmaLinux:8/nginx", "1.25.0") == []

    def test_same_kind_bounds_still_compare(self, db: CveDatabase) -> None:
        # The Jetty shape: letter-suffixed versions fall back to the
        # digit tuple on both sides — comparable, exact match works.
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-6002",
                    "eclipse jetty",
                    "9.4.9.v20180320",
                    "9.4.9.v20180320",
                    5.0,
                    "desc",
                    "2024-01-01",
                    "nvd",
                    vendor="eclipse",
                    product_name="jetty",
                )
            ]
        )
        assert len(db.lookup_cves("eclipse jetty", "9.4.9.v20180320")) == 1
        assert db.lookup_cves("eclipse jetty", "9.4.9.v20180321") == []
        # And Version bounds still range-check normally alongside.
        db.upsert_cves([CveRow("CVE-2024-6003", "eclipse jetty", "9.0.0", "9.4.9", 5.0, "d", "2024-01-01", "nvd")])
        assert len(db.lookup_cves("eclipse jetty", "9.4.8")) == 1


class TestAliasResolution:
    def test_resolve_vendor(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0001",
                    "apache httpd",
                    "2.4.0",
                    "2.4.49",
                    9.8,
                    "desc",
                    "2024-01-01",
                    "nvd",
                    vendor="apache",
                    product_name="httpd",
                )
            ]
        )
        # Vendor token resolves to the canonical product string.
        assert db.resolve_candidates("Apache") == ["apache httpd"]
        assert db.resolve_candidates("APACHE") == ["apache httpd"]
        # Unknown token resolves to nothing.
        assert db.resolve_candidates("nonexistent") == []

    def test_resolve_vendor_product_pair(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0001",
                    "apache httpd",
                    "2.4.0",
                    "2.4.49",
                    9.8,
                    "desc",
                    "2024-01-01",
                    "nvd",
                    vendor="apache",
                    product_name="httpd",
                )
            ]
        )
        assert db.resolve_candidates("apache httpd") == ["apache httpd"]
        assert db.resolve_candidates("Apache HTTPD") == ["apache httpd"]

    def test_resolve_github_package(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0001",
                    "npm/express",
                    "1.0.0",
                    "2.0.0",
                    7.5,
                    "desc",
                    "2024-01-01",
                    "github-advisory",
                    ecosystem="npm",
                    package_name="express",
                )
            ]
        )
        # Package name resolves to the canonical product string.
        assert db.resolve_candidates("express") == ["npm/express"]
        assert db.resolve_candidates("EXPRESS") == ["npm/express"]

    def test_package_row_and_vendor_pair_are_all_candidates(self, db: CveDatabase) -> None:
        # The gunicorn shape: the NVD flagship pair and the registry
        # package row both answer the token — neither shadows the other.
        db.upsert_cves(
            [
                self._row("CVE-2024-0001", "gunicorn gunicorn", "gunicorn", "gunicorn"),
                CveRow(
                    "CVE-2024-0002",
                    "PyPI/gunicorn",
                    "",
                    "23.0.0",
                    7.5,
                    "desc",
                    "2024-01-01",
                    "osv",
                    ecosystem="PyPI",
                    package_name="gunicorn",
                ),
            ]
        )
        # Registry package rows come first (registry precedence), the
        # vendor flagship after; both are searched.
        assert db.resolve_candidates("gunicorn") == ["PyPI/gunicorn", "gunicorn gunicorn"]

    def test_distro_package_rows_are_not_candidates(self, db: CveDatabase) -> None:
        # A distro row sharing the token's package name (``php`` on
        # AlmaLinux) is keyed on distro package versions no header
        # carries — never a candidate, even with no registry row present.
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0001",
                    "AlmaLinux:8/php",
                    "",
                    "1:8.1.14-1.module_el8.5.0+36",
                    7.5,
                    "desc",
                    "2024-01-01",
                    "osv",
                    ecosystem="AlmaLinux:8",
                    package_name="php",
                )
            ]
        )
        assert db.resolve_candidates("php") == []

    def test_candidates_memoised_until_the_next_upsert(self, db: CveDatabase) -> None:
        db.upsert_cves([self._row("CVE-2024-0001", "acme widget", "acme", "widget")])
        assert db.resolve_candidates("acme") == ["acme widget"]
        # A direct table mutation bypasses the memo …
        db._conn.execute("DELETE FROM server_cves WHERE cve_id = 'CVE-2024-0001'")
        assert db.resolve_candidates("acme") == ["acme widget"]
        # … until an upsert clears it and the resolver sees the empty table.
        db.upsert_cves([self._row("CVE-2024-0002", "other", "othervendor", "other")])
        assert db.resolve_candidates("acme") == []

    def test_alias_updated_after_upsert(self, db: CveDatabase) -> None:
        assert db.resolve_candidates("newproduct") == []
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0001",
                    "newproduct",
                    "1.0.0",
                    "2.0.0",
                    5.0,
                    "desc",
                    "2024-01-01",
                    "nvd",
                    vendor="newvendor",
                    product_name="newproduct",
                )
            ]
        )
        assert db.resolve_candidates("newvendor") == ["newproduct"]

    @staticmethod
    def _row(cve_id: str, product: str, vendor: str, product_name: str) -> CveRow:
        return CveRow(
            cve_id,
            product,
            "1.0",
            "2.0",
            5.0,
            "desc",
            "2024-01-01",
            "nvd",
            vendor=vendor,
            product_name=product_name,
        )

    def test_ambiguous_vendor_token_not_mapped(self, db: CveDatabase) -> None:
        # Several products share the vendor: the bare token must not
        # resolve to an arbitrary one, while full pair keys still work.
        db.upsert_cves(
            [
                self._row("CVE-2024-0001", "acme widget", "acme", "widget"),
                self._row("CVE-2024-0002", "acme gadget", "acme", "gadget"),
            ]
        )
        assert db.resolve_candidates("acme") == []
        assert db.resolve_candidates("acme widget") == ["acme widget"]
        assert db.resolve_candidates("acme gadget") == ["acme gadget"]

    def test_flagship_product_wins_vendor_token(self, db: CveDatabase) -> None:
        # product_name == vendor identifies the vendor's flagship; it
        # claims the bare token regardless of insertion order.
        db.upsert_cves(
            [
                self._row("CVE-2024-0001", "foo bar", "foo", "bar"),
                self._row("CVE-2024-0002", "foo foo", "foo", "foo"),
            ]
        )
        assert db.resolve_candidates("foo") == ["foo foo"]

    def test_curated_server_token_aliases(self, db: CveDatabase) -> None:
        # Header tokens whose bare CPE vendor would resolve to the wrong
        # (or no) product are pinned by the curated table.
        db.upsert_cves(
            [
                self._row("CVE-2024-0001", "eclipse jetty", "eclipse", "jetty"),
                self._row("CVE-2024-0002", "microsoft exchange_server", "microsoft", "exchange_server"),
                self._row("CVE-2024-0003", "apache tomcat", "apache", "tomcat"),
                self._row("CVE-2024-0004", "liferay liferay_portal", "liferay", "liferay_portal"),
                self._row("CVE-2024-0005", "caucho_technology resin", "caucho_technology", "resin"),
                self._row("CVE-2024-0006", "microsoft sharepoint_server", "microsoft", "sharepoint_server"),
            ]
        )
        assert db.resolve_candidates("Jetty") == ["eclipse jetty"]
        assert db.resolve_candidates("Microsoft-OWA") == ["microsoft exchange_server"]
        assert db.resolve_candidates("Microsoft-SharePoint") == ["microsoft sharepoint_server"]
        assert db.resolve_candidates("Apache-Coyote") == ["apache tomcat"]
        assert db.resolve_candidates("Liferay-Portal") == ["liferay liferay_portal"]
        assert db.resolve_candidates("Resin") == ["caucho_technology resin"]

    def test_curated_apache_vendor_token(self, db: CveDatabase) -> None:
        # A "Server: Apache/2.4.x" header means HTTP Server, even when
        # other Apache products (e.g. Roller) are also in the cache.
        db.upsert_cves(
            [
                self._row("CVE-2024-0001", "apache roller", "apache", "roller"),
                self._row("CVE-2024-0002", "apache http_server", "apache", "http_server"),
            ]
        )
        assert db.resolve_candidates("Apache") == ["apache http_server"]
        assert db.resolve_candidates("apache roller") == ["apache roller"]

    def test_resolve_queries_never_scan_the_table(self, db: CveDatabase) -> None:
        # Regression guard for the v0.1 acceptance #2/#5 time budget: every
        # query resolve_candidates issues must be a seek on an alias index.
        # Building the alias mapping by scanning server_cves instead costs
        # seconds per cache open once the cache holds a full NVD import.
        db.upsert_cves(
            [
                self._row("CVE-2024-0001", "apache http_server", "apache", "http_server"),
                CveRow(
                    "CVE-2024-0002",
                    "npm/express",
                    "1.0.0",
                    "2.0.0",
                    7.5,
                    "desc",
                    "2024-01-01",
                    "github-advisory",
                    ecosystem="npm",
                    package_name="express",
                ),
            ]
        )
        traced: list[str] = []
        db._conn.set_trace_callback(traced.append)
        try:
            for token in ("Apache", "apache http_server", "express", "unheard-of"):
                db.resolve_candidates(token)
        finally:
            db._conn.set_trace_callback(None)
        selects = [sql for sql in traced if sql.lstrip().upper().startswith("SELECT")]
        assert len(selects) >= 4
        for sql in selects:
            plan = " ".join(str(row[3]) for row in db._conn.execute(f"EXPLAIN QUERY PLAN {sql}"))
            assert "SCAN server_cves" not in plan, f"{sql}\n-> {plan}"
            assert "USING" in plan, f"{sql}\n-> {plan}"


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
        nvd_state = db.get_sync_state("nvd")
        gh_state = db.get_sync_state("github-advisory")
        assert nvd_state is not None
        assert gh_state is not None
        assert nvd_state[0] == "2024-06-01"
        assert gh_state[0] == "2024-06-02"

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

    def test_zero_padding_equivalence(self, tmp_path: Path) -> None:
        # packaging.Version treats 1.0 == 1.0.0, so a row bounded by
        # [1.0.0, 2.0) matches the shorter "1.0" header version.
        db = CveDatabase(tmp_path / "v4.db")
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "1.0.0", "2.0", 5.0, "", "", "nvd")])
        assert len(db.lookup_cves("P", "1.0")) == 1
        db.close()

    def test_prerelease_below_release(self, tmp_path: Path) -> None:
        # packaging.Version orders pre-releases before their release:
        # 1.2.3-beta < 1.2.3, so it does NOT match [1.2.3, 2.0).
        db = CveDatabase(tmp_path / "v5.db")
        db.upsert_cves([CveRow("CVE-2024-0001", "P", "1.2.3", "2.0", 5.0, "", "", "nvd")])
        assert len(db.lookup_cves("P", "1.2.3-beta")) == 0
        assert len(db.lookup_cves("P", "1.2.3")) == 1
        db.close()


class TestEnrichmentColumns:
    def test_new_fields_round_trip(self, tmp_path: Path) -> None:
        db = CveDatabase(tmp_path / "enrich.db")
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0001",
                    "apache http-server",
                    "2.4.0",
                    "2.4.50",
                    7.5,
                    "Buffer overflow",
                    "2024-01-01",
                    "nvd",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:L",
                    cwe_id="CWE-787",
                    cwe_name="Out-of-bounds Write",
                    fixed_version="2.4.50",
                    epss_score=0.94,
                    epss_percentile=0.99,
                    references=("https://a.example/1", "https://b.example/2"),
                )
            ]
        )
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        row = rows[0]
        assert row.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:L"
        assert row.cwe_id == "CWE-787"
        assert row.cwe_name == "Out-of-bounds Write"
        assert row.fixed_version == "2.4.50"
        assert row.epss_score == 0.94
        assert row.epss_percentile == 0.99
        # Newlines are the storage delimiter; the round trip must restore the tuple.
        assert row.references == ("https://a.example/1", "https://b.example/2")
        db.close()

    def test_default_row_has_empty_enrichment(self, tmp_path: Path) -> None:
        db = CveDatabase(tmp_path / "plain.db")
        db.upsert_cves([CveRow("CVE-2024-0002", "nginx", "1.0", "1.20", None, "", "", "nvd")])
        row = db.lookup_cves("nginx", "1.10")[0]
        assert row.cvss_vector is None
        assert row.cwe_id is None
        assert row.references == ()
        db.close()

    def test_resync_from_one_source_keeps_other_source_enrichment(self, tmp_path: Path) -> None:
        """A plain re-sync of one feed must not blank enrichment from the other."""
        db = CveDatabase(tmp_path / "merge.db")
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0003",
                    "npm/express",
                    "4.0.0",
                    "4.18.0",
                    7.5,
                    "XSS",
                    "2024-01-01",
                    "github-advisory",
                    ghsa_id="GHSA-xxxx-xxxx-xxxx",
                    cwe_id="CWE-79",
                    cwe_name="Cross-site Scripting",
                    fixed_version="4.18.2",
                    references=("https://gh.example/advisory",),
                )
            ]
        )
        # Plain NVD row for the same (cve_id, product) key with no enrichment.
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0003",
                    "npm/express",
                    "4.0.0",
                    "4.18.0",
                    8.1,
                    "XSS via render",
                    "2024-01-01",
                    "nvd",
                )
            ]
        )
        rows = db.lookup_cves("npm/express", "4.17.0")
        assert len(rows) == 1
        assert rows[0].source == "nvd+github-advisory"
        assert rows[0].cwe_id == "CWE-79"
        assert rows[0].cwe_name == "Cross-site Scripting"
        assert rows[0].fixed_version == "4.18.2"
        assert rows[0].references == ("https://gh.example/advisory",)
        db.close()

    def test_is_cve_flag(self) -> None:
        cve = CveRow("CVE-2024-0001", "p", "", "", None, "", "", "nvd")
        ghsa = CveRow("GHSA-xxxx-xxxx-xxxx", "p", "", "", None, "", "", "github-advisory", ghsa_id="GHSA-xxxx-xxxx-xxxx")
        assert cve.is_cve is True
        assert ghsa.is_cve is False
        assert cve.nvd_url() == "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"
        # GHSA-keyed rows have no NVD page; only the advisory URL resolves.
        assert ghsa.github_advisory_url() == "https://github.com/advisories/GHSA-xxxx-xxxx-xxxx"


class TestInvalidVersionFallback:
    """_parse_version: strings that are not PEP 440 fall back to a digit tuple."""

    def test_unparseable_versions_fall_back_to_digit_tuple(self) -> None:
        # CPE-ish / letter-suffixed strings: digits per segment, order kept,
        # segments with no digits dropped.
        assert _parse_version("*") == ()
        assert _parse_version("1.x.3") == (1, 3)
        assert _parse_version("dev-123") == (123,)
        assert _parse_version("apache-2.4") == (2, 4)
        assert _parse_version("NOT A VERSION") == ()

    def test_parseable_versions_stay_version(self) -> None:
        from packaging.version import Version

        assert _parse_version("1.2.3") == Version("1.2.3")


class TestAliasBranches:
    """resolve_candidates alias-resolution edges."""

    def test_empty_token_returns_nothing(self, db: CveDatabase) -> None:
        assert db.resolve_candidates("") == []

    def test_multi_word_token_with_empty_part_continues(self, db: CveDatabase) -> None:
        # A leading space splits to an empty vendor segment; the loop must
        # skip it (not query the pair) and fall through to nothing.
        assert db.resolve_candidates(" apache") == []

    def test_multi_word_token_no_pair_match_continues(self, db: CveDatabase) -> None:
        # Three words, no matching curated/pair/package/vendor: the loop
        # runs every split and returns nothing.
        assert db.resolve_candidates("foo bar baz") == []


class TestWalMode:
    """WAL concurrency settings (docs/parallel-sync-scan.md §4.1).

    The cache DB is written by ``wess sync-cache`` and read by ``wess
    scan``, and the two commands may run in parallel.  In rollback-journal
    mode an open write transaction blocks every other connection: opening
    a second :class:`CveDatabase` *and* plain reads fail with
    ``database is locked`` after the busy timeout.  In WAL mode readers and
    the writer do not block each other.
    """

    def test_new_cache_opens_in_wal_mode(self, tmp_path: Path) -> None:
        with CveDatabase(tmp_path / "cache.db") as db:
            assert db._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"

    def test_wal_mode_persists_across_reopen(self, tmp_path: Path) -> None:
        # journal_mode is a persistent file property: a cache created (and
        # synced) by one process stays WAL for every later connection —
        # e.g. a scan process opening it afterwards.
        path = tmp_path / "cache.db"
        CveDatabase(path).close()
        conn = sqlite3.connect(path)
        try:
            assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        finally:
            conn.close()

    def test_reader_not_blocked_by_open_write_transaction(self, tmp_path: Path) -> None:
        # The parallel-run case itself: a writer holding an open (uncommitted)
        # write transaction — a sync mid-upsert — must not stop a reader.
        # Opening a second CveDatabase and reading from it both succeed, and
        # the reader sees committed data with WAL snapshot isolation:
        # uncommitted rows stay invisible until the writer commits.
        path = tmp_path / "cache.db"
        writer = CveDatabase(path)
        writer.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0001",
                    "Apache HTTP Server",
                    "2.4.0",
                    "2.4.50",
                    9.8,
                    "RCE via mod_cgi",
                    "2024-01-15",
                    "nvd",
                    vendor="Apache",
                    product_name="HTTP Server",
                )
            ]
        )

        # A second connection holding an open write transaction.
        other = sqlite3.connect(path, timeout=5.0)
        other.execute("BEGIN")
        other.executemany(
            "INSERT INTO server_cves (cve_id, product, source) VALUES (?, ?, ?)",
            [(f"CVE-2025-{i:06d}", "nginx/nginx", "osv") for i in range(5000)],
        )

        try:
            # Opening a reader while the write transaction is open must not
            # fail with "database is locked"…
            with CveDatabase(path) as reader:
                # …and reading through it must not block either.
                assert len(reader.lookup_cves("Apache HTTP Server", "2.4.49")) == 1
                # Snapshot isolation: the uncommitted rows stay invisible.
                assert reader.lookup_cves("nginx/nginx", "1.19.0") == []

            other.commit()
            with CveDatabase(path) as reader_after:
                # After the commit a fresh reader sees the rows.
                assert len(reader_after.lookup_product("nginx/nginx")) == 5000
        finally:
            other.rollback()
            other.close()
            writer.close()
