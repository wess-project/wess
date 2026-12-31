"""Unit tests for the vulnerability matcher (core/scanner/vuln.py).

The CVE database is a real temp-file SQLite DB (same pattern as
test_db_models.py) so alias resolution and range lookup are exercised
end to end.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest
from helpers import make_record as make_record_base

from wess.config.engine_models import NetworkEngine
from wess.config.loading import load_engine_config
from wess.core.findings import Finding
from wess.core.network import NetworkRecord
from wess.core.scanner.libraries import Library
from wess.core.scanner.vuln import (
    VulnMatcher,
    _cve_brief,
    _is_adjacent,
    _rewrite_osvdb,
    _severity_for,
    fingerprint_header,
)
from wess.db.models import CveDatabase, CveRow, open_cve_db


def shipped_paths() -> list[str]:
    """The shipped suspicious-path patterns (`wess/config/engine/network.yaml`).

    Read inside the test rather than at import time so the per-test cache
    reset hands each test a fresh parse of the shipped table.
    """
    return load_engine_config().network.suspicious_paths


def make_config(**overrides: Any) -> NetworkEngine:
    """The shipped engine network config with the values these tests pin layered on top."""
    fixture: dict[str, Any] = {
        "fingerprint_headers": ["Server", "X-Powered-By"],
        "suspicious_paths": [r"/wp-admin", r"/\.env", r"/admin"],
    }
    return NetworkEngine(**{**load_engine_config().network.model_dump(), **fixture, **overrides})


def make_matcher(config: NetworkEngine, db: CveDatabase | None = None) -> VulnMatcher:
    """The matcher under test, with the shipped risk mapping, scoring table, and preview cap injected at the boundary."""
    engine_cfg = load_engine_config()
    return VulnMatcher(
        config,
        db,
        risk_mapping=engine_cfg.risk_mapping,
        scoring=engine_cfg.finding_scoring,
        preview_limit=engine_cfg.secrets.preview_limit,
    )


def make_record(
    url: str = "http://example.com/",
    response_headers: dict[str, str] | None = None,
    status: int = 200,
    method: str = "GET",
    request_body_preview: str = "",
    request_headers: dict[str, str] | None = None,
) -> NetworkRecord:
    headers = {k.lower(): v for k, v in (response_headers or {}).items()}
    return make_record_base(
        url=url,
        method=method,
        request_body_preview=request_body_preview,
        request_headers=request_headers or {},
        response_status=status,
        response_headers=headers,
        response_header_list=[{"name": k, "value": v} for k, v in headers.items()],
    )


@pytest.fixture
def db(tmp_path: Path) -> Iterator[CveDatabase]:
    database = CveDatabase(tmp_path / "test.db")
    database.upsert_cves(
        [
            # Apache 2.4.0 .. 2.4.50 (exclusive) — Apache/2.4.49 hits this.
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
            ),
            # Adjacent-row candidate: range 2.4.50..2.4.51, so 2.4.52 is
            # ±1 patch of the max bound and 2.4.49 is outside both ranges.
            CveRow(
                "CVE-2024-0002",
                "Apache HTTP Server",
                "2.4.50",
                "2.4.51",
                7.5,
                "Path traversal in mod_proxy",
                "2024-02-20",
                "nvd",
                vendor="Apache",
                product_name="HTTP Server",
                severity_label="high",
            ),
            # Nginx row so a non-matching product still resolves.
            CveRow(
                "CVE-2024-0003",
                "nginx",
                "1.0.0",
                "1.24.0",
                5.3,
                "Off-by-one in the resolver",
                "2024-03-01",
                "nvd",
                vendor="nginx",
                product_name="nginx",
                severity_label="medium",
            ),
            # Row present in both feeds (ghsa_id cached) for reference URLs.
            CveRow(
                "CVE-2024-0005",
                "Apache HTTP Server",
                "2.5.0",
                "2.5.10",
                4.0,
                "Improper input validation in mod_dav",
                "2024-04-10",
                "nvd+github-advisory",
                vendor="Apache",
                product_name="HTTP Server",
                severity_label="medium",
                ghsa_id="GHSA-aaaa-bbbb-cccc",
            ),
            # Jenkins: resolved from the X-Jenkins header-name map.
            CveRow(
                "CVE-2024-0006",
                "jenkins jenkins",
                "2.0.0",
                "2.427.0",
                8.8,
                "Arbitrary file read in CLI",
                "2024-05-01",
                "nvd",
                vendor="jenkins",
                product_name="jenkins",
                severity_label="high",
            ),
            # Eclipse Jetty: resolved from the curated "Jetty" token.
            CveRow(
                "CVE-2024-0007",
                "eclipse jetty",
                "9.0.0",
                "9.4.53",
                7.5,
                "DoS in HTTP request parsing",
                "2024-05-15",
                "nvd",
                vendor="eclipse",
                product_name="jetty",
                severity_label="high",
            ),
            # Exchange: resolved from the curated "Microsoft-OWA" token.
            CveRow(
                "CVE-2024-0008",
                "microsoft exchange_server",
                "15.0.0",
                "15.2.1000.0",
                9.8,
                "SSRF via Autodiscover",
                "2024-06-01",
                "nvd",
                vendor="microsoft",
                product_name="exchange_server",
                severity_label="critical",
            ),
        ]
    )
    yield database
    database.close()


class TestFingerprintHeader:
    def test_apache_with_suffix(self) -> None:
        fp = fingerprint_header("Apache/2.4.49 (Ubuntu)")
        assert fp is not None
        assert fp.product == "Apache"
        assert fp.version == "2.4.49"
        assert fp.header_value == "Apache/2.4.49 (Ubuntu)"

    def test_nginx(self) -> None:
        fp = fingerprint_header("nginx/1.24.0")
        assert fp is not None
        assert fp.product == "nginx"
        assert fp.version == "1.24.0"

    def test_iis(self) -> None:
        fp = fingerprint_header("Microsoft-IIS/10.0")
        assert fp is not None
        assert fp.product == "Microsoft-IIS"
        assert fp.version == "10.0"

    def test_no_version_returns_none(self) -> None:
        assert fingerprint_header("Apache") is None

    def test_empty_returns_none(self) -> None:
        assert fingerprint_header("") is None

    def test_version_with_three_components(self) -> None:
        fp = fingerprint_header("SomeServer/1.2.3")
        assert fp is not None
        assert fp.version == "1.2.3"

    def test_spaced_form(self) -> None:
        fp = fingerprint_header("Drupal 9.5.11")
        assert fp is not None
        assert fp.product == "Drupal"
        assert fp.version == "9.5.11"

    def test_spaced_form_with_exclamation(self) -> None:
        fp = fingerprint_header("Joomla! 4.2.7")
        assert fp is not None
        assert fp.product == "Joomla"
        assert fp.version == "4.2.7"

    def test_paren_form(self) -> None:
        fp = fingerprint_header("Jetty(9.4.9.v20180320)")
        assert fp is not None
        assert fp.product == "Jetty"
        assert fp.version == "9.4.9.v20180320"

    def test_slash_form_preferred_over_paren(self) -> None:
        # "Apache/2.4.49 (Ubuntu 5.0)" has a parenthesised OS comment; the
        # slash form must win so the product is Apache, not Ubuntu.
        fp = fingerprint_header("Apache/2.4.49 (Ubuntu 5.0)")
        assert fp is not None
        assert fp.product == "Apache"
        assert fp.version == "2.4.49"


class TestHeaderFingerprinting:
    async def test_new_fingerprint_headers_match(self, db: CveDatabase) -> None:
        """Headers added in the v0.2 config expansion each yield a finding."""
        cases = [
            ("X-AspNetMvc-Version", "ASP.NET MVC/5.2.36521.0", "MVC/5.2.36521.0"),
            ("X-Php-Version", "PHP/8.2.10", "PHP/8.2.10"),
            ("X-OWA-Version", "Microsoft-OWA/15.2.985.2", "Microsoft-OWA/15.2.985.2"),
            ("X-Generator", "Swiftlet/3.2", "Swiftlet/3.2"),
        ]
        for header, value, expected in cases:
            matcher = make_matcher(make_config(fingerprint_headers=[header]), db=db)
            records = [make_record(response_headers={header: value})]
            findings = matcher.match(records)
            header_findings = [f for f in findings if f.finding_type == "vuln_header"]
            assert len(header_findings) == 1, header
            assert expected in header_findings[0].detail, header

    async def test_emits_vuln_header_finding(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache/2.4.49 (Ubuntu)"})]

        findings = matcher.match(records)
        header_findings = [f for f in findings if f.finding_type == "vuln_header"]
        assert len(header_findings) == 1
        assert header_findings[0].severity == "info"
        assert header_findings[0].confidence == 0.8
        assert header_findings[0].source == "network"
        assert "Apache/2.4.49" in header_findings[0].detail
        assert header_findings[0].value_preview == "Apache/2.4.49 (Ubuntu)"[: load_engine_config().secrets.preview_limit]

    async def test_dedupes_identical_fingerprint_across_records(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [
            make_record(url="http://a.com/", response_headers={"Server": "Apache/2.4.49"}),
            make_record(url="http://b.com/", response_headers={"Server": "Apache/2.4.49"}),
        ]

        findings = matcher.match(records)
        assert len([f for f in findings if f.finding_type == "vuln_header"]) == 1

    async def test_header_without_version_yields_nothing(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache"})]
        assert matcher.match(records) == []

    async def test_non_fingerprint_header_ignored(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(response_headers={"X-Other": "Apache/2.4.49"})]
        assert matcher.match(records) == []

    async def test_no_db_still_emits_header_finding(self) -> None:
        matcher = make_matcher(make_config(), db=None)
        records = [make_record(response_headers={"Server": "Apache/2.4.49"})]
        findings = matcher.match(records)
        assert len(findings) == 1
        assert findings[0].finding_type == "vuln_header"

    async def test_x_jenkins_maps_product_and_cve(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(fingerprint_headers=["X-Jenkins"]), db=db)
        records = [make_record(response_headers={"X-Jenkins": "2.426.3"})]

        findings = matcher.match(records)
        header_findings = [f for f in findings if f.finding_type == "vuln_header"]
        assert len(header_findings) == 1
        assert "Jenkins/2.426.3" in header_findings[0].detail
        assert "X-Jenkins" in header_findings[0].detail
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert cve_findings[0].references == ("https://nvd.nist.gov/vuln/detail/CVE-2024-0006",)

    async def test_mapped_header_without_version_yields_nothing(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(fingerprint_headers=["X-Jenkins"]), db=db)
        records = [make_record(response_headers={"X-Jenkins": ""})]
        assert matcher.match(records) == []

    async def test_paren_server_resolves_curated_alias(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Jetty(9.4.52)"})]

        findings = matcher.match(records)
        header_findings = [f for f in findings if f.finding_type == "vuln_header"]
        assert len(header_findings) == 1
        assert "Jetty/9.4.52" in header_findings[0].detail
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert cve_findings[0].references == ("https://nvd.nist.gov/vuln/detail/CVE-2024-0007",)

    async def test_version_only_header_resolves_curated_alias(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(fingerprint_headers=["X-OWA-Version"]), db=db)
        records = [make_record(response_headers={"X-OWA-Version": "15.2.985.2"})]

        findings = matcher.match(records)
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert cve_findings[0].references == ("https://nvd.nist.gov/vuln/detail/CVE-2024-0008",)

    async def test_spaced_generator_yields_header_finding(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(fingerprint_headers=["X-Generator"]), db=db)
        records = [make_record(response_headers={"X-Generator": "Drupal 9.5.11"})]

        findings = matcher.match(records)
        assert len([f for f in findings if f.finding_type == "vuln_header"]) == 1
        header_findings = [f for f in findings if f.finding_type == "vuln_header"]
        assert "Drupal/9.5.11" in header_findings[0].detail
        # Drupal is not in the fixture cache: no CVE findings, no crash.
        assert [f for f in findings if f.finding_type == "cve_match"] == []


class TestHeaderFingerprints:
    """The public extractor :meth:`VulnMatcher.header_fingerprints` — the
    set the online CVE lookup (``wess/db/online.py``) consumes to resolve
    exactly the products the match pass will query.  Same deduped,
    last-value-per-record semantics as ``_match_headers``."""

    def test_yields_one_pair_per_fingerprinted_record(self) -> None:
        matcher = make_matcher(make_config())
        records = [
            make_record(url="http://a.com/", response_headers={"Server": "Apache/2.4.49"}),
            make_record(url="http://b.com/", response_headers={"Server": "Jetty/9.4.9"}),
        ]
        pairs = matcher.header_fingerprints(records)
        assert [(r.url, fp.product, fp.version) for r, fp in pairs] == [
            ("http://a.com/", "Apache", "2.4.49"),
            ("http://b.com/", "Jetty", "9.4.9"),
        ]

    def test_dedupes_identical_fingerprint_across_records(self) -> None:
        matcher = make_matcher(make_config())
        records = [
            make_record(url="http://a.com/", response_headers={"Server": "Apache/2.4.49"}),
            make_record(url="http://b.com/", response_headers={"Server": "Apache/2.4.49"}),
        ]
        pairs = matcher.header_fingerprints(records)
        assert [(r.url, fp.product) for r, fp in pairs] == [("http://a.com/", "Apache")]

    def test_only_the_last_value_of_a_record_yields(self) -> None:
        matcher = make_matcher(make_config())
        records = [
            make_record_base(
                response_header_list=[
                    {"name": "Server", "value": "Apache/2.4.49"},
                    {"name": "Server", "value": "Jetty/9.4.9"},
                ]
            )
        ]
        pairs = matcher.header_fingerprints(records)
        assert [(fp.product, fp.version) for _, fp in pairs] == [("Jetty", "9.4.9")]

    def test_record_without_fingerprint_header_yields_nothing(self) -> None:
        matcher = make_matcher(make_config())
        records = [make_record(response_headers={"Server": "Apache"})]
        assert matcher.header_fingerprints(records) == []


class TestCveLookup:
    async def test_in_range_version_yields_cve_match(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache/2.4.49"})]

        findings = matcher.match(records)
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert cve_findings[0].severity == "critical"
        assert cve_findings[0].confidence == 0.9
        assert "CVE-2024-0001" in cve_findings[0].detail
        assert "CVSS 9.8" in cve_findings[0].detail
        assert cve_findings[0].references == ("https://nvd.nist.gov/vuln/detail/CVE-2024-0001",)

    async def test_github_advisory_reference_included(self, db: CveDatabase) -> None:
        # CVE-2024-0005 is cached with a ghsa_id: the NVD, GitHub Advisory
        # and OSV pages for its identifiers are all attached.
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache/2.5.5"})]

        findings = matcher.match(records)
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert cve_findings[0].references == (
            "https://nvd.nist.gov/vuln/detail/CVE-2024-0005",
            "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
            "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc",
        )

    async def test_header_finding_has_no_references(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache/2.4.49"})]

        findings = matcher.match(records)
        header_findings = [f for f in findings if f.finding_type == "vuln_header"]
        assert header_findings[0].references == ()

    async def test_adjacent_version_yields_info_finding(self, db: CveDatabase) -> None:
        # 2.4.52 is outside both ranges, but ±1 patch of the 2.4.51 max
        # bound of CVE-2024-0002.
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache/2.4.52"})]

        findings = matcher.match(records)
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert cve_findings[0].severity == "info"
        assert cve_findings[0].confidence == 0.4
        assert "CVE-2024-0002" in cve_findings[0].detail
        assert cve_findings[0].references == ("https://nvd.nist.gov/vuln/detail/CVE-2024-0002",)

    async def test_unaffected_version_yields_no_cve_finding(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache/2.4.60"})]

        findings = matcher.match(records)
        assert [f for f in findings if f.finding_type == "cve_match"] == []
        # The header finding is still emitted.
        assert len([f for f in findings if f.finding_type == "vuln_header"]) == 1

    async def test_unknown_product_yields_no_cve_finding(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "WessTestServer/1.0"})]

        findings = matcher.match(records)
        assert [f for f in findings if f.finding_type == "cve_match"] == []
        assert len([f for f in findings if f.finding_type == "vuln_header"]) == 1

    async def test_severity_falls_back_to_cvss_score(self, db: CveDatabase) -> None:
        # The nginx row's range 1.0.0..1.24.0 has an exclusive max, so
        # 1.24.0 would not match — 1.23.0 is used instead.
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "nginx/1.23.0"})]

        findings = matcher.match(records)
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert cve_findings[0].severity == "medium"  # from severity_label

    async def test_cvss_bands_without_label(self, db: CveDatabase) -> None:
        # The fingerprint regex captures only the token before the first
        # space, so the header must be a single token: "Test/1.5.0".
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0004",
                    "Test Product",
                    "1.0.0",
                    "2.0.0",
                    9.5,
                    "no label",
                    "2024-01-01",
                    "nvd",
                    vendor="Test",
                    product_name="Product",
                )
            ]
        )
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Test/1.5.0"})]

        findings = matcher.match(records)
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert cve_findings[0].severity == "critical"  # 9.5 >= 9.0

    async def test_same_cve_from_two_candidates_yields_one_finding(self, db: CveDatabase) -> None:
        # The same CVE cached under both product spellings the curated
        # "Jetty" token resolves to (the vendor pair and a registry
        # package row): one finding, the higher-CVSS row representing,
        # sources accumulated.  9.5.0 sits above the fixture's jetty
        # range (9.0.0..9.4.53) so only the two seeded rows match.
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-7777",
                    "PyPI/jetty",
                    "",
                    "10.0",
                    7.5,
                    "OSV-flavoured row",
                    "2024-01-01",
                    "osv",
                    ecosystem="PyPI",
                    package_name="jetty",
                    severity_label="high",
                ),
                CveRow(
                    "CVE-2024-7777",
                    "eclipse jetty",
                    "",
                    "10.0",
                    9.8,
                    "NVD row",
                    "2024-01-01",
                    "nvd",
                    vendor="eclipse",
                    product_name="jetty",
                ),
            ]
        )
        matcher = make_matcher(make_config(), db=db)
        findings = matcher.match([make_record(response_headers={"Server": "Jetty/9.5.0"})])
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        f = cve_findings[0]
        assert "CVE-2024-7777" in f.detail
        assert f.cve is not None
        assert f.cve.source == "nvd+osv"
        assert f.cve.cvss_score == 9.8
        assert f.cve.product == "eclipse jetty"
        assert f.matched_pattern == "eclipse jetty"
        assert f.references == ("https://nvd.nist.gov/vuln/detail/CVE-2024-7777",)

    async def test_exact_match_in_one_candidate_beats_adjacent_in_another(self, db: CveDatabase) -> None:
        # Two registry packages answer the token; the exact hit in the
        # second candidate suppresses the adjacent-version pass entirely.
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-8888",
                    "PyPI/foo",
                    "1.0.0",
                    "1.0.2",
                    7.5,
                    "range row",
                    "2024-01-01",
                    "osv",
                    ecosystem="PyPI",
                    package_name="foo",
                ),
                CveRow(
                    "CVE-2024-9999",
                    "npm/foo",
                    "1.0.3",
                    "1.0.3",
                    5.0,
                    "exact row",
                    "2024-01-01",
                    "github-advisory",
                    ecosystem="npm",
                    package_name="foo",
                ),
            ]
        )
        matcher = make_matcher(make_config(), db=db)
        findings = matcher.match([make_record(response_headers={"Server": "foo/1.0.3"})])
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert "CVE-2024-9999" in cve_findings[0].detail
        assert cve_findings[0].severity != "info"

    async def test_adjacent_hits_merge_across_candidates(self, db: CveDatabase) -> None:
        # The same CVE adjacent in both candidate packages: one info
        # finding, sources accumulated across the merge.
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-8889",
                    "PyPI/bar",
                    "1.0.0",
                    "1.0.2",
                    7.5,
                    "row",
                    "2024-01-01",
                    "osv",
                    ecosystem="PyPI",
                    package_name="bar",
                ),
                CveRow(
                    "CVE-2024-8889",
                    "npm/bar",
                    "1.0.0",
                    "1.0.2",
                    7.5,
                    "row",
                    "2024-01-01",
                    "github-advisory",
                    ecosystem="npm",
                    package_name="bar",
                ),
            ]
        )
        matcher = make_matcher(make_config(), db=db)
        findings = matcher.match([make_record(response_headers={"Server": "bar/1.0.3"})])
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert cve_findings[0].severity == "info"
        assert cve_findings[0].cve is not None
        assert cve_findings[0].cve.source == "github-advisory+osv"


class TestCvssBands:
    """The CVSS-score fallback bands: an unrecognised or missing label ranks by score."""

    @staticmethod
    def _row(score: float | None, label: str | None = None) -> CveRow:
        return CveRow(
            "CVE-2024-0099",
            "Test Product",
            "1.0.0",
            "2.0.0",
            score,
            "band test",
            "2024-01-01",
            "nvd",
            vendor="Test",
            product_name="Product",
            severity_label=label,
        )

    @pytest.mark.parametrize(
        ("score", "expected"),
        [
            (10.0, "critical"),
            (9.0, "critical"),  # band boundary: >= 9.0
            (8.9, "high"),  # just below the critical band
            (7.0, "high"),  # band boundary: >= 7.0
            (6.9, "medium"),  # just below the high band
            (4.0, "medium"),  # band boundary: >= 4.0
            (3.9, "low"),  # just below the medium band
            (0.5, "low"),
            (None, "medium"),  # no label and no score
        ],
    )
    def test_fallback_band_selection(self, score: float | None, expected: str) -> None:
        assert _severity_for(self._row(score)) == expected

    def test_unrecognised_label_falls_back_to_band(self) -> None:
        # "UNKNOWN" maps to no canonical severity, so the score band decides.
        assert _severity_for(self._row(4.0, label="UNKNOWN")) == "medium"


class TestCveBrief:
    """``_cve_brief`` joins the optional CVE fields, skipping absent ones."""

    @staticmethod
    def _row(**overrides: Any) -> CveRow:
        kwargs: dict[str, Any] = {
            "cve_id": "CVE-2024-0099",
            "product": "Test Product",
            "version_min": "1.0.0",
            "version_max": "2.0.0",
            "cvss_score": None,
            "description": "",
            "published_date": "2024-01-01",
            "source": "nvd",
            "vendor": "Test",
            "product_name": "Product",
        }
        kwargs.update(overrides)
        return CveRow(**kwargs)

    def test_minimal_row_is_the_cve_id_alone(self) -> None:
        assert _cve_brief(self._row()) == "CVE-2024-0099"

    def test_all_optional_fields_present(self) -> None:
        row = self._row(
            cvss_score=5.5,
            description="moderately severe",
            severity_label="MODERATE",
            cwe_id="CWE-100",
            cwe_name="Null Pointer",
            fixed_version="2.0.1",
            epss_score=0.1,
        )
        assert (
            _cve_brief(row)
            == "CVE-2024-0099 | CVSS 5.5 | MODERATE | CWE-100 Null Pointer | fixed in 2.0.1 | EPSS 10.0% | moderately severe"
        )

    def test_cwe_without_name_still_lists_the_id(self) -> None:
        row = self._row(cwe_id="CWE-100")
        assert _cve_brief(row) == "CVE-2024-0099 | CWE-100"

    def test_description_truncated_at_120_chars(self) -> None:
        row = self._row(description="x" * 200)
        assert _cve_brief(row).split(" | ")[-1] == "x" * 120


class TestCveSeverityLabels:
    """CVE-cache severity labels are normalised onto the canonical report scale."""

    async def test_feed_severity_labels_are_normalised(self, db: CveDatabase) -> None:
        # NVD stores baseSeverity uppercase and GitHub Advisory "MODERATE";
        # the finding must carry the canonical label so it ranks and colours
        # like the scanner's own severities.
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0006",
                    "Test Product",
                    "1.0.0",
                    "2.0.0",
                    7.5,
                    "uppercase label from NVD",
                    "2024-05-01",
                    "nvd",
                    vendor="Test",
                    product_name="Product",
                    severity_label="HIGH",
                ),
                CveRow(
                    "CVE-2024-0007",
                    "Test Product",
                    "2.0.0",
                    "3.0.0",
                    5.0,
                    "GHSA wording for medium",
                    "2024-05-02",
                    "github-advisory",
                    vendor="Test",
                    product_name="Product",
                    severity_label="MODERATE",
                ),
                CveRow(
                    "CVE-2024-0008",
                    "Test Product",
                    "3.0.0",
                    "4.0.0",
                    9.1,
                    "unscored label falls through to CVSS",
                    "2024-05-03",
                    "nvd",
                    vendor="Test",
                    product_name="Product",
                    severity_label="UNKNOWN",
                ),
            ]
        )
        matcher = make_matcher(make_config(), db=db)
        records = [
            make_record(url="http://example.com/a", response_headers={"Server": "Test/1.5.0"}),
            make_record(url="http://example.com/b", response_headers={"Server": "Test/2.5.0"}),
            make_record(url="http://example.com/c", response_headers={"Server": "Test/3.5.0"}),
        ]

        findings = matcher.match(records)
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 3
        severities = [f.severity for f in cve_findings]
        assert "high" in severities
        assert "medium" in severities
        assert "critical" in severities  # UNKNOWN label -> CVSS 9.1 >= 9.0
        assert "HIGH" not in severities
        assert "MODERATE" not in severities

    async def test_cache_labels_sort_with_canonical_severities(self, db: CveDatabase) -> None:
        # A HIGH-cached CVE must be emitted before the lowercase-label mediums.
        matcher = make_matcher(make_config(), db=db)
        db.upsert_cves(
            [
                CveRow(
                    "CVE-2024-0009",
                    "Test Product",
                    "1.0.0",
                    "2.0.0",
                    8.1,
                    "cached as HIGH",
                    "2024-06-01",
                    "nvd",
                    vendor="Test",
                    product_name="Product",
                    severity_label="HIGH",
                ),
                CveRow(
                    "CVE-2024-0010",
                    "Test Product",
                    "1.0.0",
                    "2.0.0",
                    5.0,
                    "cached as medium",
                    "2024-06-02",
                    "nvd",
                    vendor="Test",
                    product_name="Product",
                    severity_label="medium",
                ),
            ]
        )
        records = [make_record(response_headers={"Server": "Test/1.5.0"})]

        findings = matcher.match(records)
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert [f.severity for f in cve_findings] == ["high", "medium"]


class TestCveEnrichment:
    """Cached CWE/fix/EPSS/reference data must surface in findings."""

    @staticmethod
    def _enriched_row(**overrides: Any) -> CveRow:
        kwargs: dict[str, Any] = {
            "cve_id": "CVE-2024-0099",
            "product": "Apache HTTP Server",
            "version_min": "2.4.49",
            "version_max": "2.4.49",
            "cvss_score": 9.8,
            "description": "mod_xss overflow",
            "published_date": "2024-02-01",
            "source": "nvd",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:L",
            "cwe_id": "CWE-787",
            "cwe_name": "Out-of-bounds Write",
            "fixed_version": "2.4.50",
            "epss_score": 0.00684,
            "epss_percentile": 0.47777,
            "references": ("https://bug.example/1", "https://cert.example/advisory"),
        }
        kwargs.update(overrides)
        return CveRow(**kwargs)

    async def test_detail_includes_cwe_fix_and_epss(self, db: CveDatabase) -> None:
        db.upsert_cves([self._enriched_row()])
        matcher = make_matcher(make_config(), db=db)

        findings = matcher.match([make_record(response_headers={"Server": "Apache/2.4.49"})])
        cve_findings = [f for f in findings if f.finding_type == "cve_match" and "CVE-2024-0099" in f.detail]
        assert len(cve_findings) == 1
        detail = cve_findings[0].detail
        assert "CVE-2024-0099" in detail
        assert "CVSS 9.8" in detail
        assert "CWE-787 Out-of-bounds Write" in detail
        assert "fixed in 2.4.50" in detail
        assert "EPSS 0.7%" in detail
        assert "mod_xss overflow" in detail

    async def test_references_include_cached_feed_urls(self, db: CveDatabase) -> None:
        db.upsert_cves([self._enriched_row(ghsa_id="GHSA-cccc-dddd-eeee")])
        matcher = make_matcher(make_config(), db=db)

        findings = matcher.match([make_record(response_headers={"Server": "Apache/2.4.49"})])
        cve_findings = [f for f in findings if f.finding_type == "cve_match" and "CVE-2024-0099" in f.detail]
        assert cve_findings[0].references == (
            "https://nvd.nist.gov/vuln/detail/CVE-2024-0099",
            "https://github.com/advisories/GHSA-cccc-dddd-eeee",
            "https://osv.dev/vulnerability/GHSA-cccc-dddd-eeee",
            "https://bug.example/1",
            "https://cert.example/advisory",
        )

    async def test_osvdb_citation_replaced_with_osv_page(self, db: CveDatabase) -> None:
        """Dead osvdb.org citations become the osv.dev page for the row's id."""
        db.upsert_cves(
            [
                self._enriched_row(
                    references=(
                        "http://www.osvdb.org/195",
                        "https://osvdb.org/891",
                        "https://sec.example/keep",
                    ),
                )
            ]
        )
        matcher = make_matcher(make_config(), db=db)

        findings = matcher.match([make_record(response_headers={"Server": "Apache/2.4.49"})])
        cve_findings = [f for f in findings if f.finding_type == "cve_match" and "CVE-2024-0099" in f.detail]
        # Both osvdb spellings collapse to the one osv.dev page for the CVE id.
        assert cve_findings[0].references == (
            "https://nvd.nist.gov/vuln/detail/CVE-2024-0099",
            "https://osv.dev/vulnerability/CVE-2024-0099",
            "https://sec.example/keep",
        )

    async def test_ghsa_keyed_row_omits_nvd_url(self, db: CveDatabase) -> None:
        """Advisories cached before a CVE exists have no NVD page to link."""
        db.upsert_cves(
            [
                self._enriched_row(
                    cve_id="GHSA-ffff-gggg-hhhh",
                    ghsa_id="GHSA-ffff-gggg-hhhh",
                    version_min="2.4.60",
                    version_max="2.4.60",
                    references=("https://github.com/advisories/GHSA-ffff-gggg-hhhh",),
                )
            ]
        )
        matcher = make_matcher(make_config(), db=db)

        findings = matcher.match([make_record(response_headers={"Server": "Apache/2.4.60"})])
        cve_findings = [f for f in findings if f.finding_type == "cve_match" and "GHSA-ffff-gggg-hhhh" in f.detail]
        assert len(cve_findings) == 1
        # The advisory URL appears once (row URL + feed URL dedupe); the OSV
        # page for the same id is attached.
        assert cve_findings[0].references == (
            "https://github.com/advisories/GHSA-ffff-gggg-hhhh",
            "https://osv.dev/vulnerability/GHSA-ffff-gggg-hhhh",
        )

    async def test_duplicate_feed_url_not_repeated(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                self._enriched_row(
                    ghsa_id="GHSA-cccc-dddd-eeee",
                    references=("https://github.com/advisories/GHSA-cccc-dddd-eeee",),
                )
            ]
        )
        matcher = make_matcher(make_config(), db=db)

        findings = matcher.match([make_record(response_headers={"Server": "Apache/2.4.49"})])
        cve_findings = [f for f in findings if f.finding_type == "cve_match" and "CVE-2024-0099" in f.detail]
        assert cve_findings[0].references == (
            "https://nvd.nist.gov/vuln/detail/CVE-2024-0099",
            "https://github.com/advisories/GHSA-cccc-dddd-eeee",
            "https://osv.dev/vulnerability/GHSA-cccc-dddd-eeee",
        )

    async def test_in_range_finding_carries_cve_detail(self, db: CveDatabase) -> None:
        db.upsert_cves([self._enriched_row()])
        matcher = make_matcher(make_config(), db=db)

        findings = matcher.match([make_record(response_headers={"Server": "Apache/2.4.49"})])
        cve = next(f.cve for f in findings if f.finding_type == "cve_match" and "CVE-2024-0099" in f.detail)
        assert cve is not None
        assert cve.cve_id == "CVE-2024-0099"
        assert cve.product == "Apache HTTP Server"
        assert cve.source == "nvd"
        assert cve.ghsa_id is None
        assert (cve.version_min, cve.version_max, cve.version_max_inclusive) == ("2.4.49", "2.4.49", False)
        assert cve.affected_range() == "= 2.4.49"
        assert cve.cvss_score == 9.8
        assert cve.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:L"
        assert cve.cwe_id == "CWE-787"
        assert cve.cwe_name == "Out-of-bounds Write"
        assert cve.fixed_version == "2.4.50"
        assert cve.epss_score == 0.00684
        assert cve.epss_percentile == 0.47777
        assert cve.published_date == "2024-02-01"
        assert cve.description == "mod_xss overflow"

    async def test_adjacent_finding_carries_cve_detail(self, db: CveDatabase) -> None:
        # 2.4.52 is ±1 patch of CVE-2024-0002's max bound (2.4.51).
        matcher = make_matcher(make_config(), db=db)

        findings = matcher.match([make_record(response_headers={"Server": "Apache/2.4.52"})])
        matched = [f for f in findings if f.finding_type == "cve_match"]
        assert len(matched) == 1
        cve = matched[0].cve
        assert cve is not None
        assert cve.cve_id == "CVE-2024-0002"
        assert cve.product == "Apache HTTP Server"
        assert cve.source == "nvd"
        assert cve.affected_range() == ">=2.4.50 <2.4.51"
        assert cve.severity_label == "high"
        assert cve.published_date == "2024-02-20"

    def test_non_cve_findings_have_no_cve_detail(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        findings = matcher.match([make_record(url="http://example.com/.env")])
        path_findings = [f for f in findings if f.finding_type == "vuln_path"]
        assert path_findings
        assert all(f.cve is None for f in path_findings)


class TestLibraryCveMatch:
    """The JS library inventory resolved against the local CVE cache."""

    @staticmethod
    def _npm_row(cve_id: str = "CVE-2020-11022", product: str = "npm/jquery", **overrides: Any) -> CveRow:
        """One npm-package CVE row (the product spelling both feeds store)."""
        fields: dict[str, Any] = {
            "version_min": "",
            "version_max": "3.5.0",
            "cvss_score": 6.1,
            "description": "XSS via htmlPrefilter",
            "published_date": "2020-04-29",
            "source": "nvd",
            "ecosystem": "npm",
            "package_name": "jquery",
            "severity_label": "MODERATE",
        }
        fields.update(overrides)
        return CveRow(cve_id, product, **fields)

    async def test_vulnerable_library_yields_cve_finding(self, db: CveDatabase) -> None:
        db.upsert_cves([self._npm_row()])
        matcher = make_matcher(make_config(), db=db)
        source = "https://code.jquery.com/jquery-3.4.1.min.js"

        findings = matcher.match_libraries([Library(name="jquery", version="3.4.1", source_url=source)])
        assert len(findings) == 1
        f = findings[0]
        assert f.finding_type == "cve_match"
        assert f.severity == "medium"  # MODERATE normalised onto the canonical scale
        assert f.confidence == 0.9
        assert f.location == source
        assert f.detail == "jquery@3.4.1 is affected by CVE-2020-11022 | CVSS 6.1 | MODERATE | XSS via htmlPrefilter"
        assert f.matched_pattern == "npm/jquery"
        assert f.source == "library"
        assert f.references == ("https://nvd.nist.gov/vuln/detail/CVE-2020-11022",)
        assert f.cve is not None
        assert f.cve.cve_id == "CVE-2020-11022"

    async def test_safe_version_yields_nothing(self, db: CveDatabase) -> None:
        # 3.5.0 is the exclusive max bound: outside the range.
        db.upsert_cves([self._npm_row()])
        matcher = make_matcher(make_config(), db=db)
        libs = [Library(name="jquery", version="3.5.0", source_url="https://code.jquery.com/jquery-3.5.0.min.js")]
        assert matcher.match_libraries(libs) == []

    async def test_no_db_yields_no_findings(self) -> None:
        matcher = make_matcher(make_config(), db=None)
        libs = [Library(name="jquery", version="3.4.1", source_url="https://code.jquery.com/jquery-3.4.1.min.js")]
        assert matcher.match_libraries(libs) == []

    async def test_osv_row_keyed_by_ghsa_links_advisory_pages(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                self._npm_row(
                    cve_id="GHSA-9999-8888-7777",
                    ghsa_id="GHSA-9999-8888-7777",
                    source="osv",
                    cvss_score=None,
                    severity_label=None,
                )
            ]
        )
        matcher = make_matcher(make_config(), db=db)
        libs = [Library(name="jquery", version="3.4.1", source_url="https://code.jquery.com/jquery-3.4.1.min.js")]

        findings = matcher.match_libraries(libs)
        assert len(findings) == 1
        assert findings[0].references == (
            "https://github.com/advisories/GHSA-9999-8888-7777",
            "https://osv.dev/vulnerability/GHSA-9999-8888-7777",
        )
        assert findings[0].cve is not None
        assert findings[0].cve.source == "osv"
        assert findings[0].severity == "medium"  # no label, no CVSS score → the fallback band

    async def test_scoped_package_matches(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                self._npm_row(
                    cve_id="CVE-2024-7777",
                    product="npm/@popperjs/core",
                    version_max="2.12.0",
                    package_name="@popperjs/core",
                )
            ]
        )
        matcher = make_matcher(make_config(), db=db)
        libs = [
            Library(
                name="@popperjs/core",
                version="2.11.8",
                source_url="https://cdn.jsdelivr.net/npm/@popperjs/core@2.11.8/dist/umd/popper.min.js",
            )
        ]
        findings = matcher.match_libraries(libs)
        assert len(findings) == 1
        assert findings[0].matched_pattern == "npm/@popperjs/core"
        assert findings[0].detail.startswith("@popperjs/core@2.11.8 is affected by CVE-2024-7777")

    async def test_multiple_cves_sort_by_severity(self, db: CveDatabase) -> None:
        db.upsert_cves(
            [
                self._npm_row(cve_id="CVE-2020-0002", severity_label="LOW", cvss_score=3.3),
                self._npm_row(cve_id="CVE-2020-0001", severity_label="CRITICAL", cvss_score=9.8),
            ]
        )
        matcher = make_matcher(make_config(), db=db)
        libs = [Library(name="jquery", version="3.4.1", source_url="https://code.jquery.com/jquery-3.4.1.min.js")]

        findings = matcher.match_libraries(libs)
        assert [f.cve.cve_id for f in findings if f.cve is not None] == ["CVE-2020-0001", "CVE-2020-0002"]
        assert [f.severity for f in findings] == ["critical", "low"]

    async def test_lookup_error_skips_only_that_library(self, db: CveDatabase) -> None:
        """A DB error on one product degrades that library; the rest still match."""

        class _HalfBrokenDB:
            def __init__(self, real: CveDatabase) -> None:
                self._real = real

            def lookup_cves(self, product: str, version: str) -> list[CveRow]:
                if product == "npm/broken":
                    raise sqlite3.DatabaseError("database disk image is malformed")
                return self._real.lookup_cves(product, version)

        db.upsert_cves([self._npm_row(product="npm/good", package_name="good", cve_id="CVE-2021-0001")])
        broken = cast(CveDatabase, _HalfBrokenDB(db))
        engine_cfg = load_engine_config()
        matcher = VulnMatcher(
            make_config(),
            broken,
            risk_mapping=engine_cfg.risk_mapping,
            scoring=engine_cfg.finding_scoring,
            preview_limit=engine_cfg.secrets.preview_limit,
        )
        libs = [
            Library(name="broken", version="1.0.0", source_url="https://cdn.example/broken.js"),
            Library(name="good", version="1.0.0", source_url="https://cdn.example/good.js"),
        ]
        findings = matcher.match_libraries(libs)
        assert [f.matched_pattern for f in findings] == ["npm/good"]


class TestSuspiciousPaths:
    async def test_wp_admin_path_yields_finding(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(url="http://example.com/wp-admin")]

        findings = matcher.match(records)
        path_findings = [f for f in findings if f.finding_type == "vuln_path"]
        assert len(path_findings) == 1
        assert path_findings[0].severity == "medium"
        assert path_findings[0].confidence == 0.7
        assert path_findings[0].matched_pattern == r"/wp-admin"
        assert "200" in path_findings[0].detail

    async def test_query_string_is_stripped(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(url="http://example.com/wp-admin?redirect=1")]

        findings = matcher.match(records)
        assert len([f for f in findings if f.finding_type == "vuln_path"]) == 1

    async def test_dotenv_path_yields_finding(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(url="http://example.com/.env")]

        findings = matcher.match(records)
        path_findings = [f for f in findings if f.finding_type == "vuln_path"]
        assert len(path_findings) == 1
        assert path_findings[0].matched_pattern == r"/\.env"

    async def test_new_default_patterns_match(self, db: CveDatabase) -> None:
        """Patterns added in the v0.2 config expansion each yield a finding."""
        cases = [
            ("http://example.com/.svn/entries", r"/\.svn"),
            ("http://example.com/phpinfo.php", r"/phpinfo"),
            ("http://example.com/wp-login.php", r"/wp-login"),
            ("http://example.com/xmlrpc.php", r"/xmlrpc\.php"),
            ("http://example.com/.aws/credentials", r"/\.aws"),
            ("http://example.com/secrets.yml", r"/secrets\.(yml|yaml|json)"),
            # /server-status is the last case; .env.production is covered by
            # the earlier "/\.env" pattern (first match wins).
            ("http://example.com/server-status", r"/server-status"),
        ]
        for url, expected_pattern in cases:
            matcher = make_matcher(make_config(suspicious_paths=shipped_paths()), db=db)
            records = [make_record(url=url)]
            findings = matcher.match(records)
            path_findings = [f for f in findings if f.finding_type == "vuln_path"]
            assert len(path_findings) == 1, url
            assert path_findings[0].matched_pattern == expected_pattern, url

    async def test_expanded_default_patterns_match(self, db: CveDatabase) -> None:
        """Admin-console and leak patterns added in the v0.3 expansion match."""
        cases = [
            ("http://example.com/manager/html", r"/manager/html"),
            ("http://example.com/jolokia/list", r"/jolokia"),
            ("http://example.com/owa/auth/logon.aspx", r"/owa"),
            ("http://example.com/composer.json", r"/composer\.json"),
            ("http://example.com/.kube/config", r"/\.kube"),
            ("http://example.com/secrets.json", r"/secrets\.(yml|yaml|json)"),
            ("http://example.com/backup.tar.gz", r"/backup\.(sql|tar\.gz|tar\.bz2|zip|7z)"),
        ]
        for url, expected_pattern in cases:
            matcher = make_matcher(make_config(suspicious_paths=shipped_paths()), db=db)
            records = [make_record(url=url)]
            findings = matcher.match(records)
            path_findings = [f for f in findings if f.finding_type == "vuln_path"]
            assert len(path_findings) == 1, url
            assert path_findings[0].matched_pattern == expected_pattern, url

    async def test_latest_default_patterns_match(self, db: CveDatabase) -> None:
        """ASP.NET handler, WordPress config, JBoss console and GeoServer patterns match."""
        cases = [
            ("http://example.com/trace.axd", r"/trace\.axd"),
            ("http://example.com/elmah.axd", r"/elmah\.axd"),
            ("http://example.com/wp-config.php", r"/wp-config"),
            ("http://example.com/jmx-console/login.jsp", r"/jmx-console"),
            ("http://example.com/geoserver/ows", r"/geoserver"),
        ]
        for url, expected_pattern in cases:
            matcher = make_matcher(make_config(suspicious_paths=shipped_paths()), db=db)
            records = [make_record(url=url)]
            findings = matcher.match(records)
            path_findings = [f for f in findings if f.finding_type == "vuln_path"]
            assert len(path_findings) == 1, url
            assert path_findings[0].matched_pattern == expected_pattern, url

    async def test_phpmyadmin_pattern_matches_the_camelcase_default_install(self, db: CveDatabase) -> None:
        # Path matching is case-insensitive by default; phpMyAdmin ships its
        # default install directory camelCase, so the "/phpmyadmin" pattern
        # must catch "/phpMyAdmin".
        matcher = make_matcher(make_config(suspicious_paths=shipped_paths()), db=db)
        records = [make_record(url="http://example.com/phpMyAdmin/index.php")]
        findings = matcher.match(records)
        path_findings = [f for f in findings if f.finding_type == "vuln_path"]
        assert len(path_findings) == 1
        assert path_findings[0].matched_pattern == r"/phpmyadmin"

    async def test_non_matching_url_yields_no_finding(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(url="http://example.com/about")]
        assert matcher.match(records) == []

    async def test_one_finding_per_record_first_pattern_wins(self, db: CveDatabase) -> None:
        # /admin matches both "/admin" and (if it were listed) others; the
        # first matching pattern wins and only one finding is emitted.
        matcher = make_matcher(make_config(), db=db)
        records = [make_record(url="http://example.com/admin")]

        findings = matcher.match(records)
        assert len([f for f in findings if f.finding_type == "vuln_path"]) == 1

    async def test_invalid_pattern_is_skipped(self, db: CveDatabase) -> None:
        matcher = make_matcher(make_config(suspicious_paths=["[invalid"]), db=db)
        records = [make_record(url="http://example.com/wp-admin")]
        # The only pattern is invalid, so nothing matches.
        assert matcher.match(records) == []


class TestIdorReferences:
    """The IDOR surface pass: direct object references in request URLs and
    bodies — numeric path segments, identifier-named query parameters, and
    JSON/form-encoded body parameters carrying predictable values."""

    def _idor(self, matcher: VulnMatcher, *urls: str) -> list[Finding]:
        """The idor_reference findings ``matcher`` reports for *urls*."""
        records = [make_record(url=url) for url in urls]
        return [f for f in matcher.match(records) if f.finding_type == "idor_reference"]

    def test_numeric_path_segment_yields_finding(self) -> None:
        matcher = make_matcher(make_config())
        findings = self._idor(matcher, "http://example.com/api/users/1001")
        assert len(findings) == 1
        finding = findings[0]
        assert finding.severity == "medium"
        assert finding.confidence == 0.6
        assert finding.location == "http://example.com/api/users/1001"
        assert finding.detail == "Direct object reference in request URL: numeric path segment '1001' (status 200)"
        assert finding.matched_pattern == "numeric path segment"
        assert finding.value_preview == "1001"
        assert finding.source == "network"
        assert finding.risk == load_engine_config().risk_mapping.describe("idor_reference")

    def test_reference_parameter_yields_finding(self) -> None:
        matcher = make_matcher(make_config())
        findings = self._idor(matcher, "http://example.com/invoices?invoice_id=42")
        assert len(findings) == 1
        assert findings[0].matched_pattern == "query parameter 'invoice_id'"
        assert "query parameter 'invoice_id'='42'" in findings[0].detail
        assert findings[0].value_preview == "42"

    def test_parameter_name_ignores_case_and_separators(self) -> None:
        # UserId, user-id and USER_ID are the same reference name.
        matcher = make_matcher(make_config())
        for url in ("http://example.com/s?UserId=5", "http://example.com/s?user-id=5", "http://example.com/s?USER_ID=5"):
            assert len(self._idor(matcher, url)) == 1, url

    def test_shipped_parameter_names_fire(self) -> None:
        # A sample of the shipped curated table, across every group.
        matcher = make_matcher(make_config())
        names = (
            "id",
            "uid",
            "user_id",
            "account_id",
            "order_id",
            "file",
            "filename",
            "post_id",
            "message_id",
            "customer_id",
            "tenant_id",
            "group_id",
            "sku",
            "profile",
            "client_id",
            "subscription",
            "reference_id",
            "step_id",
            "stage",
        )
        for name in names:
            assert len(self._idor(matcher, f"http://example.com/x?{name}=42")) == 1, name

    def test_uuid_value_is_silent(self) -> None:
        # Unguessable identifiers never fire — the application already
        # removed the enumeration surface.
        matcher = make_matcher(make_config())
        assert self._idor(matcher, "http://example.com/api/users/550e8400-e29b-41d4-a716-446655440000") == []
        assert self._idor(matcher, "http://example.com/api/users?user_id=550e8400-e29b-41d4-a716-446655440000") == []

    def test_value_length_cap(self) -> None:
        # The shipped cap (16): a value at the cap fires, one over it stays
        # silent — the boundary between predictable and unguessable.
        matcher = make_matcher(make_config())
        assert len(self._idor(matcher, "http://example.com/x?file=abcdefghijklmnop")) == 1
        assert self._idor(matcher, "http://example.com/x?file=abcdefghijklmnopq") == []

    def test_blank_value_is_silent(self) -> None:
        matcher = make_matcher(make_config())
        assert self._idor(matcher, "http://example.com/x?user_id=") == []

    def test_pagination_segments_are_silent(self) -> None:
        # A numeric segment right after a pagination word is a page number.
        matcher = make_matcher(make_config())
        for url in (
            "http://example.com/page/2",
            "http://example.com/blog/p/3",
            "http://example.com/list/pn/2",
            "http://example.com/x/pg/4",
        ):
            assert self._idor(matcher, url) == [], url

    def test_numeric_segment_after_resource_fires(self) -> None:
        matcher = make_matcher(make_config())
        assert len(self._idor(matcher, "http://example.com/users/2")) == 1

    def test_credential_named_parameters_are_not_idor(self) -> None:
        # The secret matcher's key tier owns credential names; the IDOR
        # table deliberately stays out of that territory.
        matcher = make_matcher(make_config())
        assert self._idor(matcher, "http://example.com/x?api_key=42") == []
        assert self._idor(matcher, "http://example.com/x?session_id=abc") == []
        assert self._idor(matcher, "http://example.com/x?access_token=abc") == []

    def test_non_http_records_are_skipped(self) -> None:
        # blob:/data: URLs carry no meaningful request reference.
        matcher = make_matcher(make_config())
        assert self._idor(matcher, "blob:https://example.com/1001") == []
        assert self._idor(matcher, "data:text/html,users/1001") == []

    def test_same_shape_folds_into_one_finding(self) -> None:
        # One endpoint shape requested with several reference values is one
        # reference surface, named with its request count.
        matcher = make_matcher(make_config())
        findings = self._idor(
            matcher,
            "http://example.com/users/1001",
            "http://example.com/users/1002",
            "http://example.com/users/1003",
        )
        assert len(findings) == 1
        assert findings[0].location == "http://example.com/users/1001"
        assert "3 captured requests share this endpoint shape" in findings[0].detail

    def test_different_shapes_stay_separate(self) -> None:
        matcher = make_matcher(make_config())
        findings = self._idor(matcher, "http://example.com/users/1001", "http://example.com/invoices?invoice_id=42")
        assert len(findings) == 2

    def test_segment_and_parameter_fold_into_one_finding(self) -> None:
        matcher = make_matcher(make_config())
        findings = self._idor(matcher, "http://example.com/api/users/1001?invoice_id=42")
        assert len(findings) == 1
        assert findings[0].matched_pattern == "numeric path segment; query parameter 'invoice_id'"
        assert "numeric path segment '1001'" in findings[0].detail
        assert "query parameter 'invoice_id'='42'" in findings[0].detail

    def test_repeated_parameter_is_one_reference(self) -> None:
        # ?id=1&id=2 is one reference surface; the first value stands.
        matcher = make_matcher(make_config())
        findings = self._idor(matcher, "http://example.com/x?id=1&id=2")
        assert len(findings) == 1
        assert findings[0].matched_pattern == "query parameter 'id'"
        assert "query parameter 'id'='1'" in findings[0].detail

    def _idor_body(self, matcher: VulnMatcher, body: str, url: str = "http://example.com/api/invoices") -> list[Finding]:
        """The idor_reference findings one request body yields (a POST to *url*)."""
        records = [make_record(method="POST", url=url, request_body_preview=body)]
        return [f for f in matcher.match(records) if f.finding_type == "idor_reference"]

    def test_json_body_parameter_fires(self) -> None:
        matcher = make_matcher(make_config())
        findings = self._idor_body(matcher, '{"invoice_id": 42}')
        assert len(findings) == 1
        finding = findings[0]
        assert finding.location == "http://example.com/api/invoices"
        assert finding.detail == "Direct object reference in request body: body parameter 'invoice_id'='42' (status 200)"
        assert finding.matched_pattern == "body parameter 'invoice_id'"
        assert finding.value_preview == "42"

    def test_json_string_value_fires(self) -> None:
        matcher = make_matcher(make_config())
        assert len(self._idor_body(matcher, '{"user_id": "abc123"}')) == 1

    def test_multipart_body_parameter_fires(self) -> None:
        # The shared parser reads multipart fields when the request's
        # Content-Type names the boundary.
        matcher = make_matcher(make_config())
        body = '--B\r\nContent-Disposition: form-data; name="invoice_id"\r\n\r\n42\r\n--B--\r\n'
        records = [
            make_record(
                method="POST",
                request_body_preview=body,
                request_headers={"content-type": "multipart/form-data; boundary=B"},
            )
        ]
        findings = [f for f in matcher.match(records) if f.finding_type == "idor_reference"]
        assert len(findings) == 1
        assert findings[0].matched_pattern == "body parameter 'invoice_id'"
        assert findings[0].value_preview == "42"

    def test_xml_body_parameter_fires(self) -> None:
        # The shared parser reads XML leaf elements by body sniff — the
        # path carries the root element.
        matcher = make_matcher(make_config())
        findings = self._idor_body(matcher, "<req><invoice_id>42</invoice_id></req>")
        assert len(findings) == 1
        assert findings[0].matched_pattern == "body parameter 'req.invoice_id'"
        assert findings[0].value_preview == "42"

    def test_nested_json_body_parameter_fires(self) -> None:
        # The descriptor carries the dotted path to the parameter.
        matcher = make_matcher(make_config())
        findings = self._idor_body(matcher, '{"user": {"id": 42}}')
        assert len(findings) == 1
        assert findings[0].matched_pattern == "body parameter 'user.id'"

    def test_list_json_body_parameter_fires(self) -> None:
        matcher = make_matcher(make_config())
        findings = self._idor_body(matcher, '{"items": [{"order_id": 7}]}')
        assert len(findings) == 1
        assert findings[0].matched_pattern == "body parameter 'items.order_id'"

    def test_form_encoded_body_fires(self) -> None:
        matcher = make_matcher(make_config())
        findings = self._idor_body(matcher, "invoice_id=42&note=hello")
        assert len(findings) == 1
        assert findings[0].matched_pattern == "body parameter 'invoice_id'"
        assert "body parameter 'invoice_id'='42'" in findings[0].detail

    def test_uuid_body_value_is_silent(self) -> None:
        # The same unguessable-identifier guard as the URL pass.
        matcher = make_matcher(make_config())
        assert self._idor_body(matcher, '{"user_id": "550e8400-e29b-41d4-a716-446655440000"}') == []

    def test_boolean_and_null_body_values_are_silent(self) -> None:
        matcher = make_matcher(make_config())
        assert self._idor_body(matcher, '{"id": true, "user_id": null}') == []

    def test_malformed_json_is_silent(self) -> None:
        matcher = make_matcher(make_config())
        assert self._idor_body(matcher, '{"invoice_id": ') == []

    def test_plain_text_body_is_silent(self) -> None:
        matcher = make_matcher(make_config())
        assert self._idor_body(matcher, "hello world") == []

    def test_pathologically_deep_json_is_silent(self) -> None:
        # json.loads raises RecursionError on deep nesting; the pass
        # swallows it rather than failing the scan.
        matcher = make_matcher(make_config())
        deep = '{"a":' * 2000 + "1" + "}" * 2000
        assert self._idor_body(matcher, deep) == []

    def test_body_nesting_beyond_the_bound_is_silent(self) -> None:
        # The walk stops at the depth bound: containers more than
        # _IDOR_BODY_DEPTH levels below the top are not entered; one level
        # inside the bound still fires.
        matcher = make_matcher(make_config())
        assert self._idor_body(matcher, '{"a": {"b": {"c": {"d": {"invoice_id": 42}}}}}') == []
        assert len(self._idor_body(matcher, '{"a": {"b": {"invoice_id": 42}}}')) == 1

    def test_url_and_body_references_fold_separately(self) -> None:
        # A record carrying both a query parameter and a body parameter
        # reports two findings — the descriptors name their channel, so
        # the two never merge into one fold.
        matcher = make_matcher(make_config())
        records = [
            make_record(
                url="http://example.com/x?invoice_id=42",
                method="POST",
                request_body_preview='{"user_id": 7}',
            )
        ]
        findings = [f for f in matcher.match(records) if f.finding_type == "idor_reference"]
        assert len(findings) == 2
        details = " | ".join(f.detail for f in findings)
        assert "in request URL: query parameter 'invoice_id'='42'" in details
        assert "in request body: body parameter 'user_id'='7'" in details

    def test_same_body_shape_folds_into_one_finding(self) -> None:
        # Two POSTs to the same shape with different reference values are
        # one reference surface, named with its request count.
        matcher = make_matcher(make_config())
        records = [
            make_record(method="POST", url="http://example.com/api/invoices", request_body_preview='{"invoice_id": 42}'),
            make_record(method="POST", url="http://example.com/api/invoices", request_body_preview='{"invoice_id": 43}'),
        ]
        findings = [f for f in matcher.match(records) if f.finding_type == "idor_reference"]
        assert len(findings) == 1
        assert "2 captured requests share this endpoint shape" in findings[0].detail
        assert "body parameter 'invoice_id'='42'" in findings[0].detail


class TestOpenCveDb:
    def test_missing_file_returns_none(self, tmp_path: Path) -> None:
        assert open_cve_db(tmp_path / "nope.db") is None

    def test_corrupt_file_returns_none(self, tmp_path: Path) -> None:
        path = tmp_path / "corrupt.db"
        path.write_bytes(b"this is not a sqlite database at all")
        assert open_cve_db(path) is None

    def test_valid_file_returns_database(self, tmp_path: Path) -> None:
        path = tmp_path / "ok.db"
        database = CveDatabase(path)
        database.close()
        result = open_cve_db(path)
        assert result is not None
        result.close()


class TestGapPaths:
    """Adjacent-version and header-fallback edges the standard fixtures never reach."""

    def test_osvdb_url_with_invalid_ipv6_is_returned_unchanged(self) -> None:
        # urlsplit raises on an unmatched bracket: the link passes through.
        url = "http://[2001:db8::1"
        assert _rewrite_osvdb(url, "CVE-2024-0001") == url

    def test_adjacent_version_with_non_decimal_digit(self) -> None:
        # A Unicode digit passes .isdigit() but not int(): the parse fails closed.
        row = CveRow("CVE-2024-0001", "P", "1.2.3", "1.2.10", 5.0, "", "", "nvd")
        assert _is_adjacent(row, "1.2.²") is False

    def test_adjacent_short_version_is_false(self) -> None:
        row = CveRow("CVE-2024-0001", "P", "1.2.3", "1.2.10", 5.0, "", "", "nvd")
        assert _is_adjacent(row, "1.2") is False

    def test_adjacent_short_bound_is_false(self) -> None:
        row = CveRow("CVE-2024-0001", "P", "1.2", "1.2.10", 5.0, "", "", "nvd")
        assert _is_adjacent(row, "1.2.3") is False

    def test_adjacent_non_decimal_bound_is_false(self) -> None:
        row = CveRow("CVE-2024-0001", "P", "1.2.3", "1.2.²", 5.0, "", "", "nvd")
        assert _is_adjacent(row, "1.2.3") is False

    async def test_header_fallback_via_response_headers_dict(self, db: CveDatabase) -> None:
        # The list-miss falls back to the response_headers dict (same lookup
        # shape either way).
        record = make_record_base(
            url="http://example.com/",
            response_headers={"server": "Apache/2.4.49"},
            response_header_list=[],
        )
        matcher = make_matcher(make_config(), db=db)
        findings = matcher.match([record])
        assert [f.finding_type for f in findings].count("vuln_header") == 1

    async def test_lookup_error_degrades_to_header_only(self, db: CveDatabase) -> None:
        # A lookup error on the exact-match query degrades to the header
        # finding; the CVE finding — and the adjacent pass over the same
        # untrustworthy table — are skipped.
        class _RejectingDB:
            def resolve_candidates(self, token: str) -> list[str]:
                return db.resolve_candidates(token)

            def lookup_cves(self, product: str, version: str) -> list[CveRow]:
                raise sqlite3.DatabaseError(f"database disk image is malformed at {product}/{version}")

        engine_cfg = load_engine_config()
        matcher = VulnMatcher(
            make_config(),
            cast(CveDatabase, _RejectingDB()),
            risk_mapping=engine_cfg.risk_mapping,
            scoring=engine_cfg.finding_scoring,
            preview_limit=engine_cfg.secrets.preview_limit,
        )
        records = [make_record(response_headers={"Server": "Apache/2.4.49"})]
        findings = matcher.match(records)
        assert [f.finding_type for f in findings] == ["vuln_header"]

    async def test_adjacent_lookup_error_returns_no_cve_findings(self, db: CveDatabase) -> None:
        # No exact rows, then the adjacent-path lookup fails: no CVE finding.
        class _AdjacencyBrokenDB:
            def resolve_candidates(self, token: str) -> list[str]:
                return db.resolve_candidates(token)

            def lookup_cves(self, _product: str, _version: str) -> list[CveRow]:
                return []

            def lookup_product(self, product: str) -> list[CveRow]:
                raise sqlite3.DatabaseError(f"database disk image is malformed at {product}")

        engine_cfg = load_engine_config()
        matcher = VulnMatcher(
            make_config(),
            cast(CveDatabase, _AdjacencyBrokenDB()),
            risk_mapping=engine_cfg.risk_mapping,
            scoring=engine_cfg.finding_scoring,
            preview_limit=engine_cfg.secrets.preview_limit,
        )
        records = [make_record(response_headers={"Server": "Apache/2.4.100"})]
        findings = matcher.match(records)
        assert [f.finding_type for f in findings] == ["vuln_header"]

    async def test_relative_url_skips_scheme_stripping(self, db: CveDatabase) -> None:
        # A URL without a scheme skips the "://" branch; patterns still
        # match afterwards.
        matcher = make_matcher(make_config(), db=db)
        records = [make_record_base(url="/about")]
        assert matcher.match(records) == []

    async def test_adjacent_guard_returns_nothing_without_db(self) -> None:
        # The db-less guard inside _adjacent_findings is unreachable through
        # match() (the caller checks first); pin it directly.
        matcher = make_matcher(make_config(), db=None)
        fp = fingerprint_header("Apache/2.4.49")
        assert fp is not None
        record = make_record_base(url="http://example.com/")
        assert matcher._adjacent_findings(record, fp, ["Apache HTTP Server"]) == []
