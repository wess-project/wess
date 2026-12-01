"""Unit tests for the vulnerability matcher (core/scanner/vuln.py).

The CVE database is a real temp-file SQLite DB (same pattern as
test_db_models.py) so alias resolution and range lookup are exercised
end to end.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from wess.cli.config import NetworkConfig, load_config
from wess.core.network import NetworkRecord
from wess.core.scanner.vuln import VulnMatcher, fingerprint_header, open_cve_db
from wess.db.models import CveDatabase, CveRow

#: The shipped default suspicious-path patterns (wess/config/default.yaml).
DEFAULT_PATHS = load_config(None, {"target_url": "https://example.com"}).network.suspicious_paths


def make_config(**overrides: Any) -> NetworkConfig:
    base = {
        "fingerprint_headers": ["Server", "X-Powered-By"],
        "suspicious_paths": [r"/wp-admin", r"/\.env", r"/admin"],
        "capture_body_preview_bytes": 4096,
    }
    base.update(overrides)
    return NetworkConfig(**base)


def make_record(
    url: str = "http://example.com/",
    response_headers: dict[str, str] | None = None,
    status: int = 200,
) -> NetworkRecord:
    return NetworkRecord(
        request_id="req-0001",
        method="GET",
        url=url,
        resource_type="document",
        request_headers={},
        response_status=status,
        response_headers={k.lower(): v for k, v in (response_headers or {}).items()},
        response_header_list=[{"name": k.lower(), "value": v} for k, v in (response_headers or {}).items()],
        response_body_preview="",
        timestamp_ms=0.0,
        initiator_type="parser",
    )


@pytest.fixture
def db(tmp_path: Path) -> CveDatabase:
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
            matcher = VulnMatcher(make_config(fingerprint_headers=[header]), db=db)
            records = [make_record(response_headers={header: value})]
            findings = matcher.match(records)
            header_findings = [f for f in findings if f.finding_type == "vuln_header"]
            assert len(header_findings) == 1, header
            assert expected in header_findings[0].detail, header

    async def test_emits_vuln_header_finding(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache/2.4.49 (Ubuntu)"})]

        findings = matcher.match(records)
        header_findings = [f for f in findings if f.finding_type == "vuln_header"]
        assert len(header_findings) == 1
        assert header_findings[0].severity == "info"
        assert header_findings[0].confidence == 0.8
        assert header_findings[0].source == "network"
        assert "Apache/2.4.49" in header_findings[0].detail
        assert header_findings[0].value_preview == "Apache/2.4.49 (Ubuntu)"

    async def test_dedupes_identical_fingerprint_across_records(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(), db=db)
        records = [
            make_record(url="http://a.com/", response_headers={"Server": "Apache/2.4.49"}),
            make_record(url="http://b.com/", response_headers={"Server": "Apache/2.4.49"}),
        ]

        findings = matcher.match(records)
        assert len([f for f in findings if f.finding_type == "vuln_header"]) == 1

    async def test_header_without_version_yields_nothing(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache"})]
        assert matcher.match(records) == []

    async def test_non_fingerprint_header_ignored(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(response_headers={"X-Other": "Apache/2.4.49"})]
        assert matcher.match(records) == []

    async def test_no_db_still_emits_header_finding(self) -> None:
        matcher = VulnMatcher(make_config(), db=None)
        records = [make_record(response_headers={"Server": "Apache/2.4.49"})]
        findings = matcher.match(records)
        assert len(findings) == 1
        assert findings[0].finding_type == "vuln_header"


class TestCveLookup:
    async def test_in_range_version_yields_cve_match(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(), db=db)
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
        # CVE-2024-0005 is cached with a ghsa_id: both source URLs are attached.
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache/2.5.5"})]

        findings = matcher.match(records)
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert cve_findings[0].references == (
            "https://nvd.nist.gov/vuln/detail/CVE-2024-0005",
            "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
        )

    async def test_header_finding_has_no_references(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache/2.4.49"})]

        findings = matcher.match(records)
        header_findings = [f for f in findings if f.finding_type == "vuln_header"]
        assert header_findings[0].references == ()

    async def test_adjacent_version_yields_info_finding(self, db: CveDatabase) -> None:
        # 2.4.52 is outside both ranges, but ±1 patch of the 2.4.51 max
        # bound of CVE-2024-0002.
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache/2.4.52"})]

        findings = matcher.match(records)
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert cve_findings[0].severity == "info"
        assert cve_findings[0].confidence == 0.4
        assert "CVE-2024-0002" in cve_findings[0].detail
        assert cve_findings[0].references == ("https://nvd.nist.gov/vuln/detail/CVE-2024-0002",)

    async def test_unaffected_version_yields_no_cve_finding(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Apache/2.4.60"})]

        findings = matcher.match(records)
        assert [f for f in findings if f.finding_type == "cve_match"] == []
        # The header finding is still emitted.
        assert len([f for f in findings if f.finding_type == "vuln_header"]) == 1

    async def test_unknown_product_yields_no_cve_finding(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "WessTestServer/1.0"})]

        findings = matcher.match(records)
        assert [f for f in findings if f.finding_type == "cve_match"] == []
        assert len([f for f in findings if f.finding_type == "vuln_header"]) == 1

    async def test_severity_falls_back_to_cvss_score(self, db: CveDatabase) -> None:
        # nginx/1.24.0 is inside 1.0.0..1.24.0 (max exclusive) — wait,
        # 1.24.0 is the exclusive max so it does NOT match. Use 1.23.0.
        matcher = VulnMatcher(make_config(), db=db)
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
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(response_headers={"Server": "Test/1.5.0"})]

        findings = matcher.match(records)
        cve_findings = [f for f in findings if f.finding_type == "cve_match"]
        assert len(cve_findings) == 1
        assert cve_findings[0].severity == "critical"  # 9.5 >= 9.0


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
        matcher = VulnMatcher(make_config(), db=db)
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
        assert "HIGH" not in severities and "MODERATE" not in severities

    async def test_cache_labels_sort_with_canonical_severities(self, db: CveDatabase) -> None:
        # A HIGH-cached CVE must be emitted before the lowercase-label mediums.
        matcher = VulnMatcher(make_config(), db=db)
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


class TestSuspiciousPaths:
    async def test_wp_admin_path_yields_finding(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(url="http://example.com/wp-admin")]

        findings = matcher.match(records)
        path_findings = [f for f in findings if f.finding_type == "vuln_path"]
        assert len(path_findings) == 1
        assert path_findings[0].severity == "medium"
        assert path_findings[0].confidence == 0.7
        assert path_findings[0].matched_pattern == r"/wp-admin"
        assert "200" in path_findings[0].detail

    async def test_query_string_is_stripped(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(url="http://example.com/wp-admin?redirect=1")]

        findings = matcher.match(records)
        assert len([f for f in findings if f.finding_type == "vuln_path"]) == 1

    async def test_dotenv_path_yields_finding(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(), db=db)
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
            ("http://example.com/secrets.yml", r"/secrets\.(yml|yaml)"),
            # /server-status is the last case; .env.production is covered by
            # the earlier "/\.env" pattern (first match wins).
            ("http://example.com/server-status", r"/server-status"),
        ]
        for url, expected_pattern in cases:
            matcher = VulnMatcher(make_config(suspicious_paths=DEFAULT_PATHS), db=db)
            records = [make_record(url=url)]
            findings = matcher.match(records)
            path_findings = [f for f in findings if f.finding_type == "vuln_path"]
            assert len(path_findings) == 1, url
            assert path_findings[0].matched_pattern == expected_pattern, url

    async def test_non_matching_url_yields_no_finding(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(url="http://example.com/about")]
        assert matcher.match(records) == []

    async def test_one_finding_per_record_first_pattern_wins(self, db: CveDatabase) -> None:
        # /admin matches both "/admin" and (if it were listed) others; the
        # first matching pattern wins and only one finding is emitted.
        matcher = VulnMatcher(make_config(), db=db)
        records = [make_record(url="http://example.com/admin")]

        findings = matcher.match(records)
        assert len([f for f in findings if f.finding_type == "vuln_path"]) == 1

    async def test_invalid_pattern_is_skipped(self, db: CveDatabase) -> None:
        matcher = VulnMatcher(make_config(suspicious_paths=["[invalid"]), db=db)
        records = [make_record(url="http://example.com/wp-admin")]
        # The only pattern is invalid, so nothing matches.
        assert matcher.match(records) == []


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
