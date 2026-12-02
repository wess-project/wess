"""Unit tests for the report-facing CVE detail model (core/cve.py)."""

from __future__ import annotations

from typing import Any

from wess.core.cve import CveDetail
from wess.db.models import CveRow


def make_row(**overrides: Any) -> CveRow:
    kwargs: dict[str, Any] = {
        "cve_id": "CVE-2024-0099",
        "product": "Apache HTTP Server",
        "version_min": "2.4.0",
        "version_max": "2.4.50",
        "cvss_score": 9.8,
        "description": "mod_xss overflow",
        "published_date": "2024-02-01",
        "source": "nvd+github-advisory",
        "ghsa_id": "GHSA-aaaa-bbbb-cccc",
        "vendor": "Apache",
        "product_name": "HTTP Server",
        "ecosystem": "Pipeline",
        "package_name": "apache/httpd",
        "cpe_uri": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        "version_max_inclusive": False,
        "severity_label": "critical",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:L",
        "cwe_id": "CWE-787",
        "cwe_name": "Out-of-bounds Write",
        "fixed_version": "2.4.50",
        "epss_score": 0.00684,
        "epss_percentile": 0.47777,
    }
    kwargs.update(overrides)
    return CveRow(**kwargs)


class TestFromRow:
    def test_copies_all_fields(self) -> None:
        detail = CveDetail.from_row(make_row(), "Apache HTTP Server")
        assert detail.cve_id == "CVE-2024-0099"
        assert detail.product == "Apache HTTP Server"
        assert detail.source == "nvd+github-advisory"
        assert (detail.version_min, detail.version_max, detail.version_max_inclusive) == (
            "2.4.0",
            "2.4.50",
            False,
        )
        assert detail.cvss_score == 9.8
        assert detail.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:L"
        assert detail.severity_label == "critical"
        assert detail.cwe_id == "CWE-787"
        assert detail.cwe_name == "Out-of-bounds Write"
        assert detail.fixed_version == "2.4.50"
        assert detail.epss_score == 0.00684
        assert detail.epss_percentile == 0.47777
        assert detail.published_date == "2024-02-01"
        assert detail.description == "mod_xss overflow"
        assert detail.ghsa_id == "GHSA-aaaa-bbbb-cccc"
        assert detail.vendor == "Apache"
        assert detail.product_name == "HTTP Server"
        assert detail.ecosystem == "Pipeline"
        assert detail.package_name == "apache/httpd"
        assert detail.cpe_uri == "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"

    def test_optional_fields_stay_none(self) -> None:
        row = make_row(
            ghsa_id=None,
            vendor=None,
            product_name=None,
            ecosystem=None,
            package_name=None,
            cpe_uri=None,
            cvss_score=None,
            cvss_vector=None,
            severity_label=None,
            cwe_id=None,
            cwe_name=None,
            fixed_version=None,
            epss_score=None,
            epss_percentile=None,
        )
        detail = CveDetail.from_row(row, "Apache HTTP Server")
        assert detail.ghsa_id is None
        assert detail.cvss_score is None
        assert detail.cvss_vector is None
        assert detail.cwe_id is None
        assert detail.fixed_version is None
        assert detail.epss_score is None
        assert detail.epss_percentile is None
        assert detail.vendor is None
        assert detail.ecosystem is None

    def test_uses_override_product(self) -> None:
        """The resolved canonical product wins over the row's own spelling."""
        row = make_row(product="http_server")
        detail = CveDetail.from_row(row, "Apache HTTP Server")
        assert detail.product == "Apache HTTP Server"


class TestAffectedRange:
    def test_exact_single_version(self) -> None:
        detail = CveDetail.from_row(make_row(version_min="2.4.49", version_max="2.4.49"), "p")
        assert detail.affected_range() == "= 2.4.49"

    def test_exclusive_max(self) -> None:
        detail = CveDetail.from_row(make_row(version_max_inclusive=False), "p")
        assert detail.affected_range() == ">=2.4.0 <2.4.50"

    def test_inclusive_max(self) -> None:
        detail = CveDetail.from_row(make_row(version_max_inclusive=True), "p")
        assert detail.affected_range() == ">=2.4.0 <=2.4.50"

    def test_open_lower_bound(self) -> None:
        detail = CveDetail.from_row(make_row(version_min="", version_max_inclusive=False), "p")
        assert detail.affected_range() == "<2.4.50"

    def test_open_lower_bound_inclusive_max(self) -> None:
        detail = CveDetail.from_row(make_row(version_min="", version_max_inclusive=True), "p")
        assert detail.affected_range() == "<=2.4.50"

    def test_open_upper_bound(self) -> None:
        detail = CveDetail.from_row(make_row(version_max=""), "p")
        assert detail.affected_range() == ">=2.4.0"

    def test_no_bounds(self) -> None:
        detail = CveDetail.from_row(make_row(version_min="", version_max=""), "p")
        assert detail.affected_range() == ""
