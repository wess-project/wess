"""Unit tests for the output-format renderers (core/report.py)."""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from helpers import ENGINE_CONFIG, make_console, make_finding
from rich.console import Console

from wess.config.vocabulary import OUTPUT_FORMATS
from wess.core.cve import CveDetail
from wess.core.findings import Finding
from wess.core.report import (
    _cvss_severity,
    _reference_label,
    confidence_label,
    render_console,
    render_csv,
    render_html,
    render_json,
    render_report,
    render_summary,
)
from wess.core.scanner.libraries import Library
from wess.core.scanner.posture import PostureFinding

#: The shipped engine band table — what the human-facing renderers receive
#: unless a test overrides it.
BANDS = ENGINE_CONFIG.confidence_bands


def make_posture_finding(
    location: str = "permission:camera",
    detail: str = "Permission 'camera' is granted to this origin",
) -> PostureFinding:
    return PostureFinding(
        finding_type="permission_posture",
        location=location,
        detail=detail,
    )


def make_library(
    name: str = "jquery",
    version: str = "3.6.0",
    source_url: str = "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js",
) -> Library:
    return Library(name=name, version=version, source_url=source_url)


def make_cve(**overrides: Any) -> CveDetail:
    kwargs: dict[str, Any] = {
        "cve_id": "CVE-2024-0099",
        "product": "Apache HTTP Server",
        "source": "nvd+github-advisory",
        "version_min": "2.4.0",
        "version_max": "2.4.50",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:L",
        "severity_label": "critical",
        "cwe_id": "CWE-787",
        "cwe_name": "Out-of-bounds Write",
        "fixed_version": "2.4.50",
        "epss_score": 0.00684,
        "epss_percentile": 0.47777,
        "published_date": "2024-02-01",
        "description": "mod_xss overflow",
        "ghsa_id": "GHSA-aaaa-bbbb-cccc",
        "vendor": "Apache",
        "product_name": "HTTP Server",
        "ecosystem": "Pipeline",
        "package_name": "apache/httpd",
        "cpe_uri": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
    }
    kwargs.update(overrides)
    return CveDetail(**kwargs)


class TestConfidenceLabel:
    """The score -> band-label mapping the human-facing reports render."""

    def test_shipped_band_floors_are_inclusive(self) -> None:
        assert confidence_label(0.9, BANDS) == "high"
        assert confidence_label(0.8, BANDS) == "high"  # at the floor: high
        assert confidence_label(0.79, BANDS) == "medium"
        assert confidence_label(0.5, BANDS) == "medium"  # at the floor: medium
        assert confidence_label(0.49, BANDS) == "low"
        assert confidence_label(0.3, BANDS) == "low"

    def test_score_below_every_floor_takes_the_lowest_band(self) -> None:
        bands = {"likely": 0.5, "maybe": 0.3}
        assert confidence_label(0.8, bands) == "likely"
        assert confidence_label(0.4, bands) == "maybe"
        assert confidence_label(0.1, bands) == "maybe"  # below every floor

    def test_mapping_order_is_irrelevant(self) -> None:
        # The YAML file may list bands in any order (tooling may sort
        # keys): matching is by floor, not by position.
        bands = {"maybe": 0.3, "likely": 0.5}
        assert confidence_label(0.8, bands) == "likely"
        assert confidence_label(0.4, bands) == "maybe"
        assert confidence_label(0.1, bands) == "maybe"

    def test_console_renders_configured_labels(self) -> None:
        console = make_console()
        render_console([make_finding(confidence=0.6)], console, bands={"certain": 0.6, "uncertain": 0.0})
        assert "confidence certain" in console.export_text()

    def test_html_cell_keeps_the_score_as_its_sort_key(self) -> None:
        # The label is display-only; the cell's data-sort carries the numeric
        # score, so the column's sort order survives the label swap.
        html = render_html([make_finding(confidence=0.6)], "https://example.com", bands={"certain": 0.6, "uncertain": 0.0})
        assert '<td data-sort="0.6">certain</td>' in html


class TestRenderConsole:
    def test_prints_findings(self) -> None:
        console = make_console()
        render_console([make_finding()], console, bands=BANDS)
        text = console.export_text()
        assert "1 finding(s)" in text
        assert "HIGH" in text
        assert "secret_value" in text
        assert "window.apiKey" in text
        assert "AKIAIOSFODNN7EXAMPLE" in text
        assert "risk:" in text
        assert "A live secret value was exposed" in text

    def test_placeholder_findings_are_accounted_not_counted(self) -> None:
        # The console twin of the summary's footnote contract: the header
        # tallies the actionable findings only, the placeholder row still
        # prints, and the parenthetical accounts for the difference.
        console = make_console()
        render_console(
            [
                make_finding(finding_type="secret_value", severity="high"),
                make_finding(finding_type="secret_placeholder", severity="info", confidence=0.3),
            ],
            console,
            bands=BANDS,
        )
        text = console.export_text()
        assert "1 finding(s) (+1 placeholder/example value(s) — demoted, not counted)" in text
        assert "secret_placeholder at window.apiKey" in text

    def test_confidence_printed(self) -> None:
        # The finding line shows the band label, not the raw score — the
        # surface human readers triage on.  A second value pins the label
        # tracks the finding rather than a fixed word.
        console = make_console()
        render_console([make_finding()], console, bands=BANDS)
        assert "confidence high" in console.export_text()
        console = make_console()
        render_console([make_finding(confidence=0.4)], console, bands=BANDS)
        assert "confidence low" in console.export_text()

    def test_empty_findings(self) -> None:
        console = make_console()
        render_console([], console, bands=BANDS)
        assert "No security findings detected" in console.export_text()

    def test_severity_colors(self) -> None:
        console = make_console()
        render_console([make_finding(severity="critical")], console, bands=BANDS)
        assert "CRITICAL" in console.export_text()

    def test_references_printed(self) -> None:
        console = make_console()
        f = make_finding(references=("https://nvd.nist.gov/vuln/detail/CVE-2024-0001",))
        render_console([f], console, bands=BANDS)
        text = console.export_text()
        assert "refs:" in text
        assert "https://nvd.nist.gov/vuln/detail/CVE-2024-0001" in text

    def test_no_refs_line_without_references(self) -> None:
        console = make_console()
        render_console([make_finding()], console, bands=BANDS)
        assert "refs:" not in console.export_text()

    def test_third_party_marker_printed(self) -> None:
        console = make_console()
        render_console([make_finding(third_party=True)], console, bands=BANDS)
        assert "(third-party domain)" in console.export_text()

    def test_no_third_party_marker_when_first_party(self) -> None:
        console = make_console()
        render_console([make_finding()], console, bands=BANDS)
        assert "third-party" not in console.export_text()

    def test_cve_summary_line(self) -> None:
        console = Console(record=True, file=None, width=400)
        f = make_finding(finding_type="cve_match", cve=make_cve())
        render_console([f], console, bands=BANDS)
        text = console.export_text()
        assert "cve:" in text
        assert "CVE-2024-0099" in text
        assert "GHSA-aaaa-bbbb-cccc" in text
        assert "feed=nvd+github-advisory" in text
        assert "product=Apache HTTP Server" in text
        assert "affected >=2.4.0 <2.4.50" in text
        assert "vector CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:L" in text
        assert "EPSS 0.68% (48% percentile)" in text
        assert "published 2024-02-01" in text

    def test_cve_summary_line_omits_absent_fields(self) -> None:
        console = Console(record=True, file=None, width=400)
        cve = make_cve(
            ghsa_id=None,
            cvss_vector=None,
            epss_score=None,
            epss_percentile=None,
            published_date="",
            version_min="",
            version_max="",
        )
        render_console([make_finding(finding_type="cve_match", cve=cve)], console, bands=BANDS)
        text = console.export_text()
        assert "cve: CVE-2024-0099  ·  feed=nvd+github-advisory  ·  product=Apache HTTP Server" in text
        for absent in ("EPSS", "percentile", "published", "vector", "affected", "GHSA"):
            assert absent not in text

    def test_no_cve_line_without_detail(self) -> None:
        console = make_console()
        render_console([make_finding()], console, bands=BANDS)
        assert "cve:" not in console.export_text()

    def test_posture_findings_separate_section(self) -> None:
        posture = make_posture_finding()
        console = make_console()
        render_console([make_finding(), posture], console, bands=BANDS)
        text = console.export_text()
        assert "1 finding(s)" in text
        assert "Posture Findings (1)" in text
        # Posture observations render below the regular findings, never mixed in.
        assert text.index("Posture Findings") > text.index("secret_value")
        assert "permission:camera" in text
        # Slim model: the posture line carries no severity token.
        assert "INFO" not in text

    def test_posture_only_renders_posture_section(self) -> None:
        posture = make_posture_finding()
        console = make_console()
        render_console([posture], console, bands=BANDS)
        text = console.export_text()
        assert "Posture Findings (1)" in text
        assert "1 finding(s)" not in text
        assert "No security findings detected" not in text
        # Slim model: no severity token, no confidence, no risk text.
        assert "INFO" not in text
        assert "confidence" not in text
        assert "risk" not in text

    def test_libraries_section(self) -> None:
        console = make_console()
        render_console([make_finding()], console, libraries=[make_library()], bands=BANDS)
        text = console.export_text()
        assert "JavaScript Libraries (1)" in text
        # The inventory renders below the findings, never mixed into them.
        assert text.index("JavaScript Libraries") > text.index("secret_value")
        assert "jquery" in text
        assert "3.6.0" in text
        assert "cdnjs.cloudflare.com" in text

    def test_libraries_without_findings(self) -> None:
        console = make_console()
        render_console([], console, libraries=[make_library()], bands=BANDS)
        text = console.export_text()
        assert "JavaScript Libraries (1)" in text
        assert "1 finding(s)" not in text


class TestRenderCsv:
    def test_header_and_row(self) -> None:
        text = render_csv([make_finding()], bands=BANDS)
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
        assert len(rows) == 1
        assert rows[0]["finding_type"] == "secret_value"
        assert rows[0]["severity"] == "high"
        assert rows[0]["confidence"] == "high"
        assert rows[0]["location"] == "window.apiKey"
        assert rows[0]["value_preview"] == "AKIAIOSFODNN7EXAMPLE"
        assert rows[0]["risk"] == "A live secret value was exposed in the page's JS object graph."

    def test_confidence_renders_as_a_band_label(self) -> None:
        rows = list(csv.DictReader(io.StringIO(render_csv([make_finding(confidence=0.6)], bands=BANDS))))
        assert rows[0]["confidence"] == "medium"

    def test_multiple_findings(self) -> None:
        text = render_csv([make_finding(), make_finding(finding_type="secret_key", severity="medium")], bands=BANDS)
        rows = list(csv.DictReader(io.StringIO(text)))
        assert len(rows) == 2
        assert rows[1]["finding_type"] == "secret_key"

    def test_empty(self) -> None:
        text = render_csv([], bands=BANDS)
        reader = csv.DictReader(io.StringIO(text))
        assert list(reader) == []

    def test_special_characters_escaped(self) -> None:
        f = make_finding(detail='He said "hello", ok?')
        text = render_csv([f], bands=BANDS)
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
        assert rows[0]["detail"] == 'He said "hello", ok?'

    def test_references_column(self) -> None:
        f = make_finding(
            references=(
                "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
                "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
            )
        )
        rows = list(csv.DictReader(io.StringIO(render_csv([f], bands=BANDS))))
        assert rows[0]["references"] == (
            "https://nvd.nist.gov/vuln/detail/CVE-2024-0001; https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
        )

    def test_references_empty_when_absent(self) -> None:
        rows = list(csv.DictReader(io.StringIO(render_csv([make_finding()], bands=BANDS))))
        assert rows[0]["references"] == ""

    def test_third_party_column(self) -> None:
        rows = list(csv.DictReader(io.StringIO(render_csv([make_finding(third_party=True)], bands=BANDS))))
        assert rows[0]["third_party"] == "true"

    def test_third_party_column_false_by_default(self) -> None:
        rows = list(csv.DictReader(io.StringIO(render_csv([make_finding()], bands=BANDS))))
        assert rows[0]["third_party"] == "false"

    def test_matched_pattern_excluded(self) -> None:
        text = render_csv([make_finding()], bands=BANDS)
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
        assert "matched_pattern" not in rows[0]

    def test_source_excluded(self) -> None:
        text = render_csv([make_finding()], bands=BANDS)
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
        assert "source" not in rows[0]

    def test_cve_columns_populated(self) -> None:
        f = make_finding(finding_type="cve_match", cve=make_cve())
        row = next(iter(csv.DictReader(io.StringIO(render_csv([f], bands=BANDS)))))
        assert row["cve_id"] == "CVE-2024-0099"
        assert row["ghsa_id"] == "GHSA-aaaa-bbbb-cccc"
        assert row["cve_source"] == "nvd+github-advisory"
        assert row["cve_product"] == "Apache HTTP Server"
        assert row["affected_range"] == ">=2.4.0 <2.4.50"
        assert row["published_date"] == "2024-02-01"
        assert row["cvss_score"] == "9.8"
        assert row["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:L"
        assert row["severity_label"] == "critical"
        assert row["cwe_id"] == "CWE-787"
        assert row["cwe_name"] == "Out-of-bounds Write"
        assert row["fixed_version"] == "2.4.50"
        assert row["epss_score"] == "0.00684"
        assert row["epss_percentile"] == "0.47777"
        assert row["vendor"] == "Apache"
        assert row["product_name"] == "HTTP Server"
        assert row["ecosystem"] == "Pipeline"
        assert row["package_name"] == "apache/httpd"
        assert row["cpe_uri"] == "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
        assert row["cve_description"] == "mod_xss overflow"

    def test_cve_columns_empty_without_detail(self) -> None:
        row = next(iter(csv.DictReader(io.StringIO(render_csv([make_finding()], bands=BANDS)))))
        assert "cve" not in row
        for column in ("cve_id", "cve_source", "affected_range", "cvss_score", "epss_percentile", "cve_description"):
            assert row[column] == ""

    def test_cve_columns_empty_scalars(self) -> None:
        cve = make_cve(cvss_score=None, epss_score=None, epss_percentile=None, ghsa_id=None, vendor=None)
        f = make_finding(finding_type="cve_match", cve=cve)
        row = next(iter(csv.DictReader(io.StringIO(render_csv([f], bands=BANDS)))))
        for column in ("cvss_score", "epss_score", "epss_percentile", "ghsa_id", "vendor"):
            assert row[column] == ""

    def test_posture_section_labeled(self) -> None:
        posture = make_posture_finding()
        lines = render_csv([make_finding(), posture], bands=BANDS).splitlines()
        assert lines[0].startswith("finding_type,")
        assert lines[1].startswith("secret_value,")
        # Blank line, label row, slim header, posture rows.
        assert lines[2] == ""
        assert lines[3] == "Posture Findings"
        assert lines[4] == "finding_type,location,detail"
        assert lines[5].startswith("permission_posture,permission:camera")

    def test_no_posture_section_without_posture_findings(self) -> None:
        text = render_csv([make_finding()], bands=BANDS)
        assert "Posture Findings" not in text
        assert len(text.splitlines()) == 2

    def test_libraries_section_labeled(self) -> None:
        lines = render_csv([make_finding()], libraries=[make_library()], bands=BANDS).splitlines()
        # Blank line, label row, slim header, library rows — after the findings.
        assert lines[2] == ""
        assert lines[3] == "JavaScript Libraries"
        assert lines[4] == "name,version,source_url"
        assert lines[5].startswith("jquery,3.6.0,https://cdnjs.cloudflare.com")

    def test_no_libraries_section_without_libraries(self) -> None:
        text = render_csv([make_finding()], bands=BANDS)
        assert "JavaScript Libraries" not in text
        assert len(text.splitlines()) == 2


class TestRenderJson:
    def test_structure(self) -> None:
        data = json.loads(render_json([make_finding()], bands=BANDS))["findings"]
        assert isinstance(data, list)
        assert len(data) == 1
        assert data[0]["finding_type"] == "secret_value"
        assert data[0]["severity"] == "high"
        assert data[0]["confidence"] == "high"
        assert data[0]["location"] == "window.apiKey"
        assert data[0]["risk"] == "A live secret value was exposed in the page's JS object graph."

    def test_confidence_renders_as_a_band_label(self) -> None:
        data = json.loads(render_json([make_finding(confidence=0.6)], bands=BANDS))["findings"]
        assert data[0]["confidence"] == "medium"

    def test_empty(self) -> None:
        assert json.loads(render_json([], bands=BANDS)) == {"findings": [], "postureFindings": [], "libraries": []}

    def test_all_fields_present(self) -> None:
        data = json.loads(render_json([make_finding()], bands=BANDS))["findings"]
        expected_keys = {
            "finding_type",
            "severity",
            "confidence",
            "location",
            "detail",
            "value_preview",
            "risk",
            "third_party",
            "references",
            "cve",
        }
        assert set(data[0].keys()) == expected_keys

    def test_references_array(self) -> None:
        f = make_finding(references=("https://nvd.nist.gov/vuln/detail/CVE-2024-0001",))
        data = json.loads(render_json([f], bands=BANDS))["findings"]
        assert data[0]["references"] == ["https://nvd.nist.gov/vuln/detail/CVE-2024-0001"]

    def test_references_empty_array_when_absent(self) -> None:
        data = json.loads(render_json([make_finding()], bands=BANDS))["findings"]
        assert data[0]["references"] == []

    def test_matched_pattern_excluded(self) -> None:
        data = json.loads(render_json([make_finding()], bands=BANDS))["findings"]
        assert "matched_pattern" not in data[0]

    def test_source_excluded(self) -> None:
        data = json.loads(render_json([make_finding()], bands=BANDS))["findings"]
        assert "source" not in data[0]

    def test_third_party_boolean(self) -> None:
        data = json.loads(render_json([make_finding(third_party=True), make_finding()], bands=BANDS))["findings"]
        assert data[0]["third_party"] is True
        assert data[1]["third_party"] is False

    def test_cve_null_without_detail(self) -> None:
        data = json.loads(render_json([make_finding()], bands=BANDS))["findings"]
        assert data[0]["cve"] is None

    def test_cve_nested_object(self) -> None:
        f = make_finding(finding_type="cve_match", cve=make_cve(ghsa_id=None, epss_score=None))
        cve = json.loads(render_json([f], bands=BANDS))["findings"][0]["cve"]
        assert cve["cve_id"] == "CVE-2024-0099"
        assert cve["product"] == "Apache HTTP Server"
        assert cve["source"] == "nvd+github-advisory"
        assert cve["version_min"] == "2.4.0"
        assert cve["version_max"] == "2.4.50"
        assert cve["version_max_inclusive"] is False
        assert cve["cvss_score"] == 9.8
        assert cve["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:L"
        assert cve["severity_label"] == "critical"
        assert cve["cwe_id"] == "CWE-787"
        assert cve["fixed_version"] == "2.4.50"
        assert cve["epss_score"] is None
        assert cve["epss_percentile"] == 0.47777
        assert cve["published_date"] == "2024-02-01"
        assert cve["description"] == "mod_xss overflow"
        assert cve["ghsa_id"] is None
        assert cve["ecosystem"] == "Pipeline"
        assert cve["package_name"] == "apache/httpd"

    def test_top_level_keys(self) -> None:
        assert set(json.loads(render_json([make_finding()], bands=BANDS)).keys()) == {"findings", "postureFindings", "libraries"}

    def test_posture_findings_separated(self) -> None:
        posture = make_posture_finding()
        data = json.loads(render_json([make_finding(), posture], bands=BANDS))
        assert [f["finding_type"] for f in data["findings"]] == ["secret_value"]
        assert [f["finding_type"] for f in data["postureFindings"]] == ["permission_posture"]
        # Slim model: posture objects carry exactly the three model fields.
        assert set(data["postureFindings"][0].keys()) == {"finding_type", "location", "detail"}

    def test_libraries_array(self) -> None:
        lib = make_library()
        data = json.loads(render_json([make_finding()], libraries=[lib], bands=BANDS))
        assert data["libraries"] == [{"name": "jquery", "version": "3.6.0", "source_url": lib.source_url}]

    def test_libraries_empty_array_without_libraries(self) -> None:
        data = json.loads(render_json([make_finding()], bands=BANDS))
        assert data["libraries"] == []


class TestRenderHtml:
    def test_contains_table_with_findings(self) -> None:
        html = render_html([make_finding()], "https://example.com", bands=BANDS)
        assert "<table>" in html
        assert "HIGH" in html
        assert "secret_value" in html
        assert "window.apiKey" in html
        assert "AKIAIOSFODNN7EXAMPLE" in html
        assert "https://example.com" in html
        assert "<th>Risk</th>" in html
        assert "A live secret value was exposed" in html

    def test_confidence_column_and_cells(self) -> None:
        # The Confidence column shows the band label; the cell keeps the
        # numeric score as its sort key so column sorting stays numeric.
        html = render_html([make_finding(), make_finding(confidence=0.4)], "https://example.com", bands=BANDS)
        assert "<th>Confidence</th>" in html
        assert '<td data-sort="0.9">high</td>' in html
        assert '<td data-sort="0.4">low</td>' in html

    def test_sort_and_search_controls_present(self) -> None:
        html = render_html([make_finding()], "https://example.com", bands=BANDS)
        assert 'id="wess-search"' in html
        assert 'id="wess-status"' in html
        assert "<script>" in html

    def test_script_is_inline_only(self) -> None:
        html = render_html([make_finding()], "https://example.com", bands=BANDS)
        assert "<script src" not in html.lower()
        assert "<script>" in html
        # Sorting and filtering read the rendered cells, so the script must not
        # carry a copy of the findings (that would leak the excluded fields).
        script = html[html.index("<script>") : html.index("</script>")]
        assert "AKIA[A-Z0-9]{16}" not in script
        assert "js_walk" not in script

    def test_severity_cells_carry_sort_rank(self) -> None:
        html = render_html(
            [make_finding(severity="info"), make_finding(severity="critical")],
            "https://example.com",
            bands=BANDS,
        )
        # Each severity cell advertises the rank JS sorts on, so an ascending
        # severity sort ranks like sort_findings (critical first), not A-Z.
        assert re.findall(r'<td data-sort="(\d+)" style', html) == ["4", "0"]

    def test_empty_findings(self) -> None:
        html = render_html([], "https://example.com", bands=BANDS)
        assert "No security findings detected" in html
        assert "<table>" not in html
        assert 'id="wess-search"' not in html
        assert "<script>" not in html

    def test_html_escaping(self) -> None:
        f = make_finding(location="<script>alert(1)</script>")
        html = render_html([f], "https://example.com", bands=BANDS)
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;" in html

    def test_self_contained(self) -> None:
        html = render_html([make_finding()], "https://example.com", bands=BANDS)
        assert html.lower().startswith("<!doctype html>")
        assert "</html>" in html
        # No external resources
        assert 'src="http' not in html
        assert 'href="http' not in html.replace('href="https://example.com"', "")

    def test_severity_colors_present(self) -> None:
        html = render_html([make_finding(severity="critical")], "https://example.com", bands=BANDS)
        assert "#dc2626" in html  # critical red

    def test_pattern_column_excluded(self) -> None:
        html = render_html([make_finding()], "https://example.com", bands=BANDS)
        assert "<th>Pattern</th>" not in html
        assert "AKIA[A-Z0-9]{16}" not in html

    def test_source_column_excluded(self) -> None:
        html = render_html([make_finding()], "https://example.com", bands=BANDS)
        assert "<th>Source</th>" not in html

    def test_third_party_column(self) -> None:
        html = render_html([make_finding(third_party=True), make_finding()], "https://example.com", bands=BANDS)
        assert "<th>Third-party</th>" in html
        # Yes/no cells carry numeric sort keys so the table script orders
        # third-party findings together.
        assert '<td data-sort="1">yes</td>' in html
        assert '<td data-sort="0">no</td>' in html

    def test_references_rendered_as_links(self) -> None:
        f = make_finding(
            references=(
                "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
                "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
                "https://osv.dev/vulnerability/CVE-2024-0001",
                "https://sec.example/details/CVE-2020-1234",
            )
        )
        html = render_html([f], "https://example.com", bands=BANDS)
        assert "<th>References</th>" in html
        # Known feed sources carry their bracketed prefix …
        assert '<a href="https://nvd.nist.gov/vuln/detail/CVE-2024-0001">[NVD] CVE-2024-0001</a>' in html
        assert '<a href="https://github.com/advisories/GHSA-aaaa-bbbb-cccc">[GHSA] GHSA-aaaa-bbbb-cccc</a>' in html
        assert '<a href="https://osv.dev/vulnerability/CVE-2024-0001">[OSV] CVE-2024-0001</a>' in html
        # … every other link keeps its bare identifier.
        assert '<a href="https://sec.example/details/CVE-2020-1234">CVE-2020-1234</a>' in html

    def test_references_empty_placeholder(self) -> None:
        html = render_html([make_finding()], "https://example.com", bands=BANDS)
        assert "<th>References</th>" in html
        assert "<td>—</td></tr>" in html  # references cell placeholder, no links

    def test_cve_columns_in_header(self) -> None:
        html = render_html([make_finding()], "https://example.com", bands=BANDS)
        for column in (
            "<th>CVE</th>",
            "<th>Product</th>",
            "<th>Affected</th>",
            "<th>CVSS</th>",
            "<th>EPSS</th>",
            "<th>CWE</th>",
            "<th>Fixed In</th>",
            "<th>Published</th>",
        ):
            assert column in html

    def test_cve_cells_populated(self) -> None:
        f = make_finding(finding_type="cve_match", cve=make_cve())
        html = render_html([f], "https://example.com", bands=BANDS)
        assert "<td>CVE-2024-0099<br>GHSA-aaaa-bbbb-cccc</td>" in html
        assert "<td>Apache HTTP Server</td>" in html
        assert "&gt;=2.4.0 &lt;2.4.50" in html
        assert 'data-sort="9.8"' in html
        assert ">9.8</td>" in html
        assert 'data-sort="0.00684"' in html
        assert "0.68% (47.8%)" in html
        assert "<td>CWE-787 Out-of-bounds Write</td>" in html
        assert "<td>2.4.50</td>" in html
        assert "<td>2024-02-01</td>" in html

    def test_cve_cells_placeholder_without_detail(self) -> None:
        html = render_html([make_finding()], "https://example.com", bands=BANDS)
        # References plus the eight CVE columns collapse to em-dash placeholders.
        assert "<td>—</td>" * 9 + "</tr>" in html

    def test_posture_section_separate_table(self) -> None:
        posture = make_posture_finding()
        html = render_html([make_finding(), posture], "https://example.com", bands=BANDS)
        assert "<h2>Posture Findings</h2>" in html
        # Two tables: the findings table and the separate posture table.
        assert html.count("<table>") == 2
        assert html.index("<h2>Posture Findings</h2>") > html.index("<table>")
        assert "permission:camera" in html
        # Slim posture table: Type/Location/Detail columns, no severity or risk.
        assert "<th>Type</th><th>Location</th><th>Detail</th></tr></thead>" in html
        assert html.count("<th>Severity</th>") == 1
        assert html.count("<th>Risk</th>") == 1
        # Sortable cells live in the regular table only: the severity rank,
        # the third-party flag, and the confidence score key; the posture
        # table stays static.
        assert html.count("<td data-sort=") == 3
        # The meta count covers the regular findings only.
        assert "&mdash; 1 finding(s)" in html

    def test_posture_only_renders_static_section(self) -> None:
        posture = make_posture_finding()
        html = render_html([posture], "https://example.com", bands=BANDS)
        assert "<h2>Posture Findings</h2>" in html
        assert html.count("<table>") == 1
        assert "<th>Severity</th>" not in html
        assert "<th>Risk</th>" not in html
        assert "<td data-sort=" not in html
        assert 'id="wess-search"' not in html
        assert "<script>" not in html

    def test_libraries_section_separate_table(self) -> None:
        html = render_html([make_finding()], "https://example.com", libraries=[make_library()], bands=BANDS)
        assert "<h2>JavaScript Libraries</h2>" in html
        assert "<th>Name</th><th>Version</th><th>Source</th>" in html
        assert "jquery" in html
        assert "cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js" in html
        # The inventory table stays static: no sort keys leak into it.
        assert html.count("<td data-sort=") == 3


class TestOsvProvenance:
    """OSV provenance (source value + osv.dev references) renders in every format."""

    @staticmethod
    def make_osv_finding() -> Finding:
        cve = make_cve(
            source="nvd+osv",
            ghsa_id=None,
            ecosystem="PyPI",
            package_name="requests",
            vendor=None,
            product_name=None,
            cpe_uri=None,
        )
        return make_finding(
            finding_type="cve_match",
            cve=cve,
            references=(
                "https://nvd.nist.gov/vuln/detail/CVE-2024-0099",
                "https://osv.dev/vulnerability/PYSEC-2024-0099",
            ),
        )

    def test_console_shows_feed_and_osv_reference(self) -> None:
        console = Console(record=True, file=None, width=400)
        render_console([self.make_osv_finding()], console, bands=BANDS)
        text = console.export_text()
        assert "feed=nvd+osv" in text
        assert "https://osv.dev/vulnerability/PYSEC-2024-0099" in text

    def test_csv_shows_cve_source_and_osv_reference(self) -> None:
        row = next(iter(csv.DictReader(io.StringIO(render_csv([self.make_osv_finding()], bands=BANDS)))))
        assert row["cve_source"] == "nvd+osv"
        assert "https://osv.dev/vulnerability/PYSEC-2024-0099" in row["references"]

    def test_json_shows_cve_source_and_osv_reference(self) -> None:
        data = json.loads(render_json([self.make_osv_finding()], bands=BANDS))["findings"][0]
        assert data["cve"]["source"] == "nvd+osv"
        assert "https://osv.dev/vulnerability/PYSEC-2024-0099" in data["references"]

    def test_html_links_osv_reference(self) -> None:
        html = render_html([self.make_osv_finding()], "https://example.com", bands=BANDS)
        assert '<a href="https://osv.dev/vulnerability/PYSEC-2024-0099">[OSV] PYSEC-2024-0099</a>' in html


class TestRenderReport:
    def test_console_returns_none(self) -> None:
        console = make_console()
        result = render_report([make_finding()], output_format="console", console=console, url="https://x.com", bands=BANDS)
        assert result is None
        assert "1 finding(s)" in console.export_text()

    def test_csv_returns_string(self) -> None:
        result = render_report([make_finding()], output_format="csv", console=make_console(), url="https://x.com", bands=BANDS)
        assert result is not None
        assert "finding_type" in result

    def test_json_returns_string(self) -> None:
        result = render_report([make_finding()], output_format="json", console=make_console(), url="https://x.com", bands=BANDS)
        assert result is not None
        json.loads(result)

    def test_html_returns_string(self) -> None:
        result = render_report([make_finding()], output_format="html", console=make_console(), url="https://x.com", bands=BANDS)
        assert result is not None
        assert "<!doctype html>" in result.lower()

    def test_unknown_format_raises(self) -> None:
        with pytest.raises(ValueError, match=r"unknown output format: 'xml'; known formats: console, csv, json, html"):
            render_report([], output_format="xml", console=make_console(), url="https://x.com", bands=BANDS)

    def test_output_formats_tuple(self) -> None:
        assert OUTPUT_FORMATS == ("console", "csv", "json", "html")

    def test_libraries_reach_every_renderer(self) -> None:
        libs = [make_library()]
        console = make_console()
        render_report([], output_format="console", console=console, url="https://x.com", libraries=libs, bands=BANDS)
        assert "JavaScript Libraries (1)" in console.export_text()
        for fmt in ("csv", "json", "html"):
            result = render_report([], output_format=fmt, console=console, url="https://x.com", libraries=libs, bands=BANDS)
            assert result is not None
            assert "jquery" in result


class TestErrorPaths:
    """Renderer error/null paths: absent product/percentile/score fields and
    an unparseable reference URL."""

    def test_cvss_severity_bands(self) -> None:
        # The score -> band mapping under the HTML CVSS cell.
        assert _cvss_severity(9.0) == "critical"
        assert _cvss_severity(8.99) == "high"
        assert _cvss_severity(7.0) == "high"
        assert _cvss_severity(6.99) == "medium"
        assert _cvss_severity(4.0) == "medium"
        assert _cvss_severity(3.99) == "low"
        # A score below every floor (a malformed feed value) falls through
        # to the lowest band rather than vanishing or crashing the cell.
        assert _cvss_severity(-0.5) == "low"

    def test_reference_label_invalid_url_returns_identifier(self) -> None:
        # urlsplit raises ValueError on an unmatched bracket; the label
        # falls back to the identifier (the last path segment).
        url = "http://[2001:db8::1"
        assert _reference_label(url) == url.rsplit("/", 1)[-1]

    def test_summary_line_omits_product_when_absent(self) -> None:
        cve = make_cve(product="")
        console = Console(record=True, file=None, width=400)
        render_console([make_finding(finding_type="cve_match", cve=cve)], console, bands=BANDS)
        text = console.export_text()
        assert "feed=nvd+github-advisory" in text
        assert "product=" not in text

    def test_summary_line_epss_without_percentile(self) -> None:
        cve = make_cve(epss_percentile=None)
        console = Console(record=True, file=None, width=400)
        render_console([make_finding(finding_type="cve_match", cve=cve)], console, bands=BANDS)
        text = console.export_text()
        assert "EPSS 0.68%" in text
        assert "percentile" not in text

    def test_html_cells_null_cvss_and_epss_score(self) -> None:
        cve = make_cve(cvss_score=None, epss_score=None)
        html = render_html([make_finding(finding_type="cve_match", cve=cve)], "https://example.com", bands=BANDS)
        assert 'data-sort="9.8"' not in html  # the common fixture's score must not leak back in
        assert ">9.8</td>" not in html
        assert "0.68%" not in html  # absent epss likewise

    def test_html_cells_no_percentile_and_no_product(self) -> None:
        cve = make_cve(product="", epss_percentile=None)
        html = render_html([make_finding(finding_type="cve_match", cve=cve)], "https://example.com", bands=BANDS)
        assert "Apache HTTP Server" not in html  # product omitted
        assert "0.68% (47.8%)" not in html  # percentile omitted
        assert "0.68%" in html  # bare EPSS still renders


class TestValuePreviewEdge:
    """The console renderer omits the value line for empty previews (the only
    skipped optional line)."""

    def test_no_value_preview_omits_value_line(self) -> None:
        console = Console(record=True, file=None, width=400)
        render_console([make_finding(value_preview="")], console, bands=BANDS)
        text = console.export_text()
        assert "value:" not in text
        assert "risk:" in text


class TestRenderSummary:
    """The plain-text executive summary: a paste-ready stakeholder brief.

    Pinned contracts: the verdict wording and the counts vocabulary it
    shares with the console's closing line, the per-class severity matrix
    geometry, the placeholder lift-out, the five-finding cap in
    severity-dominant order, the EPSS highlight, coverage notes, the
    posture count, per-class actions, the report pointer, the 78-column
    wrap — and above all that value previews never appear.
    """

    TS = datetime(2026, 5, 14, 9, 15, 32, tzinfo=UTC)

    #: The counts matrix column widths — ``max(len(label) + 2, 4)`` per
    #: column, mirroring the renderer's layout for
    #: (Secrets, Components, Browser, Access, Other, Total).
    _WIDTHS = (9, 12, 9, 8, 7, 7)

    @classmethod
    def _render(cls, findings: Sequence[Finding | PostureFinding], **overrides: Any) -> str:
        kwargs: dict[str, Any] = {
            "url": "https://example.com",
            "timestamp": cls.TS,
            "report_path": Path("/out/2026-05-14-09-15-32-scan-report.csv"),
            "bands": BANDS,
        }
        kwargs.update(overrides)
        return render_summary(findings, **kwargs)

    @classmethod
    def _cell(cls, line: str, col: int) -> str:
        """One counts-matrix cell, located by the pinned column geometry."""
        start = 10 + sum(cls._WIDTHS[:col])
        return line[start : start + cls._WIDTHS[col]].strip()

    def test_header_shows_target_and_utc_scan_time(self) -> None:
        lines = self._render([]).splitlines()
        assert lines[0] == "WESS EXECUTIVE SUMMARY"
        assert lines[1] == "Target: https://example.com"
        assert "Scan:   2026-05-14 09:15 UTC" in self._render([])

    def test_scan_time_normalizes_to_utc(self) -> None:
        tz = timezone(timedelta(hours=5))
        summary = self._render([], timestamp=datetime(2026, 5, 14, 14, 15, 32, tzinfo=tz))
        assert "Scan:   2026-05-14 09:15 UTC" in summary

    def test_verdict_counts_and_share_the_console_vocabulary(self) -> None:
        summary = self._render([make_finding(severity="critical"), make_finding(severity="high")])
        assert "VERDICT: 2 finding(s) — 1 critical, 1 high" in summary

    def test_posture_findings_do_not_count_toward_the_verdict(self) -> None:
        summary = self._render([make_finding(), make_posture_finding(), make_posture_finding()])
        assert "VERDICT: 1 finding(s)" in summary
        assert "POSTURE: 2 informational observation(s)" in summary

    def test_counts_matrix_cells_and_totals(self) -> None:
        findings = [
            make_finding(finding_type="secret_value", severity="critical"),
            make_finding(finding_type="cve_match", severity="high"),
            make_finding(finding_type="cookie_flags", severity="low"),
            make_finding(finding_type="secret_value", severity="low"),
        ]
        lines = self._render(findings).splitlines()
        ci = lines.index("COUNTS")
        header = lines[ci + 1]
        assert header.lstrip().endswith("Total")
        for column in ("Secrets", "Components", "Browser", "Access", "Other"):
            assert column in header
        crit = next(ln for ln in lines if ln.startswith("critical"))
        low = next(ln for ln in lines if ln.startswith("low"))
        total = next(ln for ln in lines if ln.startswith("Total"))
        assert self._cell(crit, 0) == "1"
        assert self._cell(crit, 1) == "0"
        assert self._cell(crit, 5) == "1"
        assert self._cell(low, 0) == "1"
        assert self._cell(low, 2) == "1"
        assert self._cell(low, 5) == "2"
        assert self._cell(total, 0) == "2"
        assert self._cell(total, 4) == "0"
        assert self._cell(total, 5) == "4"

    def test_unknown_finding_type_lands_in_other_with_its_own_action(self) -> None:
        summary = self._render([make_finding(finding_type="brand_new_type", severity="medium")])
        total = next(ln for ln in summary.splitlines() if ln.startswith("Total"))
        assert self._cell(total, 4) == "1"
        assert "Review the findings the summary could not classify" in summary

    def test_idor_reference_lands_in_access_with_its_own_action(self) -> None:
        summary = self._render([make_finding(finding_type="idor_reference", severity="medium")])
        total = next(ln for ln in summary.splitlines() if ln.startswith("Total"))
        assert self._cell(total, 3) == "1"
        assert "Review object-level authorization" in summary

    def test_header_secret_lands_in_secrets_with_the_rotate_action(self) -> None:
        summary = self._render([make_finding(finding_type="header_secret", severity="high")])
        total = next(ln for ln in summary.splitlines() if ln.startswith("Total"))
        assert self._cell(total, 0) == "1"
        assert "Rotate or revoke the exposed credentials" in summary

    def test_body_secret_lands_in_secrets_with_the_rotate_action(self) -> None:
        summary = self._render([make_finding(finding_type="body_secret", severity="high")])
        total = next(ln for ln in summary.splitlines() if ln.startswith("Total"))
        assert self._cell(total, 0) == "1"
        assert "Rotate or revoke the exposed credentials" in summary

    def test_placeholder_findings_are_footnoted_not_counted(self) -> None:
        summary = self._render(
            [
                make_finding(finding_type="secret_value", severity="high"),
                make_finding(finding_type="secret_placeholder", severity="medium"),
            ]
        )
        assert "VERDICT: 1 finding(s) — 1 high" in summary
        assert "1 placeholder/example value(s) detected and excluded" in summary
        total = next(ln for ln in summary.splitlines() if ln.startswith("Total"))
        # The grand total counts the real finding only.
        assert self._cell(total, 5) == "1"
        # The footnote is a postscript: it comes last, under the pointer.
        assert summary.index("Note: 1 placeholder") > summary.index("Full report:")

    def test_top_findings_capped_and_ordered_by_severity_then_confidence(self) -> None:
        findings = [
            make_finding(severity="high", confidence=0.5, location="loc.a"),
            make_finding(severity="high", confidence=0.95, location="loc.b"),
            make_finding(severity="critical", location="loc.c"),
            make_finding(severity="medium", location="loc.d"),
            make_finding(severity="medium", confidence=0.6, location="loc.e"),
            make_finding(severity="low", location="loc.f"),
            make_finding(severity="low", confidence=0.55, location="loc.g"),
        ]
        summary = self._render(findings)
        assert "TOP FINDINGS (showing 5 of 7)" in summary
        numbered = [ln for ln in summary.splitlines() if re.match(r"^\d+\. \[", ln)]
        assert len(numbered) == 5
        # Severity-dominant order, confidence as the tie-break; the two
        # low-severity findings fall off the cap.
        assert [ln.split(" at ")[1] for ln in numbered] == ["loc.c", "loc.b", "loc.a", "loc.d", "loc.e"]

    def test_top_findings_heading_without_the_cap(self) -> None:
        summary = self._render([make_finding()])
        assert "\nTOP FINDINGS\n" in summary

    def test_value_previews_never_appear(self) -> None:
        summary = self._render([make_finding(value_preview="AKIAIOSFODNN7EXAMPLE")])
        assert "AKIAIOSFODNN7EXAMPLE" not in summary
        # The matched pattern stays out too — but the finding is still
        # named: where it lives and what kind it is.
        assert r"AKIA[A-Z0-9]{16}" not in summary
        assert "window.apiKey" in summary
        assert "Matched pattern: AWS Access Key" in summary

    def test_third_party_findings_are_marked(self) -> None:
        summary = self._render([make_finding(location="cdn.example.com/lib.js", third_party=True)])
        assert "(third-party domain)" in summary

    def test_epss_highlight_with_fixed_version(self) -> None:
        summary = self._render([make_finding(finding_type="cve_match", cve=make_cve())])
        assert "EXPLOITABILITY: highest EPSS 0.68% — CVE-2024-0099 (fixed in 2.4.50)" in summary

    def test_epss_highlight_omits_the_fixed_version_when_unknown(self) -> None:
        summary = self._render([make_finding(finding_type="cve_match", cve=make_cve(fixed_version=None))])
        assert "EXPLOITABILITY: highest EPSS 0.68% — CVE-2024-0099\n" in summary
        assert "(fixed in" not in summary

    def test_epss_highlight_picks_the_highest_score(self) -> None:
        summary = self._render(
            [
                make_finding(finding_type="cve_match", cve=make_cve(epss_score=0.001)),
                make_finding(finding_type="cve_match", cve=make_cve(cve_id="CVE-2024-7777", epss_score=0.91)),
            ]
        )
        assert "91.00% — CVE-2024-7777" in summary
        assert "CVE-2024-0099" not in summary

    def test_epss_line_absent_without_cve_data(self) -> None:
        summary = self._render([make_finding()])
        assert "EXPLOITABILITY" not in summary

    def test_coverage_notes_render_as_a_bulleted_section(self) -> None:
        note = "CVE lookups were skipped: the local cache is empty or missing."
        summary = self._render([], notes=[note])
        assert "COVERAGE NOTES" in summary
        assert f"- {note}" in summary

    def test_actions_follow_the_classes_present(self) -> None:
        summary = self._render([make_finding(finding_type="secret_value")])
        assert "ACTIONS" in summary
        assert "1. Rotate or revoke the exposed credentials" in summary
        assert "Patch or upgrade" not in summary
        assert "browser storage" not in summary

    def test_actions_are_renumbered_across_classes(self) -> None:
        summary = self._render(
            [
                make_finding(finding_type="cve_match"),
                make_finding(finding_type="secret_key"),
            ]
        )
        lines = summary.splitlines()
        ai = lines.index("ACTIONS")
        actions = [ln for ln in lines[ai:] if re.match(r"^\d+\. ", ln)]
        assert len(actions) == 2
        # Secrets leads the class order, so its hint is action 1.
        assert actions[0].startswith("1. Rotate or revoke")
        assert actions[1].startswith("2. Patch or upgrade")

    def test_components_action_names_both_halves_when_mixed_ownership(self) -> None:
        summary = self._render(
            [
                make_finding(finding_type="cve_match"),  # first-party
                make_finding(finding_type="vuln_header", third_party=True),
            ]
        )
        normalized = " ".join(summary.split())
        assert "Patch or upgrade the components you control." in normalized
        assert "the patch is the vendor's to ship" not in normalized

    def test_components_action_hands_the_fix_to_the_vendor_when_all_third_party(self) -> None:
        summary = self._render(
            [
                make_finding(finding_type="cve_match", severity="high", third_party=True),
                make_finding(finding_type="vuln_header", third_party=True),
            ]
        )
        normalized = " ".join(summary.split())
        assert "The affected components are loaded from other domains" in normalized
        assert "the patch is the vendor's to ship" in normalized
        assert "components you control" not in normalized

    def test_other_classes_keep_ownership_neutral_hints(self) -> None:
        # A third-party secret does not change its class's hint: rotating
        # your credential is the action wherever it was seen.
        summary = self._render([make_finding(finding_type="secret_value", third_party=True)])
        assert "Rotate or revoke the exposed credentials" in summary
        assert "vendor's to ship" not in summary

    def test_pointer_line_points_at_the_report_file(self) -> None:
        summary = self._render([])
        assert summary.rstrip().endswith("Full report: /out/2026-05-14-09-15-32-scan-report.csv")

    def test_console_run_points_at_the_console_output(self) -> None:
        summary = self._render([], report_path=None)
        assert summary.rstrip().endswith("Full report: console output (no report file for this scan)")

    def test_clean_scan_shape(self) -> None:
        summary = self._render([make_posture_finding()])
        assert "VERDICT: no findings" in summary
        # The caveat wraps at 78 columns: match on whitespace-normalized text.
        assert "A clean summary is not a clean bill of health" in " ".join(summary.split())
        assert "COUNTS" not in summary
        assert "TOP FINDINGS" not in summary
        assert "ACTIONS" not in summary
        assert "EXPLOITABILITY" not in summary

    def test_every_line_fits_the_seventy_eight_column_wrap(self) -> None:
        findings = [
            make_finding(
                severity="critical",
                location="https://target.example.com/very/long/path/to/a/deeply/nested/resource.html",
                detail="Matched pattern: a very long secret pattern description that has to wrap across lines",
                value_preview="SUPERSECRETVWXYZ123456",
                third_party=True,
            ),
            make_finding(finding_type="cve_match", severity="high", cve=make_cve()),
            make_finding(finding_type="cookie_flags", severity="medium", location="document.cookie"),
            make_finding(finding_type="secret_placeholder", severity="low"),
        ]
        summary = self._render(
            findings,
            url="https://an-extremely-long-target-hostname.example.internal.corp/app",
            report_path=Path("/some/very/long/output/directory/2026-05-14-09-15-32-scan-report.html"),
            notes=[
                "CVE lookups were skipped: the local cache is empty or missing, so component vulnerabilities were not assessed."
            ],
        )
        long_lines = [ln for ln in summary.splitlines() if len(ln) > 80]
        assert long_lines == []
        assert summary.endswith("\n")
