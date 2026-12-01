"""Unit tests for the output-format renderers (core/report.py)."""

from __future__ import annotations

import csv
import io
import json
import re

from rich.console import Console

from wess.core.report import OUTPUT_FORMATS, render_console, render_csv, render_html, render_json, render_report
from wess.core.scanner.secret import Finding


def make_finding(
    finding_type: str = "secret_value",
    severity: str = "high",
    confidence: float = 0.9,
    location: str = "window.apiKey",
    detail: str = "Value matches known secret format",
    value_preview: str = "AKIAIOSFODNN7EXAMPLE",
    matched_pattern: str = "AKIA[A-Z0-9]{16}",
    source: str = "js_walk",
    risk: str = "A live secret value was exposed in the page's JS object graph.",
    references: tuple[str, ...] = (),
) -> Finding:
    return Finding(
        finding_type=finding_type,
        severity=severity,
        confidence=confidence,
        location=location,
        detail=detail,
        value_preview=value_preview,
        matched_pattern=matched_pattern,
        source=source,
        risk=risk,
        references=references,
    )


def make_console() -> Console:
    return Console(record=True, file=None)


class TestRenderConsole:
    def test_prints_findings(self) -> None:
        console = make_console()
        render_console([make_finding()], console)
        text = console.export_text()
        assert "1 finding(s)" in text
        assert "HIGH" in text
        assert "secret_value" in text
        assert "window.apiKey" in text
        assert "AKIAIOSFODNN7EXAMPLE" in text
        assert "risk:" in text
        assert "A live secret value was exposed" in text

    def test_empty_findings(self) -> None:
        console = make_console()
        render_console([], console)
        assert "No secrets detected" in console.export_text()

    def test_severity_colors(self) -> None:
        console = make_console()
        render_console([make_finding(severity="critical")], console)
        assert "CRITICAL" in console.export_text()

    def test_references_printed(self) -> None:
        console = make_console()
        f = make_finding(references=("https://nvd.nist.gov/vuln/detail/CVE-2024-0001",))
        render_console([f], console)
        text = console.export_text()
        assert "refs:" in text
        assert "https://nvd.nist.gov/vuln/detail/CVE-2024-0001" in text

    def test_no_refs_line_without_references(self) -> None:
        console = make_console()
        render_console([make_finding()], console)
        assert "refs:" not in console.export_text()


class TestRenderCsv:
    def test_header_and_row(self) -> None:
        text = render_csv([make_finding()])
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
        assert len(rows) == 1
        assert rows[0]["finding_type"] == "secret_value"
        assert rows[0]["severity"] == "high"
        assert rows[0]["confidence"] == "0.9"
        assert rows[0]["location"] == "window.apiKey"
        assert rows[0]["value_preview"] == "AKIAIOSFODNN7EXAMPLE"
        assert rows[0]["risk"] == "A live secret value was exposed in the page's JS object graph."

    def test_multiple_findings(self) -> None:
        text = render_csv([make_finding(), make_finding(finding_type="secret_key", severity="medium")])
        rows = list(csv.DictReader(io.StringIO(text)))
        assert len(rows) == 2
        assert rows[1]["finding_type"] == "secret_key"

    def test_empty(self) -> None:
        text = render_csv([])
        reader = csv.DictReader(io.StringIO(text))
        assert list(reader) == []

    def test_special_characters_escaped(self) -> None:
        f = make_finding(detail='He said "hello", ok?')
        text = render_csv([f])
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
        rows = list(csv.DictReader(io.StringIO(render_csv([f]))))
        assert rows[0]["references"] == (
            "https://nvd.nist.gov/vuln/detail/CVE-2024-0001; https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
        )

    def test_references_empty_when_absent(self) -> None:
        rows = list(csv.DictReader(io.StringIO(render_csv([make_finding()]))))
        assert rows[0]["references"] == ""

    def test_matched_pattern_excluded(self) -> None:
        text = render_csv([make_finding()])
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
        assert "matched_pattern" not in rows[0]

    def test_source_excluded(self) -> None:
        text = render_csv([make_finding()])
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
        assert "source" not in rows[0]


class TestRenderJson:
    def test_structure(self) -> None:
        data = json.loads(render_json([make_finding()]))
        assert isinstance(data, list)
        assert len(data) == 1
        assert data[0]["finding_type"] == "secret_value"
        assert data[0]["severity"] == "high"
        assert data[0]["confidence"] == 0.9
        assert data[0]["location"] == "window.apiKey"
        assert data[0]["risk"] == "A live secret value was exposed in the page's JS object graph."

    def test_empty(self) -> None:
        assert json.loads(render_json([])) == []

    def test_all_fields_present(self) -> None:
        data = json.loads(render_json([make_finding()]))
        expected_keys = {
            "finding_type",
            "severity",
            "confidence",
            "location",
            "detail",
            "value_preview",
            "risk",
            "references",
        }
        assert set(data[0].keys()) == expected_keys

    def test_references_array(self) -> None:
        f = make_finding(references=("https://nvd.nist.gov/vuln/detail/CVE-2024-0001",))
        data = json.loads(render_json([f]))
        assert data[0]["references"] == ["https://nvd.nist.gov/vuln/detail/CVE-2024-0001"]

    def test_references_empty_array_when_absent(self) -> None:
        data = json.loads(render_json([make_finding()]))
        assert data[0]["references"] == []

    def test_matched_pattern_excluded(self) -> None:
        data = json.loads(render_json([make_finding()]))
        assert "matched_pattern" not in data[0]

    def test_source_excluded(self) -> None:
        data = json.loads(render_json([make_finding()]))
        assert "source" not in data[0]


class TestRenderHtml:
    def test_contains_table_with_findings(self) -> None:
        html = render_html([make_finding()], "https://example.com")
        assert "<table>" in html
        assert "HIGH" in html
        assert "secret_value" in html
        assert "window.apiKey" in html
        assert "AKIAIOSFODNN7EXAMPLE" in html
        assert "https://example.com" in html
        assert "<th>Risk</th>" in html
        assert "A live secret value was exposed" in html

    def test_sort_and_search_controls_present(self) -> None:
        html = render_html([make_finding()], "https://example.com")
        assert 'id="wess-search"' in html
        assert 'id="wess-status"' in html
        assert "<script>" in html

    def test_script_is_inline_only(self) -> None:
        html = render_html([make_finding()], "https://example.com")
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
        )
        # Each severity cell advertises the rank JS sorts on, so an ascending
        # severity sort ranks like sort_findings (critical first), not A-Z.
        assert re.findall(r'<td data-sort="(\d+)"', html) == ["4", "0"]

    def test_empty_findings(self) -> None:
        html = render_html([], "https://example.com")
        assert "No secrets detected" in html
        assert "<table>" not in html
        assert 'id="wess-search"' not in html
        assert "<script>" not in html

    def test_html_escaping(self) -> None:
        f = make_finding(location="<script>alert(1)</script>")
        html = render_html([f], "https://example.com")
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;" in html

    def test_self_contained(self) -> None:
        html = render_html([make_finding()], "https://example.com")
        assert html.startswith("<!DOCTYPE html>")
        assert "</html>" in html
        # No external resources
        assert 'src="http' not in html
        assert 'href="http' not in html.replace('href="https://example.com"', "")

    def test_severity_colors_present(self) -> None:
        html = render_html([make_finding(severity="critical")], "https://example.com")
        assert "#dc2626" in html  # critical red

    def test_pattern_column_excluded(self) -> None:
        html = render_html([make_finding()], "https://example.com")
        assert "<th>Pattern</th>" not in html
        assert "AKIA[A-Z0-9]{16}" not in html

    def test_source_column_excluded(self) -> None:
        html = render_html([make_finding()], "https://example.com")
        assert "<th>Source</th>" not in html

    def test_references_rendered_as_links(self) -> None:
        f = make_finding(
            references=(
                "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
                "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
            )
        )
        html = render_html([f], "https://example.com")
        assert "<th>References</th>" in html
        assert '<a href="https://nvd.nist.gov/vuln/detail/CVE-2024-0001">CVE-2024-0001</a>' in html
        assert '<a href="https://github.com/advisories/GHSA-aaaa-bbbb-cccc">GHSA-aaaa-bbbb-cccc</a>' in html

    def test_references_empty_placeholder(self) -> None:
        html = render_html([make_finding()], "https://example.com")
        assert "<th>References</th>" in html
        assert "<td>—</td></tr>" in html  # references cell placeholder, no links


class TestRenderReport:
    def test_console_returns_none(self) -> None:
        console = make_console()
        result = render_report([make_finding()], format="console", console=console, url="https://x.com")
        assert result is None
        assert "1 finding(s)" in console.export_text()

    def test_csv_returns_string(self) -> None:
        result = render_report([make_finding()], format="csv", console=make_console(), url="https://x.com")
        assert result is not None
        assert "finding_type" in result

    def test_json_returns_string(self) -> None:
        result = render_report([make_finding()], format="json", console=make_console(), url="https://x.com")
        assert result is not None
        json.loads(result)

    def test_html_returns_string(self) -> None:
        result = render_report([make_finding()], format="html", console=make_console(), url="https://x.com")
        assert result is not None
        assert "<!DOCTYPE html>" in result

    def test_unknown_format_raises(self) -> None:
        import pytest

        with pytest.raises(ValueError, match="unknown output format"):
            render_report([], format="xml", console=make_console(), url="https://x.com")

    def test_output_formats_tuple(self) -> None:
        assert OUTPUT_FORMATS == ("console", "csv", "json", "html")


class TestSeveritySummary:
    def test_empty(self) -> None:
        from wess.core.orchestrator import _severity_summary

        assert _severity_summary([]) == "no findings"

    def test_single_severity(self) -> None:
        from wess.core.orchestrator import _severity_summary

        findings = [make_finding(severity="high"), make_finding(severity="high")]
        assert _severity_summary(findings) == "2 high"

    def test_multiple_severities_ordered(self) -> None:
        from wess.core.orchestrator import _severity_summary

        findings = [
            make_finding(severity="low"),
            make_finding(severity="critical"),
            make_finding(severity="high"),
            make_finding(severity="critical"),
        ]
        assert _severity_summary(findings) == "2 critical, 1 high, 1 low"

    def test_all_severities(self) -> None:
        from wess.core.orchestrator import _severity_summary

        findings = [
            make_finding(severity="critical"),
            make_finding(severity="high"),
            make_finding(severity="medium"),
            make_finding(severity="low"),
            make_finding(severity="info"),
        ]
        assert _severity_summary(findings) == "1 critical, 1 high, 1 medium, 1 low, 1 info"
