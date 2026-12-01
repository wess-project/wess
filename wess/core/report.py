"""Output format renderers for scan results.

Supported formats: console (default), csv, json, html.
Each renderer takes the scan metadata and findings list and returns a
string.  The orchestrator selects the renderer via ``render_report``.
"""

from __future__ import annotations

import csv
import html as _html
import io
import json
from dataclasses import asdict

from rich.console import Console

from wess.core.scanner.secret import Finding

#: Output format identifiers accepted by ``--output-format``.
OUTPUT_FORMATS = ("console", "csv", "json", "html")

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _severity_color(severity: str) -> str:
    return {"critical": "red", "high": "red", "medium": "yellow", "low": "cyan", "info": "white"}.get(severity, "white")


def _severity_css(severity: str) -> str:
    return {"critical": "#dc2626", "high": "#ea580c", "medium": "#ca8a04", "low": "#0891b2", "info": "#6b7280"}.get(
        severity, "#374151"
    )


# ---------------------------------------------------------------------------
# Console (default)
# ---------------------------------------------------------------------------


def render_console(findings: list[Finding], console: Console) -> None:
    """Print findings to a Rich console (current default behaviour)."""
    if findings:
        console.print(f"\n[bold yellow]{len(findings)} finding(s)[/bold yellow]")
        for f in findings:
            sev_color = _severity_color(f.severity)
            console.print(
                f"  [{sev_color}]{f.severity.upper():<8}[/{sev_color}] "
                f"[{sev_color}]{f.finding_type}[/{sev_color}] "
                f"at [cyan]{f.location}[/cyan] "
                f"(confidence {f.confidence:.1f})"
            )
            console.print(f"      {f.detail}")
            if f.value_preview:
                console.print(f"      value: [dim]{f.value_preview}[/dim]")
            console.print(f"      risk: [dim]{f.risk}[/dim]")
            if f.references:
                console.print(f"      refs: {'  '.join(f.references)}")
    else:
        console.print("\n  [green]✓[/green] No secrets detected in JS object graph")


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------

_CSV_FIELDS = (
    "finding_type",
    "severity",
    "confidence",
    "location",
    "detail",
    "value_preview",
    "risk",
    "references",
)


def render_csv(findings: list[Finding]) -> str:
    """Render findings as a CSV string (header + one row per finding, excludes matched_pattern).

    ``references`` is a ``; ``-joined list of source URLs (empty when the
    finding has none).
    """
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for f in findings:
        row = {k: v for k, v in asdict(f).items() if k in _CSV_FIELDS}
        row["references"] = "; ".join(f.references)
        writer.writerow(row)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def render_json(findings: list[Finding]) -> str:
    """Render findings as pretty-printed JSON (excludes matched_pattern, source)."""
    _EXCLUDED = {"matched_pattern", "source"}
    data = [{k: v for k, v in asdict(f).items() if k not in _EXCLUDED} for f in findings]
    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# HTML (self-contained, no JavaScript)
# ---------------------------------------------------------------------------

_HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Wess Scan Report — {url}</title>
<style>
body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 960px; color: #1f2937; }}
h1 {{ font-size: 1.4rem; }}
.meta {{ color: #6b7280; font-size: 0.9rem; margin-bottom: 1.5rem; }}
table {{ border-collapse: collapse; width: 100%; font-size: 0.9rem; }}
th, td {{ border: 1px solid #d1d5db; padding: 0.5rem 0.75rem; text-align: left; vertical-align: top; }}
th {{ background: #f3f4f6; }}
tr:nth-child(even) {{ background: #f9fafb; }}
.empty {{ color: #16a34a; font-weight: 600; }}
</style>
</head>
<body>
<h1>Wess Scan Report</h1>
<p class="meta">Target: <a href="{url}">{url}</a> &mdash; {count} finding(s)</p>
{table}
</body>
</html>
"""


def _references_html(references: tuple[str, ...]) -> str:
    """Render source URLs as clickable links labelled by their identifier (CVE-…, GHSA-…)."""
    if not references:
        return "—"
    esc = _html.escape
    return "<br>".join(f'<a href="{esc(u)}">{esc(u.rsplit("/", 1)[-1])}</a>' for u in references)


def render_html(findings: list[Finding], url: str) -> str:
    """Render findings as a self-contained HTML document (no JavaScript)."""
    if findings:
        rows = []
        for f in findings:
            esc = _html.escape
            rows.append(
                "<tr>"
                f'<td style="color:{_severity_css(f.severity)};font-weight:600">{esc(f.severity.upper())}</td>'
                f"<td>{esc(f.finding_type)}</td>"
                f"<td>{f.confidence:.1f}</td>"
                f"<td>{esc(f.location)}</td>"
                f"<td>{esc(f.detail)}</td>"
                f"<td>{esc(f.value_preview) if f.value_preview else '—'}</td>"
                f"<td>{esc(f.risk)}</td>"
                f"<td>{_references_html(f.references)}</td>"
                "</tr>"
            )
        table = (
            "<table>\n<thead><tr>"
            "<th>Severity</th><th>Type</th><th>Confidence</th><th>Location</th>"
            "<th>Detail</th><th>Value</th><th>Risk</th><th>References</th>"
            "</tr></thead>\n<tbody>\n" + "\n".join(rows) + "\n</tbody>\n</table>"
        )
    else:
        table = '<p class="empty">No secrets detected in JS object graph.</p>'

    return _HTML_TEMPLATE.format(url=_html.escape(url), count=len(findings), table=table)


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


def render_report(
    findings: list[Finding],
    *,
    format: str,
    console: Console,
    url: str,
) -> str | None:
    """Render findings in the requested format.

    ``console`` prints to the Rich console and returns ``None``.
    All other formats return the rendered string for the caller to write.
    """
    if format == "console":
        render_console(findings, console)
        return None
    if format == "csv":
        return render_csv(findings)
    if format == "json":
        return render_json(findings)
    if format == "html":
        return render_html(findings, url)
    raise ValueError(f"unknown output format: {format!r}")


__all__ = ["OUTPUT_FORMATS", "render_console", "render_csv", "render_html", "render_json", "render_report"]
