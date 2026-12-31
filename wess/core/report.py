"""Output format renderers for scan results.

Supported formats: console (default), csv, json, html.
Each renderer takes the scan metadata and findings list and returns a
string.  The orchestrator selects the renderer via ``render_report``.

``cve_match`` findings carry a :class:`wess.core.cve.CveDetail` with the
structured CVE cache fields (affected version range, CVSS score + vector,
CWE, EPSS score + percentile, fixed version, published date, feed
provenance, package identifiers); all four formats surface them.

The JS library inventory (:class:`~wess.core.scanner.libraries.Library`)
is reported alongside the findings as a separate ``libraries`` set in
every format — an inventory, not a finding set.

Every format shows each finding's confidence as a band label from the
engine's ``confidence_bands`` table — the CSV and JSON renderers report
the label in place of the numeric score; ranking and ``--min-confidence``
still compare scores.

The executive summary (:func:`render_summary`) is the plain-text brief
written beside every report on every scan, whatever the selected format:
a paste-ready stakeholder email body — verdict, per-class severity counts,
top findings, exploitability, coverage notes, actions — that never
carries value previews.
"""

from __future__ import annotations

import csv
import html as _html
import io
import json
import textwrap
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

from rich.console import Console

from wess.config.vocabulary import OUTPUT_FORMATS
from wess.core.cve import CveDetail
from wess.core.findings import Finding, severity_rank, sort_findings
from wess.core.report_assets import SCRIPT, STYLE, TEMPLATE
from wess.core.scanner.libraries import Library
from wess.core.scanner.posture import PostureFinding


class _SeverityBand(NamedTuple):
    """One rung of the report's severity ladder: display colors and CVSS floor."""

    name: str
    color: str  # rich console color
    css: str  # inline CSS color for the HTML report
    floor: float | None  # CVSS score that bands this severity; None: never banded ("info")


#: The canonical severity ladder, highest first: the report's display colors
#: and the CVSS bands in one place.  ``info`` is assigned by feeds, never
#: banded from a score; scores below the ``medium`` floor are ``low``.
_SEVERITY_BANDS: tuple[_SeverityBand, ...] = (
    _SeverityBand("critical", "red", "#dc2626", 9.0),
    _SeverityBand("high", "red", "#ea580c", 7.0),
    _SeverityBand("medium", "yellow", "#ca8a04", 4.0),
    _SeverityBand("low", "cyan", "#0891b2", 0.0),
    _SeverityBand("info", "white", "#6b7280", None),
)

#: Display pair for a severity string outside the ladder.
_OFFLADDER_COLOR = "white"
_OFFLADDER_CSS = "#374151"


def _band(severity: str) -> _SeverityBand | None:
    return next((b for b in _SEVERITY_BANDS if b.name == severity), None)


def _severity_color(severity: str) -> str:
    band = _band(severity)
    return band.color if band is not None else _OFFLADDER_COLOR


def _severity_css(severity: str) -> str:
    band = _band(severity)
    return band.css if band is not None else _OFFLADDER_CSS


def _cvss_severity(score: float) -> str:
    """Canonical severity for a CVSS score (same bands the matcher uses when the feed label is missing)."""
    for band in _SEVERITY_BANDS:
        if band.floor is not None and score >= band.floor:
            return band.name
    return "low"


def _cve_summary_line(cve: CveDetail) -> str:
    """One-line structured CVE summary for the console report.

    Complements the finding detail (which carries the CVSS score, CWE,
    fixed version and EPSS score in prose) with the remaining cache
    fields: GHSA id, feed provenance, canonical product, affected range,
    CVSS vector, EPSS percentile and published date.
    """
    parts = [cve.cve_id]
    if cve.ghsa_id:
        parts.append(cve.ghsa_id)
    parts.append(f"feed={cve.source}")
    if cve.product:
        parts.append(f"product={cve.product}")
    rng = cve.affected_range()
    if rng:
        parts.append(f"affected {rng}")
    if cve.cvss_vector:
        parts.append(f"vector {cve.cvss_vector}")
    if cve.epss_score is not None:
        epss = f"EPSS {cve.epss_score:.2%}"
        if cve.epss_percentile is not None:
            epss += f" ({cve.epss_percentile:.0%} percentile)"
        parts.append(epss)
    if cve.published_date:
        parts.append(f"published {cve.published_date}")
    return "  ·  ".join(parts)


def _split_posture(findings: Sequence[Finding | PostureFinding]) -> tuple[list[Finding], list[PostureFinding]]:
    """Partition findings into ``(regular, posture)``.

    Posture observations (:class:`PostureFinding`) are deterministic API
    state rather than vulnerabilities or exposed secrets, so every report
    renderer presents them as a separate "Posture Findings" set instead of
    mixing them into the regular findings.
    """
    posture = [f for f in findings if isinstance(f, PostureFinding)]
    rest = [f for f in findings if not isinstance(f, PostureFinding)]
    return rest, posture


#: The demoted placeholder finding type: not actionable, so every tallying
#: surface — the console's count header, the orchestrator's closing severity
#: line, the executive summary's verdict and counts matrix — excludes it and
#: footnotes it with :func:`_placeholder_note` instead.  Listing surfaces
#: (the console and HTML finding rows, the JSON/CSV exports) still show it.
_PLACEHOLDER_TYPE = "secret_placeholder"


def _split_placeholders(findings: Sequence[Finding]) -> tuple[list[Finding], list[Finding]]:
    """Partition *findings* into ``(counted, placeholders)``.

    One counting policy for every tallying surface: tallies count *counted*
    only; the placeholders stay listed everywhere and get the footnote.
    """
    placeholders = [f for f in findings if f.finding_type == _PLACEHOLDER_TYPE]
    counted = [f for f in findings if f.finding_type != _PLACEHOLDER_TYPE]
    return counted, placeholders


def _placeholder_note(count: int) -> str:
    """The one placeholder footnote.  The executive summary's postscript and
    the console's closing line share this exact wording, so the two surfaces
    cannot drift apart again."""
    return (
        f"Note: {count} placeholder/example value(s) detected and excluded from "
        "the counts above — demoted, not actionable (see the full report)."
    )


def _severity_summary(findings: list[Finding]) -> str:
    """Build a short per-severity count string, e.g. ``2 critical, 1 high``.

    Severities appear in ranking order (most severe first); an empty list
    reads ``no findings``.  The orchestrator's closing console line and the
    executive summary's verdict line share this one counts vocabulary — and
    both pass the placeholder-free subset (:func:`_split_placeholders`), so
    the two surfaces can never disagree.
    """
    if not findings:
        return "no findings"
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    parts = [f"{counts[s]} {s}" for s in sorted(counts, key=severity_rank)]
    return ", ".join(parts)


def confidence_label(confidence: float, bands: Mapping[str, float]) -> str:
    """The human-facing band label for *confidence* under the engine's *bands*.

    *bands* maps label -> floor.  A finding takes the highest band whose
    floor it reaches (inclusive); a score below every floor takes the
    lowest band.  Mapping order is irrelevant — the engine-config
    validator guarantees a non-empty mapping with unique floors within
    0.0-1.0.
    """
    ordered = sorted(bands.items(), key=lambda kv: kv[1], reverse=True)
    for label, floor in ordered:
        if confidence >= floor:
            return label
    return ordered[-1][0]


# ---------------------------------------------------------------------------
# Console output (default)
# ---------------------------------------------------------------------------


def _print_finding(f: Finding, console: Console, bands: Mapping[str, float]) -> None:
    """Print one finding's lines to the Rich console."""
    sev_color = _severity_color(f.severity)
    line = (
        f"  [{sev_color}]{f.severity.upper():<8}[/{sev_color}] "
        f"[{sev_color}]{f.finding_type}[/{sev_color}] "
        f"at [cyan]{f.location}[/cyan] "
        f"(confidence {confidence_label(f.confidence, bands)})"
    )
    if f.third_party:
        line += " [magenta](third-party domain)[/magenta]"
    console.print(line)
    console.print(f"      {f.detail}")
    if f.value_preview:
        console.print(f"      value: [dim]{f.value_preview}[/dim]")
    console.print(f"      risk: [dim]{f.risk}[/dim]")
    if f.cve:
        console.print(f"      cve: [dim]{_cve_summary_line(f.cve)}[/dim]")
    if f.references:
        console.print(f"      refs: {'  '.join(f.references)}")


def _print_posture_finding(f: PostureFinding, console: Console) -> None:
    """Print one posture observation's lines to the Rich console.

    Posture findings carry no severity, confidence, or risk text: the
    line is the finding type at its location, then the detail.
    """
    console.print(f"  {f.finding_type} at [cyan]{f.location}[/cyan]")
    console.print(f"      {f.detail}")


def render_console(
    findings: list[Finding | PostureFinding], console: Console, libraries: Sequence[Library] = (), *, bands: Mapping[str, float]
) -> None:
    """Print findings to a Rich console (current default behaviour).

    Posture findings are reported as a separate ``Posture Findings`` set
    below the regular findings, so security-posture observations never
    mix with vulnerabilities and exposed secrets.  The JS library
    inventory (``libraries``) is printed as a separate set below them.  The
    count header tallies the actionable findings only: demoted placeholder
    findings are still listed, and the header accounts for them in a
    parenthetical — the executive summary counts the same set.  A scan with
    no findings and no posture observations prints a clean-scan line
    (``No security findings detected``) instead.
    """
    rest, posture = _split_posture(findings)
    if rest:
        counted, placeholders = _split_placeholders(rest)
        header = f"[bold yellow]{len(counted)} finding(s)[/bold yellow]"
        if placeholders:
            header += f" [dim](+{len(placeholders)} placeholder/example value(s) — demoted, not counted)[/dim]"
        console.print(f"\n{header}")
        for f in rest:
            _print_finding(f, console, bands)
    if posture:
        console.print(f"\n[bold]Posture Findings[/bold] [dim]({len(posture)})[/dim]")
        for pf in posture:
            _print_posture_finding(pf, console)
    if libraries:
        console.print(f"\n[bold]JavaScript Libraries[/bold] [dim]({len(libraries)})[/dim]")
        for lib in libraries:
            console.print(f"  {lib.name} [bold]{lib.version}[/bold]  [dim]{lib.source_url}[/dim]")
    if not rest and not posture:
        console.print("\n  [green]✓[/green] No security findings detected")


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------

#: CVE cache columns (empty for findings without CVE provenance); mirrors
#: the nested ``cve`` object the JSON format emits.
_CVE_CSV_FIELDS = (
    "cve_id",
    "ghsa_id",
    "cve_source",
    "cve_product",
    "affected_range",
    "published_date",
    "cvss_score",
    "cvss_vector",
    "severity_label",
    "cwe_id",
    "cwe_name",
    "fixed_version",
    "epss_score",
    "epss_percentile",
    "vendor",
    "product_name",
    "ecosystem",
    "package_name",
    "cpe_uri",
    "cve_description",
)

_CSV_FIELDS = (
    "finding_type",
    "severity",
    "confidence",
    "location",
    "detail",
    "value_preview",
    "risk",
    "third_party",
    "references",
    *_CVE_CSV_FIELDS,
)


#: Slim CSV columns for posture findings: the PostureFinding model in full.
_POSTURE_CSV_FIELDS = ("finding_type", "location", "detail")

#: Slim CSV columns for the JS library inventory: the Library model in full.
_LIBRARY_CSV_FIELDS = ("name", "version", "source_url")


def _cve_csv_row(cve: CveDetail | None) -> dict[str, object]:
    """Flatten a :class:`CveDetail` into the CVE CSV columns (all empty when absent)."""
    if cve is None:
        return dict.fromkeys(_CVE_CSV_FIELDS, "")
    return {
        "cve_id": cve.cve_id,
        "ghsa_id": cve.ghsa_id or "",
        "cve_source": cve.source,
        "cve_product": cve.product,
        "affected_range": cve.affected_range(),
        "published_date": cve.published_date,
        "cvss_score": "" if cve.cvss_score is None else cve.cvss_score,
        "cvss_vector": cve.cvss_vector or "",
        "severity_label": cve.severity_label or "",
        "cwe_id": cve.cwe_id or "",
        "cwe_name": cve.cwe_name or "",
        "fixed_version": cve.fixed_version or "",
        "epss_score": "" if cve.epss_score is None else cve.epss_score,
        "epss_percentile": "" if cve.epss_percentile is None else cve.epss_percentile,
        "vendor": cve.vendor or "",
        "product_name": cve.product_name or "",
        "ecosystem": cve.ecosystem or "",
        "package_name": cve.package_name or "",
        "cpe_uri": cve.cpe_uri or "",
        "cve_description": cve.description,
    }


def render_csv(findings: list[Finding | PostureFinding], libraries: Sequence[Library] = (), *, bands: Mapping[str, float]) -> str:
    """Render findings as a CSV string (header + one row per finding, excludes matched_pattern).

    ``confidence`` is a band label (e.g. ``high``) from the engine's
    ``confidence_bands`` table — not the numeric score.

    ``references`` is a ``; ``-joined list of source URLs (empty when the
    finding has none).  ``third_party`` is ``true``/``false``.  ``cve_match``
    findings additionally carry one column per CVE cache field; those columns
    are empty for every other finding type.

    Posture findings are reported as a separate section with their own
    slim header (``finding_type,location,detail``): after a blank
    line and a ``Posture Findings`` label row.  The label row is omitted
    when there are no posture findings.  The JS library inventory is
    appended the same way — a ``JavaScript Libraries`` label row with a
    ``name,version,source_url`` header — when it is non-empty.
    """
    rest, posture = _split_posture(findings)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for f in rest:
        row: dict[str, object] = {k: v for k, v in asdict(f).items() if k in _CSV_FIELDS}
        row["references"] = "; ".join(f.references)
        row["third_party"] = "true" if f.third_party else "false"
        row["confidence"] = confidence_label(f.confidence, bands)
        row.update(_cve_csv_row(f.cve))
        writer.writerow(row)
    if posture:
        buf.write("\nPosture Findings\n")
        posture_writer = csv.DictWriter(buf, fieldnames=_POSTURE_CSV_FIELDS, lineterminator="\n")
        posture_writer.writeheader()
        for pf in posture:
            posture_writer.writerow(asdict(pf))
    if libraries:
        buf.write("\nJavaScript Libraries\n")
        library_writer = csv.DictWriter(buf, fieldnames=_LIBRARY_CSV_FIELDS, lineterminator="\n")
        library_writer.writeheader()
        for lib in libraries:
            library_writer.writerow(asdict(lib))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

#: Finding fields excluded from the JSON rendering (matcher-internal provenance).
_JSON_EXCLUDED_FIELDS = {"matched_pattern", "source"}


def render_json(
    findings: list[Finding | PostureFinding], libraries: Sequence[Library] = (), *, bands: Mapping[str, float]
) -> str:
    """Render findings as pretty-printed JSON (excludes matched_pattern, source).

    ``confidence`` is a band label (e.g. ``high``) from the engine's
    ``confidence_bands`` table — not the numeric score.

    The top level is an object with three arrays: ``findings`` (the regular
    findings), ``postureFindings`` (the posture observations, reported
    as a separate set so they never mix with vulnerabilities and exposed
    secrets), and ``libraries`` — the JS library inventory (``name``,
    ``version``, ``source_url`` per entry), reported as its own set; a
    library's CVE matches ride in ``findings`` as regular ``cve_match``
    objects.  Regular finding objects exclude ``matched_pattern`` and
    ``source``; every finding carries ``third_party`` (``true`` when its
    location points at a domain other than the scan target's); ``cve_match``
    findings carry a nested ``cve`` object with the full CVE cache detail
    (version bounds, CVSS score + vector, CWE, EPSS, fixed version, published
    date, feed provenance, package identifiers); other findings have
    ``"cve": null``.  Posture finding
    objects carry only ``finding_type``, ``location``, and ``detail``.
    """
    rest, posture = _split_posture(findings)

    def serialize(items: list[Finding] | list[PostureFinding]) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        for f in items:
            row = {k: v for k, v in asdict(f).items() if k not in _JSON_EXCLUDED_FIELDS}
            if isinstance(f, Finding):
                row["confidence"] = confidence_label(f.confidence, bands)
            rows.append(row)
        return rows

    data = {
        "findings": serialize(rest),
        "postureFindings": serialize(posture),
        "libraries": [asdict(lib) for lib in libraries],
    }
    return json.dumps(data, indent=2)


def _reference_label(url: str) -> str:
    """Link text for one reference URL: its identifier, prefixed by source feed.

    Known feed hosts carry a bracketed prefix — ``[NVD]`` for NVD detail
    pages, ``[OSV]`` for osv.dev pages, ``[GHSA]`` for GitHub Advisory
    pages (``github.com/advisories/…`` and a repository's
    ``security/advisories/…`` page).  Every other reference keeps its
    bare identifier (the URL's last path segment).
    """
    identifier = url.rsplit("/", 1)[-1]
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return identifier
    if host == "nvd.nist.gov" or host.endswith(".nvd.nist.gov"):
        prefix = "[NVD]"
    elif host == "osv.dev" or host.endswith(".osv.dev"):
        prefix = "[OSV]"
    elif host in ("github.com", "www.github.com") and (
        parts.path.startswith("/advisories/") or "/security/advisories/" in parts.path
    ):
        prefix = "[GHSA]"
    else:
        return identifier
    return f"{prefix} {identifier}"


def _references_html(references: tuple[str, ...]) -> str:
    """Render source URLs as clickable links labelled by their identifier, prefixed by source feed."""
    if not references:
        return "—"
    esc = _html.escape
    return "<br>".join(f'<a href="{esc(u)}">{esc(_reference_label(u))}</a>' for u in references)


def _cve_cell(cve: CveDetail | None, build: Callable[[CveDetail], str]) -> str:
    """One CVE-detail cell, or the em-dash placeholder when the finding carries no CVE provenance."""
    return build(cve) if cve is not None else "<td>—</td>"


def _cve_ident_cell(cve: CveDetail) -> str:
    esc = _html.escape
    ident = esc(cve.cve_id)
    if cve.ghsa_id:
        ident += f"<br>{esc(cve.ghsa_id)}"
    return f"<td>{ident}</td>"


def _cve_product_cell(cve: CveDetail) -> str:
    return f"<td>{_html.escape(cve.product) if cve.product else '—'}</td>"


def _cve_affected_cell(cve: CveDetail) -> str:
    rng = cve.affected_range()
    return f"<td>{_html.escape(rng) if rng else '—'}</td>"


def _cve_cvss_cell(cve: CveDetail) -> str:
    """CVSS cell: coloured by score band, numeric ``data-sort`` key so the table script orders it by value."""
    if cve.cvss_score is None:
        return "<td>—</td>"
    return (
        f'<td data-sort="{cve.cvss_score}" '
        f'style="color:{_severity_css(_cvss_severity(cve.cvss_score))};font-weight:600">'
        f"{cve.cvss_score:.1f}</td>"
    )


def _cve_epss_cell(cve: CveDetail) -> str:
    """EPSS cell: numeric ``data-sort`` key, percentile appended when present."""
    if cve.epss_score is None:
        return "<td>—</td>"
    epss_text = f"{cve.epss_score:.2%}"
    if cve.epss_percentile is not None:
        epss_text += f" ({cve.epss_percentile:.1%})"
    return f'<td data-sort="{cve.epss_score}">{epss_text}</td>'


def _cve_cwe_cell(cve: CveDetail) -> str:
    cwe = " ".join(part for part in (cve.cwe_id, cve.cwe_name) if part)
    return f"<td>{_html.escape(cwe) if cwe else '—'}</td>"


def _cve_fixed_cell(cve: CveDetail) -> str:
    return f"<td>{_html.escape(cve.fixed_version) if cve.fixed_version else '—'}</td>"


def _cve_published_cell(cve: CveDetail) -> str:
    return f"<td>{_html.escape(cve.published_date) if cve.published_date else '—'}</td>"


def _cve_column(builder: Callable[[CveDetail], str]) -> Callable[[Finding], str]:
    """Adapt a CVE-detail cell builder to the column-cell signature: the
    em-dash placeholder comes from :func:`_cve_cell` when the finding
    carries no CVE provenance.
    """

    def cell(f: Finding) -> str:
        return _cve_cell(f.cve, builder)

    return cell


class _Column(NamedTuple):
    """One findings-table column: *header* the ``<th>`` label, *cell* the
    ``<td>`` renderer for one finding.
    """

    header: str
    cell: Callable[[Finding], str]


def _cell_severity(f: Finding) -> str:
    return (
        f'<td data-sort="{severity_rank(f.severity)}" '
        f'style="color:{_severity_css(f.severity)};font-weight:600">{_html.escape(f.severity.upper())}</td>'
    )


def _cell_type(f: Finding) -> str:
    return f"<td>{_html.escape(f.finding_type)}</td>"


def _cell_third_party(f: Finding) -> str:
    return f'<td data-sort="{1 if f.third_party else 0}">{"yes" if f.third_party else "no"}</td>'


def _cell_location(f: Finding) -> str:
    return f'<td style="word-wrap: anywhere;">{_html.escape(f.location)}</td>'


def _cell_detail(f: Finding) -> str:
    return f"<td>{_html.escape(f.detail)}</td>"


def _cell_value(f: Finding) -> str:
    return f"<td>{_html.escape(f.value_preview) if f.value_preview else '—'}</td>"


def _cell_risk(f: Finding) -> str:
    return f"<td>{_html.escape(f.risk)}</td>"


def _cell_references(f: Finding) -> str:
    return f"<td>{_references_html(f.references)}</td>"


def _columns(bands: Mapping[str, float]) -> tuple[_Column, ...]:
    """The findings table's column spec for one render — *bands* feeds the
    confidence label.  One source for the header and every row, in column
    order, so adding a column touches one entry and the two cannot drift;
    ``report_script.js`` sorts by cell position over the rendered DOM, so
    this order is also the script's sort contract.
    """

    def confidence_cell(f: Finding) -> str:
        return f'<td data-sort="{f.confidence}">{_html.escape(confidence_label(f.confidence, bands))}</td>'

    return (
        _Column("Severity", _cell_severity),
        _Column("Type", _cell_type),
        _Column("Third-party", _cell_third_party),
        _Column("Confidence", confidence_cell),
        _Column("Location", _cell_location),
        _Column("Detail", _cell_detail),
        _Column("Value", _cell_value),
        _Column("Risk", _cell_risk),
        _Column("References", _cell_references),
        _Column("CVE", _cve_column(_cve_ident_cell)),
        _Column("Product", _cve_column(_cve_product_cell)),
        _Column("Affected", _cve_column(_cve_affected_cell)),
        _Column("CVSS", _cve_column(_cve_cvss_cell)),
        _Column("EPSS", _cve_column(_cve_epss_cell)),
        _Column("CWE", _cve_column(_cve_cwe_cell)),
        _Column("Fixed In", _cve_column(_cve_fixed_cell)),
        _Column("Published", _cve_column(_cve_published_cell)),
    )


def _table_html(findings: list[Finding], bands: Mapping[str, float]) -> str:
    """Render the regular findings table (header + rows) from the column
    spec (:func:`_columns`): header and rows derive from one source,
    including the sortable Third-party column, so they cannot drift apart.
    """
    columns = _columns(bands)
    header = "".join(f"<th>{_html.escape(col.header)}</th>" for col in columns)
    rows = ["<tr>" + "".join(col.cell(f) for col in columns) + "</tr>" for f in findings]
    return "<table>\n<thead><tr>" + header + "</tr></thead>\n<tbody>\n" + "\n".join(rows) + "\n</tbody>\n</table>"


def _posture_table_html(findings: list[PostureFinding]) -> str:
    """Render the posture findings table: the slim three-column variant.

    Not sortable or searchable — posture observations carry no severity or
    confidence to rank by, so the table is static markup.
    """
    esc = _html.escape
    rows = [
        f'<tr><td>{esc(f.finding_type)}</td><td style="word-wrap: anywhere;">{esc(f.location)}</td><td>{esc(f.detail)}</td></tr>'
        for f in findings
    ]
    return (
        "<table>\n<thead><tr><th>Type</th><th>Location</th><th>Detail</th></tr></thead>\n<tbody>\n"
        + "\n".join(rows)
        + "\n</tbody>\n</table>"
    )


def _libraries_table_html(libraries: Sequence[Library]) -> str:
    """Render the JS library inventory table: static Name/Version/Source rows."""
    esc = _html.escape
    rows = [
        "<tr>"
        f"<td>{esc(lib.name)}</td>"
        f"<td>{esc(lib.version)}</td>"
        f'<td style="word-wrap: anywhere;"><a href="{esc(lib.source_url)}">{esc(lib.source_url)}</a></td>'
        "</tr>"
        for lib in libraries
    ]
    return (
        "<table>\n<thead><tr><th>Name</th><th>Version</th><th>Source</th></tr></thead>\n<tbody>\n"
        + "\n".join(rows)
        + "\n</tbody>\n</table>"
    )


def render_html(
    findings: list[Finding | PostureFinding], url: str, libraries: Sequence[Library] = (), *, bands: Mapping[str, float]
) -> str:
    """Render findings as a self-contained HTML document.

    The regular findings table is sortable (click or keyboard-activate a
    column header) and searchable (the filter box narrows rows by any
    visible text).  Posture findings are reported as a separate
    ``Posture Findings`` section below it — a slim Type/Location/Detail
    table, not sortable or searchable — so security-posture observations
    never mix with vulnerabilities and exposed secrets.  The JS library
    inventory is reported as a separate ``JavaScript Libraries`` section
    (a static Name/Version/Source table) below the posture section.
    The findings table runs on the rendered DOM from inline JavaScript,
    so the page stays a single file with no external resources and no
    finding data is duplicated into the script.  An empty scan renders
    ``No security findings detected`` as its empty-state paragraph.
    """
    rest, posture = _split_posture(findings)
    sections: list[str] = []
    if rest:
        sections.append(
            '<div class="toolbar">\n'
            '<label for="wess-search">Search findings</label>\n'
            '<input id="wess-search" type="search" autocomplete="off" '
            'placeholder="Filter by severity, type, location, value, risk…">\n'
            "</div>\n"
            f'<p id="wess-status" role="status">Showing {len(rest)} of {len(rest)} finding(s).</p>\n'
            '<p class="hint">Click a column header to sort.</p>\n' + _table_html(rest, bands) + "\n"
            '<p id="wess-nomatch" hidden>No findings match the filter.</p>'
        )
    if posture:
        sections.append("<h2>Posture Findings</h2>\n" + _posture_table_html(posture))
    if libraries:
        sections.append("<h2>JavaScript Libraries</h2>\n" + _libraries_table_html(libraries))
    if sections:
        body = "\n".join(sections)
        count = len(rest)
        script = f"<script>{SCRIPT}</script>" if rest else ""
    else:
        body = '<p class="empty">No security findings detected.</p>'
        count = 0
        script = ""

    return TEMPLATE.format(
        url=_html.escape(url),
        count=count,
        style=STYLE,
        body=body,
        script=script,
    )


# ---------------------------------------------------------------------------
# Executive summary (plain text — written beside every report)
# ---------------------------------------------------------------------------

#: The Components class label: the only class whose action adapts to who
#: controls the affected asset (see :func:`_summary_components_action`).
_SUMMARY_COMPONENTS_CLASS = "Components"

#: The summary's finding classes, in column order: every regular finding
#: lands in exactly one named class, and anything the classifier does not
#: know lands in ``Other`` rather than being silently misfiled.  The
#: placeholder type is lifted out before classification — demoted examples
#: are footnoted, never counted in the verdict.
_SUMMARY_CLASSES: tuple[tuple[str, frozenset[str]], ...] = (
    ("Secrets", frozenset({"secret_value", "secret_key", "storage_secret", "url_secret", "header_secret", "body_secret"})),
    (_SUMMARY_COMPONENTS_CLASS, frozenset({"cve_match", "vuln_path", "vuln_header"})),
    (
        "Browser",
        frozenset(
            {
                "cookie_flags",
                "service_worker",
                "push_subscription",
                "storage_quota",
                "token_analysis",
                "beacon_exposure",
                "cross_tab_leak",
                "wildcard_postmessage",
            }
        ),
    ),
    ("Access", frozenset({"idor_reference"})),
)
_SUMMARY_OTHER_CLASS = "Other"

#: The Components-class action for findings the reader can patch: the
#: first-party baseline, named so :func:`_summary_components_action` can
#: return it without depending on the tuple's order.
_SUMMARY_COMPONENTS_FIRST_PARTY = "Patch or upgrade the affected components; the fixed versions are in the full report."

#: The Components-class action's ownership-aware variants: a patch is only
#: actionable when the reader ships the component.  Mixed ownership names
#: both halves; an all-third-party class hands the fix to the vendor.
_SUMMARY_COMPONENTS_MIXED = (
    "Patch or upgrade the components you control. For the assets loaded from "
    "other domains, update the referenced version, self-host a patched copy, "
    "or remove the asset — the fixed versions are in the full report."
)
_SUMMARY_COMPONENTS_THIRD_PARTY = (
    "The affected components are loaded from other domains — the patch is the "
    "vendor's to ship: update the referenced version, self-host a patched copy, "
    "or remove the asset; the fixed versions are in the full report."
)

#: The remediation hint per class (same order as :data:`_SUMMARY_CLASSES`),
#: plus the fallback for the ``Other`` class.  A hint earns its line only
#: when its class holds at least one counted finding; the Components entry
#: is the first-party baseline, swapped for an ownership-aware variant when
#: the class's findings include assets loaded from other domains.
_SUMMARY_CLASS_ACTIONS: tuple[str, ...] = (
    "Rotate or revoke the exposed credentials, then audit their usage.",
    _SUMMARY_COMPONENTS_FIRST_PARTY,
    "Review the target's browser storage, service worker and postMessage usage.",
    "Review object-level authorization on the flagged endpoints: confirm the server verifies that "
    "the requester may access each referenced object, and prefer unguessable identifiers over sequential ones.",
)
_SUMMARY_OTHER_ACTION = "Review the findings the summary could not classify, listed in the full report."

#: The summary's wrap width: plain text pasted into an email body stays
#: readable in every client at 78 columns.
_SUMMARY_WIDTH = 78

#: How many findings the top-findings section shows.
_SUMMARY_TOP_N = 5


def _summary_class(finding_type: str) -> str:
    """The summary class *finding_type* belongs to (``Other`` when unknown)."""
    for label, types in _SUMMARY_CLASSES:
        if finding_type in types:
            return label
    return _SUMMARY_OTHER_CLASS


def _summary_table(counted: list[Finding]) -> list[str]:
    """The per-class severity counts matrix: header, one row per severity
    that holds findings (ranking order), and a Total row.  Placeholder
    findings never reach this — the caller lifts them out — so every
    number here is actionable."""
    columns = [label for label, _ in _SUMMARY_CLASSES] + [_SUMMARY_OTHER_CLASS, "Total"]
    rows: dict[str, dict[str, int]] = {}
    for f in counted:
        row = rows.setdefault(f.severity, dict.fromkeys(columns, 0))
        row[_summary_class(f.finding_type)] += 1
        row["Total"] += 1
    widths = [max(len(column) + 2, 4) for column in columns]
    lines = ["COUNTS", " " * 10 + "".join(column.rjust(width) for column, width in zip(columns, widths, strict=True))]
    totals = {column: sum(row[column] for row in rows.values()) for column in columns}
    for severity, row in sorted(rows.items(), key=lambda kv: severity_rank(kv[0])):
        lines.append(
            f"{severity:<10}" + "".join(str(row[column]).rjust(width) for column, width in zip(columns, widths, strict=True))
        )
    lines.append(
        f"{'Total':<10}" + "".join(str(totals[column]).rjust(width) for column, width in zip(columns, widths, strict=True))
    )
    return lines


def _summary_components_action(total: int, third_party: int) -> str:
    """The Components-class action, chosen by who controls the assets.

    A patch is only actionable when the reader ships the component:
    first-party-only keeps the plain patch-and-upgrade, mixed ownership
    names both halves, and an all-third-party class hands the fix to the
    vendor — update the version referenced, self-host a patched copy, or
    remove the asset.
    """
    if third_party == total:
        return _SUMMARY_COMPONENTS_THIRD_PARTY
    if third_party:
        return _SUMMARY_COMPONENTS_MIXED
    return _SUMMARY_COMPONENTS_FIRST_PARTY


def _highest_epss(findings: list[Finding]) -> CveDetail | None:
    """The CVE detail with the highest EPSS score among *findings* —
    ``None`` when no finding carries CVE provenance with a score."""
    best: CveDetail | None = None
    for f in findings:
        if f.cve is None or f.cve.epss_score is None:
            continue
        if best is None or f.cve.epss_score > (best.epss_score or 0.0):
            best = f.cve
    return best


def render_summary(
    findings: Sequence[Finding | PostureFinding],
    *,
    url: str,
    timestamp: datetime,
    report_path: Path | None,
    bands: Mapping[str, float],
    notes: Sequence[str] = (),
) -> str:
    """Render the plain-text executive summary written beside every report.

    The stakeholder-facing counterpart of the full report: a verdict line,
    the per-class severity counts matrix, the top findings in plain language
    (severity-dominant order, capped at five), the highest EPSS score among
    the CVE matches, the scan's coverage notes, a posture count, and the
    remediation actions the finding classes imply (the Components action
    names the vendor when the affected assets are loaded from other
    domains) — all hard-wrapped to 78 columns so the text pastes cleanly
    into an email body.

    Deliberately excluded: value previews (the summary names *where* a
    secret was exposed, never a fragment of it), matched patterns, and
    placeholder findings (a single footnote line counts them instead).

    *report_path* is the full report's file path, or ``None`` when the run
    rendered to the console; the summary points at it either way, and the
    placeholder footnote — when present — comes last, under the pointer.
    *notes* are the scan's coverage blind spots (the orchestrator's
    offline-cache note today).  *bands* feeds the confidence labels the
    console and HTML reports show.  The text always ends with a newline.
    """
    rest, posture = _split_posture(findings)
    counted, placeholders = _split_placeholders(rest)

    lines = ["WESS EXECUTIVE SUMMARY"]
    lines.extend(textwrap.wrap(f"Target: {url}", width=_SUMMARY_WIDTH, subsequent_indent=" " * len("Target: ")))
    lines.append("Scan:   " + timestamp.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC"))

    if counted:
        lines += ["", f"VERDICT: {len(counted)} finding(s) — {_severity_summary(counted)}"]
    else:
        lines += ["", "VERDICT: no findings"]
        lines += [
            "",
            textwrap.fill(
                "No security findings were detected. A clean summary is not a clean bill of "
                "health: verify the scan covered the target — reachability, authenticated "
                "areas and disabled surfaces can all hide findings.",
                width=_SUMMARY_WIDTH,
            ),
        ]

    if counted:
        lines += ["", *_summary_table(counted)]

        ordered = list(counted)
        sort_findings(ordered)
        top = ordered[:_SUMMARY_TOP_N]
        heading = (
            "TOP FINDINGS" if len(ordered) <= _SUMMARY_TOP_N else f"TOP FINDINGS (showing {_SUMMARY_TOP_N} of {len(ordered)})"
        )
        lines += ["", heading]
        for i, f in enumerate(top, 1):
            lines.extend(
                textwrap.wrap(
                    f"{i}. [{f.severity.upper()}] {f.finding_type} at {f.location}",
                    width=_SUMMARY_WIDTH,
                    subsequent_indent="   ",
                )
            )
            detail = f.detail + (" (third-party domain)" if f.third_party else "")
            lines.extend(
                textwrap.wrap(
                    f"   {detail} (confidence {confidence_label(f.confidence, bands)})",
                    width=_SUMMARY_WIDTH,
                    subsequent_indent="   ",
                )
            )

        best_cve = _highest_epss(counted)
        if best_cve is not None and best_cve.epss_score is not None:
            line = f"EXPLOITABILITY: highest EPSS {best_cve.epss_score:.2%} — {best_cve.cve_id}"
            if best_cve.fixed_version:
                line += f" (fixed in {best_cve.fixed_version})"
            lines += ["", textwrap.fill(line, width=_SUMMARY_WIDTH, subsequent_indent=" " * len("EXPLOITABILITY: "))]

    if notes:
        lines += ["", "COVERAGE NOTES"]
        for note in notes:
            lines.extend(textwrap.wrap(f"- {note}", width=_SUMMARY_WIDTH, subsequent_indent="  "))

    if posture:
        lines += [
            "",
            textwrap.fill(
                f"POSTURE: {len(posture)} informational observation(s) — deterministic API state, not "
                "vulnerabilities; the full report lists them.",
                width=_SUMMARY_WIDTH,
            ),
        ]

    class_counts: dict[str, int] = {}
    third_party_counts: dict[str, int] = {}
    for f in counted:
        label = _summary_class(f.finding_type)
        class_counts[label] = class_counts.get(label, 0) + 1
        if f.third_party:
            third_party_counts[label] = third_party_counts.get(label, 0) + 1
    actions: list[str] = []
    for (label, _), hint in zip(_SUMMARY_CLASSES, _SUMMARY_CLASS_ACTIONS, strict=True):
        count = class_counts.get(label, 0)
        if not count:
            continue
        if label == _SUMMARY_COMPONENTS_CLASS:
            actions.append(_summary_components_action(count, third_party_counts.get(label, 0)))
        else:
            actions.append(hint)
    if class_counts.get(_SUMMARY_OTHER_CLASS):
        actions.append(_SUMMARY_OTHER_ACTION)
    if actions:
        lines += ["", "ACTIONS"]
        for i, action in enumerate(actions, 1):
            lines.extend(textwrap.wrap(f"{i}. {action}", width=_SUMMARY_WIDTH, subsequent_indent="   "))

    lines += [""]
    if report_path is None:
        lines.append("Full report: console output (no report file for this scan)")
    else:
        lines.extend(
            textwrap.wrap(f"Full report: {report_path}", width=_SUMMARY_WIDTH, subsequent_indent=" " * len("Full report: "))
        )
    if counted and placeholders:
        # The exclusion footnote is a postscript: it comes last, under the
        # pointer, not inside the counts body.
        lines += ["", textwrap.fill(_placeholder_note(len(placeholders)), width=_SUMMARY_WIDTH)]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


def render_report(
    findings: list[Finding | PostureFinding],
    *,
    output_format: str,
    console: Console,
    url: str,
    libraries: Sequence[Library] = (),
    bands: Mapping[str, float],
) -> str | None:
    """Render findings in the requested format.

    The format names come from ``wess.config.vocabulary.OUTPUT_FORMATS``, which
    ``cli.scan.output_format`` is validated against.

    ``console`` prints to the Rich console and returns ``None``.
    All other formats return the rendered string for the caller to write.

    ``libraries`` is the JS library inventory (see
    :func:`wess.core.scanner.libraries.identify_libraries`) — reported
    alongside the findings in every format, never mixed into them.

    ``bands`` is the engine's confidence band table (label -> floor,
    matched highest-floor-first): every renderer shows each finding's
    confidence as its band label — the CSV and JSON ``confidence`` field
    carries the label, not the number.
    """
    if output_format == "console":
        render_console(findings, console, libraries, bands=bands)
        return None
    if output_format == "csv":
        return render_csv(findings, libraries, bands=bands)
    if output_format == "json":
        return render_json(findings, libraries, bands=bands)
    if output_format == "html":
        return render_html(findings, url, libraries, bands=bands)
    raise ValueError(f"unknown output format: {output_format!r}; known formats: {', '.join(OUTPUT_FORMATS)}")


__all__ = ["confidence_label", "render_console", "render_csv", "render_html", "render_json", "render_report", "render_summary"]
