"""OSV feed payload mapping.

The pure mapping half of the OSV sync: one record (a ``.json`` member of an
ecosystem dump) in, :class:`~wess.db.models.CveRow` rows out.  The fetch and
extraction loops live in :class:`~wess.db.sync.base.CveSync`; the range, CWE
and reference helpers live in :mod:`wess.db.sync.parsing`.
"""

from __future__ import annotations

from typing import Any

from wess.db.models import CveRow
from wess.db.sync.parsing import _first_osv_cwe, _osv_range_bounds, _osv_reference_urls, _severity_to_score


def _osv_description(rec: dict[str, Any], details_cap: int) -> str:
    """``summary`` when present, else the ``details`` block capped at
    *details_cap* (``cache.sync.osv.details_cap``).  OSV ``details`` blocks
    run to several KB of markdown per record and the cache stores them as
    the description, so the fallback is capped (references already are, via
    ``max_feed_references``).  The ``summary`` fallback is a one-liner by
    spec and is never truncated."""
    summary = rec.get("summary")
    if isinstance(summary, str) and summary:
        return summary
    details = rec.get("details")
    if isinstance(details, str) and details:
        if len(details) <= details_cap:
            return details
        return details[: details_cap - 1] + "…"
    return ""


def map_osv_vuln(rec: dict[str, Any], max_references: int, details_cap: int) -> list[CveRow]:
    """Map one OSV record (a ``.json`` member of an ecosystem dump) to rows.

    One row per ``affected`` entry whose package name and version-shaped
    range are both present; entries with discrete ``versions`` only (or
    commit-only ``GIT`` ranges) carry no bounds the cache's range model
    can represent and are dropped.  ``product`` is ``"ecosystem/name"``
    for ecosystem-keyed records (the same spelling GitHub rows use) or
    the bare package name when the record carries no ecosystem.
    ``cve_id`` is the record's own id when it is CVE-shaped, otherwise
    its first ``CVE-`` alias, otherwise the record id itself
    (``GHSA-…``/``PYSEC-…``/``GO-…``) — the same "advisory keyed by its
    own id" convention GitHub rows use for advisories without a CVE.
    Records withdrawn upstream are skipped entirely.  CVSS arrives only
    as vector strings (``severity[]``), never as a numeric score: the
    numeric score falls back to the ``database_specific.severity`` label
    mapping, mirroring :func:`map_github_advisory`.
    """
    if rec.get("withdrawn"):
        # Withdrawn records were retracted upstream (duplicates / false
        # positives); like withdrawn GitHub advisories they must not
        # produce findings.
        return []

    rec_id = rec.get("id") or ""
    aliases = [a for a in (rec.get("aliases") or []) if isinstance(a, str)]
    cve_id = rec_id if rec_id.startswith("CVE-") else ""
    ghsa_id = rec_id if rec_id.startswith("GHSA-") else ""
    for alias in aliases:
        if not cve_id and alias.startswith("CVE-"):
            cve_id = alias
        if not ghsa_id and alias.startswith("GHSA-"):
            ghsa_id = alias
    if not cve_id:
        # No CVE alias: cache under the record's own id (GHSA-, PYSEC-,
        # GO-, ...), exactly like a GitHub advisory without a CVE.
        cve_id = rec_id
    if not cve_id:
        return []

    db_specific_raw = rec.get("database_specific")
    db_specific: dict[str, Any] = {}
    if isinstance(db_specific_raw, dict):
        db_specific = db_specific_raw

    severity_label: str | None = None
    label = db_specific.get("severity")
    if isinstance(label, str) and label:
        severity_label = label.upper()

    # OSV carries CVSS only as vector strings (severity[].score), never
    # as a numeric base score: prefer the V3 vector, fall back to V4,
    # and map the severity label to a representative score.
    cvss_vector: str | None = None
    severity_entries = [e for e in (rec.get("severity") or []) if isinstance(e, dict)]
    for want in ("CVSS_V3", "CVSS_V4"):
        for entry in severity_entries:
            score = entry.get("score")
            if entry.get("type") == want and isinstance(score, str) and score:
                cvss_vector = score
                break
        if cvss_vector:
            break
    cvss_score = _severity_to_score(severity_label or "")

    cwe_id = _first_osv_cwe(db_specific)
    references = _osv_reference_urls(rec.get("references") or [], max_references)
    description = _osv_description(rec, details_cap)
    published = rec.get("published") or rec.get("modified") or ""

    rows: list[CveRow] = []
    for affected in rec.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package_raw = affected.get("package")
        package: dict[str, Any] = {}
        if isinstance(package_raw, dict):
            package = package_raw
        name = package.get("name") or ""
        if not name:
            continue
        bounds = _osv_range_bounds(affected.get("ranges") or [])
        if bounds is None:
            continue
        version_min, version_max, version_max_inclusive, fixed_version = bounds
        ecosystem = package.get("ecosystem") or ""
        product = f"{ecosystem}/{name}" if ecosystem else name
        rows.append(
            CveRow(
                cve_id=cve_id,
                product=product,
                version_min=version_min,
                version_max=version_max,
                cvss_score=cvss_score,
                description=description,
                published_date=published,
                source="osv",
                ghsa_id=ghsa_id or None,
                ecosystem=ecosystem or None,
                package_name=name,
                version_max_inclusive=version_max_inclusive,
                severity_label=severity_label,
                cvss_vector=cvss_vector,
                cwe_id=cwe_id,
                fixed_version=fixed_version or None,
                references=references,
            )
        )
    return rows
