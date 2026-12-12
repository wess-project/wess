"""GitHub Advisory feed payload mapping.

The pure mapping half of the GitHub Advisory sync: one advisory API object
in, :class:`~wess.db.models.CveRow` rows out.  The fetch loop lives in
:class:`~wess.db.sync.base.CveSync`; the range parser and reference ranking
live in :mod:`wess.db.sync.parsing`.
"""

from __future__ import annotations

from typing import Any

from wess.db.models import CveRow
from wess.db.sync.parsing import _GITHUB_ECOSYSTEM_TO_OSV, _parse_github_range, _severity_to_score


def _map_github_advisory(adv: dict[str, Any]) -> list[CveRow]:
    """Map one GitHub Advisory API object to :class:`CveRow` rows.

    The REST endpoint returns a flat object: ``cve_id`` is a plain
    string (or ``null`` when the advisory has no CVE), the CVSS score
    lives under ``cvss_severities.cvss_v3.score`` (which may be ``0.0``
    when the advisory is scored only with CVSS v4 or carries just a
    severity label), ``cwes[]`` / ``epss`` carry enrichment, and each
    entry of ``vulnerabilities[]`` carries ``package``,
    ``vulnerable_version_range`` and ``first_patched_version``.

    Returns one row per ``vulnerabilities[]`` entry, so an advisory
    affecting several packages keeps full coverage.  Withdrawn
    advisories are skipped; an advisory without a CVE id is cached
    under its ``ghsa_id`` (it still describes a real vulnerability),
    and the result is empty only when neither id or no usable package
    is present.
    """
    if adv.get("withdrawn_at"):
        # Withdrawn advisories were retracted by their curator
        # (false positive / duplicate); they must not produce findings.
        return []

    cve_id = adv.get("cve_id") or ""
    if not cve_id:
        # Some advisories have no CVE id; fall back to the identifiers
        # list, then to the GHSA id itself as cache key.
        for ident in adv.get("identifiers") or []:
            if ident.get("type") == "CVE":
                cve_id = ident.get("value", "")
                break
    ghsa_id = adv.get("ghsa_id") or None
    if not cve_id:
        cve_id = ghsa_id or ""
    if not cve_id:
        return []

    vulnerabilities = adv.get("vulnerabilities", [])
    if not vulnerabilities:
        return []

    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss = adv.get("cvss_severities") or {}
    for key in ("cvss_v3", "cvss_v4"):
        entry = cvss.get(key) or {}
        score = entry.get("score")
        if isinstance(score, (int, float)) and score > 0:
            cvss_score = float(score)
            vector = entry.get("vector_string")
            cvss_vector = vector if isinstance(vector, str) and vector else None
            break
    if cvss_score is None:
        cvss_score = _severity_to_score(adv.get("severity") or "")

    cwe_id: str | None = None
    cwe_name: str | None = None
    cwes = adv.get("cwes") or []
    if cwes:
        first_cwe = cwes[0] or {}
        cwe_id = first_cwe.get("cwe_id") or None
        cwe_name = first_cwe.get("name") or None

    epss = adv.get("epss") or {}
    epss_score = epss.get("percentage") if isinstance(epss.get("percentage"), (int, float)) else None
    epss_percentile = epss.get("percentile") if isinstance(epss.get("percentile"), (int, float)) else None

    references: tuple[str, ...] = ()
    html_url = adv.get("html_url")
    if isinstance(html_url, str) and html_url:
        references = (html_url,)

    severity_label = (adv.get("severity") or "").upper() or None
    description = adv.get("summary") or adv.get("description") or ""
    published = adv.get("published_at") or adv.get("created_at") or ""

    rows: list[CveRow] = []
    for vuln in vulnerabilities:
        package_raw = vuln.get("package")
        package: dict[str, Any] = package_raw if isinstance(package_raw, dict) else {}
        # GitHub's ecosystem tokens and OSV's canonical names are different
        # vocabularies for the same registries; normalize before building the
        # product key so the same package-CVE collides on (cve_id, product)
        # across the two feeds and merges into one row (see the map's comment).
        raw_ecosystem = package.get("ecosystem") or ""
        ecosystem = _GITHUB_ECOSYSTEM_TO_OSV.get(raw_ecosystem, raw_ecosystem)
        name = package.get("name") or ""
        if not name:
            continue
        product = f"{ecosystem}/{name}" if ecosystem else name
        version_min, version_max, version_max_inclusive = _parse_github_range(vuln.get("vulnerable_version_range") or "")
        rows.append(
            CveRow(
                cve_id=cve_id,
                product=product,
                version_min=version_min,
                version_max=version_max,
                cvss_score=cvss_score,
                description=description,
                published_date=published,
                source="github-advisory",
                ghsa_id=ghsa_id,
                ecosystem=ecosystem or None,
                package_name=name,
                version_max_inclusive=version_max_inclusive,
                severity_label=severity_label,
                cvss_vector=cvss_vector,
                cwe_id=cwe_id,
                cwe_name=cwe_name,
                fixed_version=vuln.get("first_patched_version") or None,
                epss_score=epss_score,
                epss_percentile=epss_percentile,
                references=references,
            )
        )
    return rows
