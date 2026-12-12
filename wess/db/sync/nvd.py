"""NVD feed payload mapping.

The pure mapping half of the NVD sync: one ``vulnerabilities[]`` entry in,
:class:`~wess.db.models.CveRow` rows out.  The fetch loop lives in
:class:`~wess.db.sync.base.CveSync`; the shared parsing helpers it draws on
(the CVSS pick, the CWE and reference-rank helpers) live in
:mod:`wess.db.sync.parsing`.
"""

from __future__ import annotations

from typing import Any

from wess.db.models import CveRow
from wess.db.sync.parsing import _first_nvd_cwe, _pick_nvd_cvss, _ranked_reference_urls


def _map_nvd_vuln(vuln: dict[str, Any], max_references: int) -> list[CveRow]:
    """Map one NVD 2.0 ``vulnerabilities[]`` entry to :class:`CveRow` rows.

    The API wraps each CVE's fields in a ``"cve"`` object; this function
    unwraps it so the rest of the mapping works on the inner dict.

    Returns one row per distinct ``(product, range)`` CPE entry, so a
    CVE affecting several products (or the same product in several
    ranges) is represented completely.  Returns an empty list for
    rejected CVEs or when the entry has no usable CPE.
    """
    cve = vuln.get("cve")
    if not isinstance(cve, dict):
        return []

    cve_id = cve.get("id", "")
    if not cve_id:
        return []
    if cve.get("vulnStatus") == "Rejected":
        # Rejected CVEs are placeholders (duplicates / withdrawn
        # entries); their description is a rejection notice.
        return []

    # The API may send explicit nulls where the schema allows them; the
    # `or []` / `or ""` idiom treats them as absent (``.get(key, default)``
    # passes ``None`` through).
    description = ""
    for desc in cve.get("descriptions") or []:
        if desc.get("lang") == "en":
            description = desc.get("value") or ""
            break

    cvss_score, severity_label, cvss_vector = _pick_nvd_cvss(cve.get("metrics") or {})
    cwe_id = _first_nvd_cwe(cve.get("weaknesses") or [])
    references = _ranked_reference_urls(cve.get("references") or [], max_references)

    published = cve.get("published") or ""

    rows: list[CveRow] = []
    for (
        product,
        version_min,
        version_max,
        version_max_inclusive,
        cpe_uri,
        vendor,
        product_name,
    ) in _extract_cpe_ranges(cve):
        rows.append(
            CveRow(
                cve_id=cve_id,
                product=product,
                version_min=version_min,
                version_max=version_max,
                cvss_score=cvss_score,
                description=description,
                published_date=published,
                source="nvd",
                vendor=vendor,
                product_name=product_name,
                cpe_uri=cpe_uri,
                version_max_inclusive=version_max_inclusive,
                severity_label=severity_label,
                cvss_vector=cvss_vector,
                cwe_id=cwe_id,
                references=references,
            )
        )
    return rows


def _extract_cpe_ranges(
    vuln: dict[str, Any],
) -> list[tuple[str, str, str, bool, str, str, str]]:
    """Extract all ``(product, version_min, version_max, version_max_inclusive,
    cpe_uri, vendor, product_name)`` tuples from NVD CPE configs.

    Every vulnerable CPE entry with a usable vendor/product is emitted
    (deduplicated by ``(product, vmin, vmax)``), so multi-product CVEs
    keep full coverage.  The CPE identifier is read from ``cpe23Uri`` or,
    when that is absent, from the legacy ``criteria`` field (the real NVD
    2.0 API returns ``criteria`` on every ``cpeMatch`` entry).

    Range convention:
    - ``versionStartIncluding`` / ``versionEndExcluding`` are used when
      present (upper bound exclusive).
    - ``versionEndIncluding`` (no ``versionEndExcluding``) sets the upper
      bound with ``version_max_inclusive=True``.
    - A CPE with no start/end range and a concrete version is an exact
      match: ``version_min == version_max == <version>``.
    - A wildcard version (``*``/``-``) with no range is unbounded.
    """
    results: list[tuple[str, str, str, bool, str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for config in vuln.get("configurations") or []:
        for node in config.get("nodes") or []:
            for cpe in node.get("cpeMatch") or []:
                if not cpe.get("vulnerable", False):
                    continue
                uri = cpe.get("cpe23Uri", "") or cpe.get("criteria", "")
                parts = uri.split(":")
                if len(parts) < 6:
                    continue
                vendor, product_name, version = parts[3], parts[4], parts[5]
                if product_name in ("*", "-") or vendor in ("*", "-"):
                    continue
                product = f"{vendor} {product_name}"

                vmin = cpe.get("versionStartIncluding", "")
                vmax = cpe.get("versionEndExcluding", "")
                vmax_inc = cpe.get("versionEndIncluding", "")
                max_inclusive = False
                if not vmin and not vmax and not vmax_inc:
                    # No range: exact match on a concrete version,
                    # unbounded on a wildcard.
                    if version in ("*", "-"):
                        vmin, vmax = "", ""
                    else:
                        vmin, vmax = version, version
                elif not vmax:
                    # versionEndIncluding (no EndExcluding): inclusive upper.
                    if vmax_inc:
                        vmax = vmax_inc
                        max_inclusive = True
                    else:
                        # versionStartIncluding only: unbounded upper.
                        vmin = vmin or (version if version not in ("*", "-") else "")
                key = (product, vmin, vmax)
                if key not in seen:
                    seen.add(key)
                    results.append((product, vmin, vmax, max_inclusive, uri, vendor, product_name))
    return results
