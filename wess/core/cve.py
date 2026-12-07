"""Application-level CVE model attached to ``cve_match`` findings.

The SQLite cache (:class:`wess.db.models.CveRow`) carries more feed data
than the one-line ``detail`` brief of a finding can show: CVSS score and
vector, CWE id and name, EPSS score and percentile, the affected version
range, the fixed version, the published date, feed provenance and the
vendor/package identifiers behind the matched product.  :class:`CveDetail`
is the report-facing view of that data: the vulnerability matcher attaches
one to every ``cve_match`` finding, and the output renderers
(:mod:`wess.core.report`) surface its fields in all four formats.
"""

from __future__ import annotations

from dataclasses import dataclass

from wess.db.models import CveRow


@dataclass(frozen=True)
class CveDetail:
    """Structured CVE information backing a ``cve_match`` finding."""

    cve_id: str
    product: str  # canonical cache product string the lookup resolved to
    source: str  # feed provenance as cached ("nvd", "github-advisory", "osv", or "+"-joined accumulations)
    version_min: str = ""
    version_max: str = ""
    version_max_inclusive: bool = False
    cvss_score: float | None = None
    cvss_vector: str | None = None
    severity_label: str | None = None  # raw feed spelling (HIGH/MODERATE/…); the finding's severity is canonical
    cwe_id: str | None = None
    cwe_name: str | None = None
    fixed_version: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    published_date: str = ""
    description: str = ""  # full cached description (the finding detail carries a truncated brief)
    ghsa_id: str | None = None
    vendor: str | None = None
    product_name: str | None = None
    ecosystem: str | None = None
    package_name: str | None = None
    cpe_uri: str | None = None

    @classmethod
    def from_row(cls, row: CveRow, product: str) -> CveDetail:
        """Build the report-facing view from a cache row.

        *product* is the canonical product string the scan's lookup
        resolved the server fingerprint to (the row's own ``product``
        column holds the same string; it is passed explicitly so the
        detail records what the scan actually matched).
        """
        return cls(
            cve_id=row.cve_id,
            product=product,
            source=row.source,
            version_min=row.version_min,
            version_max=row.version_max,
            version_max_inclusive=row.version_max_inclusive,
            cvss_score=row.cvss_score,
            cvss_vector=row.cvss_vector,
            severity_label=row.severity_label,
            cwe_id=row.cwe_id,
            cwe_name=row.cwe_name,
            fixed_version=row.fixed_version,
            epss_score=row.epss_score,
            epss_percentile=row.epss_percentile,
            published_date=row.published_date,
            description=row.description,
            ghsa_id=row.ghsa_id,
            vendor=row.vendor,
            product_name=row.product_name,
            ecosystem=row.ecosystem,
            package_name=row.package_name,
            cpe_uri=row.cpe_uri,
        )

    def affected_range(self) -> str:
        """Human-readable affected version range.

        Follows the cache's range convention (see
        :mod:`wess.db.models`): ``>=MIN <=MAX`` / ``>=MIN <MAX``,
        ``=V`` for the exact-match rows (``version_min == version_max``)
        and open bounds omitted (``<MAX``, ``>=MIN``).  An empty string
        when the row carries no bounds.
        """
        if self.version_min and self.version_min == self.version_max:
            return f"= {self.version_min}"
        bounds: list[str] = []
        if self.version_min:
            bounds.append(f">={self.version_min}")
        if self.version_max:
            bounds.append(f"<={self.version_max}" if self.version_max_inclusive else f"<{self.version_max}")
        return " ".join(bounds)


__all__ = ["CveDetail"]
