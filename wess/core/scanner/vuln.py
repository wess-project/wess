"""Vulnerability matcher (v0.2): header fingerprinting, suspicious-path
matching, offline CVE lookup, and JS library CVE matching.

Three independent checks run over the captured :class:`~wess.core.network.NetworkRecord`
list:

1. **Header fingerprinting** - every configured fingerprint header
   (``Server``, ``X-Powered-By``, ``X-AspNet-Version``) on every response
   is parsed with the regex from PLAN §3.3. A parsed product+version
   yields one ``vuln_header`` finding describing what was detected.
2. **CVE lookup** - each fingerprinted product is resolved to a canonical
   product string via :meth:`CveDatabase.resolve_product` and looked up
   with :meth:`CveDatabase.lookup_cves`. Matching CVEs yield ``cve_match``
   findings (severity from the CVE's ``severity_label`` normalised onto the
   canonical scale, falling back to the CVSS score). Versions adjacent to the
   vulnerable range (±1 patch) yield a lower-confidence ``info`` finding
   instead.
3. **Suspicious paths** - every request URL path is matched against the
   configured ``suspicious_paths`` regex list; a hit yields a
   ``vuln_path`` finding.

A fourth pass, :meth:`VulnMatcher.match_libraries`, runs over the JS
library inventory instead of network records: every entry is resolved
against the same cache as the npm package the OSV and GitHub feeds key
their advisories by (``npm/<name>``), and in-range versions yield
``cve_match`` findings.

All lookups are offline (SQLite only). A missing or corrupt CVE database
degrades gracefully: header and path findings still emit, CVE lookups
return nothing (PLAN §3.4).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import urlsplit

from wess.config.models import NetworkEngine, RiskMapping
from wess.core.cve import CveDetail
from wess.core.network import NetworkRecord
from wess.core.scanner.libraries import Library
from wess.core.scanner.secret import Finding, normalize_severity, severity_rank
from wess.db.models import CveDatabase, CveRow
from wess.utils.logging import get_logger

log = get_logger("vuln")

#: PLAN §3.3: product/version extraction from Server-style headers.
_FINGERPRINT_RE = re.compile(r"(\w[\w.-]*)/(\d+\.\d+[\w.]*)")
#: Spaced values like ``Drupal 9.5.11`` / ``Joomla! 4.2.7`` (X-Generator).
_SPACED_RE = re.compile(r"([A-Za-z][\w.-]*)!?\s+(\d+\.\d+[\w.]*)")
#: Parenthesised values like ``Jetty(9.4.9.v20180320)`` (Server).
_PAREN_RE = re.compile(r"([A-Za-z][\w.-]*)\((\d+\.\d+[\w.]*)\)")
#: Any dotted version, for headers whose *name* identifies the product.
_VERSION_RE = re.compile(r"\d+\.\d+[\w.]*")

#: Header names (lowercased) that identify a specific product, mapped to
#: the product token their version refers to.  These headers carry only
#: a bare version, or a version that does not match the product name
#: inside the value, so the header name - not the value - picks the
#: product.  X-AspNet-Version / X-AspNetMvc-Version are deliberately
#: absent: the ASP.NET version they report is not the IIS version, so
#: range-checking it would yield wrong CVE sets.
_HEADER_PRODUCTS: dict[str, str] = {
    "x-jenkins": "Jenkins",
    "x-php-version": "PHP",
    "x-owa-version": "Microsoft-OWA",
    "microsoftsharepointteamservices": "Microsoft-SharePoint",
    "liferay-portal": "Liferay-Portal",
    "x-cf-powered-by": "Adobe ColdFusion",
}

_CONF_HEADER = 0.8
_CONF_CVE = 0.9
_CONF_CVE_ADJACENT = 0.4
_CONF_PATH = 0.7


@dataclass(frozen=True)
class _Fingerprint:
    """A product/version pair parsed out of a response header."""

    product: str
    version: str
    header_name: str
    header_value: str


def fingerprint_header(value: str) -> _Fingerprint | None:
    """Parse a header value into a product + version fingerprint.

    Recognises ``Apache/2.4.49 (Ubuntu)`` (slash form, tried first),
    ``Drupal 9.5.11`` / ``Joomla! 4.2.7`` (spaced form) and
    ``Jetty(9.4.9.v20180320)`` (paren form).  Returns ``None`` when no
    product/version pair matches.
    """
    for pattern in (_FINGERPRINT_RE, _SPACED_RE, _PAREN_RE):
        m = pattern.search(value)
        if m is not None:
            return _Fingerprint(product=m.group(1), version=m.group(2), header_name="", header_value=value)
    return None


def _severity_for(row: CveRow) -> str:
    """Severity for a CVE row: the stored feed label, normalised.

    Feeds publish ``HIGH`` / ``MODERATE`` while findings use the canonical
    scale, so the label is mapped through :func:`normalize_severity`; labels
    outside that scale (``UNKNOWN``) or a missing label fall back to the CVSS
    score bands below.
    """
    label = normalize_severity(row.severity_label)
    if label is not None:
        return label
    if row.cvss_score is None:
        return "medium"
    if row.cvss_score >= 9.0:
        return "critical"
    if row.cvss_score >= 7.0:
        return "high"
    if row.cvss_score >= 4.0:
        return "medium"
    return "low"


def _cve_brief(row: CveRow) -> str:
    """One-line description of a CVE for finding details."""
    parts = [row.cve_id]
    if row.cvss_score is not None:
        parts.append(f"CVSS {row.cvss_score:.1f}")
    if row.severity_label:
        parts.append(row.severity_label)
    if row.cwe_id:
        parts.append(f"{row.cwe_id} {row.cwe_name or ''}".strip())
    if row.fixed_version:
        parts.append(f"fixed in {row.fixed_version}")
    if row.epss_score is not None:
        parts.append(f"EPSS {row.epss_score:.1%}")
    if row.description:
        parts.append(row.description[:120])
    return " | ".join(parts)


def _rewrite_osvdb(url: str, identifier: str) -> str:
    """Replace a dead ``osvdb.org`` citation with the OSV page for *identifier*.

    Pre-2016 CVE records cite the shut-down OSVDB (``http://www.osvdb.org/…``);
    those links are dead, so every report points them at the living osv.dev
    page keyed by the row's own vulnerability id instead.  Only an exact
    host match (``osvdb.org`` or a subdomain of it) rewrites; every other
    URL — including lookalikes that merely contain the string — passes
    through unchanged.
    """
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return url
    if host == "osvdb.org" or host.endswith(".osvdb.org"):
        return f"https://osv.dev/vulnerability/{identifier}"
    return url


def _cve_references(row: CveRow) -> tuple[str, ...]:
    """Source links for a CVE row.

    The NVD detail page (only for CVE-shaped ids; ecosystem-keyed
    advisories have no NVD page), the GitHub Advisory page when a GHSA id
    is cached, the OSV page for whatever OSV id is derivable (the GHSA
    id, or the advisory-shaped id the row is keyed by), then the
    reference URLs the feed itself provided — dead ``osvdb.org``
    citations rewritten to the OSV page for the row's id — deduped
    against the synthetic links and each other.
    """
    refs: list[str] = []
    if row.is_cve:
        refs.append(row.nvd_url())
    gh_url = row.github_advisory_url()
    if gh_url:
        refs.append(gh_url)
    osv_url = row.osv_url()
    if osv_url:
        refs.append(osv_url)
    for url in row.references:
        rewritten = _rewrite_osvdb(url, row.cve_id)
        if rewritten not in refs:
            refs.append(rewritten)
    return tuple(refs)


def _is_adjacent(row: CveRow, version: str) -> bool:
    """True when *version* is within one patch of the vulnerable range.

    The version is NOT inside the range (that case is handled by
    :meth:`CveDatabase.lookup_cves`), but its patch component is ±1 of a
    range bound. Only meaningful for three-component versions.
    """
    try:
        v = tuple(int(p) for p in version.split(".") if p.isdigit())
    except ValueError:
        return False
    if len(v) < 3:
        return False
    major, minor, patch = v[0], v[1], v[2]

    def near(bound: str) -> bool:
        try:
            b = tuple(int(p) for p in bound.split(".") if p.isdigit())
        except ValueError:
            return False
        if len(b) < 3:
            return False
        return (b[0], b[1]) == (major, minor) and abs(b[2] - patch) == 1

    return near(row.version_min) or near(row.version_max)


class VulnMatcher:
    """Runs the v0.2 vulnerability checks over captured network records."""

    def __init__(self, config: NetworkEngine, db: CveDatabase | None = None, *, risk_mapping: RiskMapping) -> None:
        self._config = config
        self._db = db
        self._risk_mapping = risk_mapping
        self._path_patterns: list[tuple[str, re.Pattern[str]]] = []
        for pattern in config.suspicious_paths:
            try:
                self._path_patterns.append((pattern, re.compile(pattern)))
            except re.error as e:
                log.warning("invalid suspicious_paths pattern %r: %s", pattern, e)

    # -- entry point ---------------------------------------------------------

    def match(self, records: list[NetworkRecord]) -> list[Finding]:
        """Run all checks and return the combined finding list."""
        findings: list[Finding] = []
        findings.extend(self._match_headers(records))
        findings.extend(self._match_paths(records))
        return findings

    # -- header fingerprinting + CVE lookup ----------------------------------

    def _match_headers(self, records: list[NetworkRecord]) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        for record in records:
            for header_name in self._config.fingerprint_headers:
                values = [h["value"] for h in record.response_header_list if h["name"].lower() == header_name.lower()]
                if not values:
                    value = record.response_headers.get(header_name.lower())
                    if value is None:
                        continue
                    values = [value]
                mapped = _HEADER_PRODUCTS.get(header_name.lower())
                for value in values:
                    if mapped is not None:
                        # The header name identifies the product; the
                        # value only carries the version.
                        m = _VERSION_RE.search(value)
                        fp = (
                            _Fingerprint(product=mapped, version=m.group(0), header_name="", header_value=value)
                            if m is not None
                            else None
                        )
                    else:
                        fp = fingerprint_header(value)
                    if fp is None:
                        continue
                    fp = replace(fp, header_name=header_name)
                    key = (fp.product.lower(), fp.version.lower())
                    if key in seen:
                        continue
                    seen.add(key)
                    # Only the record's *last* matching header value yields
                    # findings: it is the authoritative server identity
                    # (a proxy's own Server header, or a multi-line
                    # value's final token). Earlier values are still
                    # fingerprinted (and deduped), but their findings would
                    # misattribute the record's identity.
                    if value is values[-1]:
                        findings.append(self._header_finding(record, fp))
                        findings.extend(self._cve_findings(record, fp))
        return findings

    def _header_finding(self, record: NetworkRecord, fp: _Fingerprint) -> Finding:
        return Finding(
            finding_type="vuln_header",
            severity="info",
            confidence=_CONF_HEADER,
            location=record.url,
            detail=f"Fingerprint detected: {fp.product}/{fp.version} (header {fp.header_name})",
            value_preview=fp.header_value[:80],
            matched_pattern=_FINGERPRINT_RE.pattern,
            source="network",
            risk=self._risk_mapping.describe("vuln_header"),
        )

    def _cve_findings(self, record: NetworkRecord, fp: _Fingerprint) -> list[Finding]:
        if self._db is None:
            return []
        product = self._db.resolve_product(fp.product)
        if product is None:
            return []
        try:
            rows = self._db.lookup_cves(product, fp.version)
        except Exception as e:  # corrupt/locked DB: degrade to no CVE findings
            log.warning("CVE lookup failed for %s/%s: %s", fp.product, fp.version, e)
            return []
        if not rows:
            # No exact match: check for adjacent-version (±1 patch) hits.
            return self._adjacent_findings(record, fp, product)
        rows.sort(key=lambda r: (severity_rank(_severity_for(r)), -(r.cvss_score or 0)))
        findings = [
            Finding(
                finding_type="cve_match",
                severity=_severity_for(row),
                confidence=_CONF_CVE,
                location=record.url,
                detail=f"{fp.product}/{fp.version} is affected by {_cve_brief(row)}",
                value_preview=fp.header_value[:80],
                matched_pattern=product,
                source="network",
                risk=self._risk_mapping.describe("cve_match"),
                references=_cve_references(row),
                cve=CveDetail.from_row(row, product),
            )
            for row in rows
        ]
        return findings

    def _adjacent_findings(self, record: NetworkRecord, fp: _Fingerprint, product: str) -> list[Finding]:
        if self._db is None:
            return []
        try:
            rows = self._db.lookup_product(product)
        except Exception as e:
            log.warning("CVE product lookup failed for %s: %s", product, e)
            return []
        return [
            Finding(
                finding_type="cve_match",
                severity="info",
                confidence=_CONF_CVE_ADJACENT,
                location=record.url,
                detail=(
                    f"{fp.product}/{fp.version} is adjacent to the vulnerable range of "
                    f"{_cve_brief(row)} (±1 patch); verify manually"
                ),
                value_preview=fp.header_value[:80],
                matched_pattern=product,
                source="network",
                risk=self._risk_mapping.describe("cve_match"),
                references=_cve_references(row),
                cve=CveDetail.from_row(row, product),
            )
            for row in rows
            if _is_adjacent(row, fp.version)
        ]

    # -- JS library CVE matching ----------------------------------------------

    def match_libraries(self, libraries: Sequence[Library]) -> list[Finding]:
        """CVE-match the JS library inventory against the local cache.

        Every entry is looked up as the npm package the OSV and GitHub
        feeds key their advisories by (``npm/<name>`` — the product
        spelling both stores for npm packages).  The fingerprinter
        only ever produces npm names, so advisories for other
        ecosystems never enter this lookup.  A version inside a
        cached range yields a ``cve_match`` finding located at the
        library's source URL, with the same severity normalisation,
        references and structured CVE detail the header pass uses.
        Library versions are exact (CDN path, license banner, runtime
        global), so only in-range hits are reported — the
        adjacent-version heuristic of the header pass does not apply.
        Without a cache DB (the normal pre-sync state) the pass returns
        nothing: the inventory is still reported on its own.
        """
        if self._db is None:
            return []
        findings: list[Finding] = []
        for lib in libraries:
            product = f"npm/{lib.name}"
            try:
                rows = self._db.lookup_cves(product, lib.version)
            except Exception as e:  # corrupt/locked DB: degrade to no CVE findings
                log.warning("CVE lookup failed for %s/%s: %s", product, lib.version, e)
                continue
            if not rows:
                continue
            rows.sort(key=lambda r: (severity_rank(_severity_for(r)), -(r.cvss_score or 0)))
            findings.extend(
                Finding(
                    finding_type="cve_match",
                    severity=_severity_for(row),
                    confidence=_CONF_CVE,
                    location=lib.source_url,
                    detail=f"{lib.name}@{lib.version} is affected by {_cve_brief(row)}",
                    value_preview=f"{lib.name}@{lib.version}"[:80],
                    matched_pattern=product,
                    source="library",
                    risk=self._risk_mapping.describe("cve_match"),
                    references=_cve_references(row),
                    cve=CveDetail.from_row(row, product),
                )
                for row in rows
            )
        return findings

    # -- suspicious path matching --------------------------------------------

    def _match_paths(self, records: list[NetworkRecord]) -> list[Finding]:
        findings: list[Finding] = []
        for record in records:
            path = record.url.split("?", 1)[0].split("#", 1)[0]
            # Strip scheme+host so patterns match the path portion (leading
            # slash preserved: patterns are anchored like "/wp-admin").
            if "://" in path:
                rest = path.split("://", 1)[1]
                path = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
            for pattern, compiled in self._path_patterns:
                if compiled.search(path):
                    findings.append(
                        Finding(
                            finding_type="vuln_path",
                            severity="medium",
                            confidence=_CONF_PATH,
                            location=record.url,
                            detail=(
                                f"Request to suspicious path matched pattern {pattern!r} "
                                f"(status {record.response_status})"
                            ),
                            value_preview=path[:80],
                            matched_pattern=pattern,
                            source="network",
                            risk=self._risk_mapping.describe("vuln_path"),
                        )
                    )
                    break  # one finding per record, first matching pattern wins
        return findings


def open_cve_db(db_path: Path) -> CveDatabase | None:
    """Open the CVE cache, or return ``None`` when it is missing/unusable.

    A missing file is the normal pre-sync state and is not an error; a
    corrupt file logs a warning and also degrades to ``None`` (PLAN §3.4:
    scan continues without CVE data).
    """
    if not db_path.exists():
        log.debug("CVE cache not found at %s; CVE lookups disabled (run `wess sync-cache`)", db_path)
        return None
    try:
        return CveDatabase(db_path)
    except Exception as e:  # any sqlite failure degrades to no CVE data
        log.warning("CVE cache at %s is unusable (%s); CVE lookups disabled", db_path, e)
        return None


__all__ = ["VulnMatcher", "fingerprint_header", "open_cve_db"]
