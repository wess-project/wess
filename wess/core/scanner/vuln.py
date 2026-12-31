"""Vulnerability matcher: header fingerprinting, suspicious-path
matching, IDOR surface detection, offline CVE lookup, and JS library CVE
matching.

Four independent checks run over the captured :class:`~wess.core.network.NetworkRecord`
list:

1. **Header fingerprinting** - every configured fingerprint header
   (``Server``, ``X-Powered-By``, ``X-AspNet-Version``) on every response
   is parsed with the product/version extraction regexes. A parsed
   product+version yields one ``vuln_header`` finding describing what was
   detected.
2. **CVE lookup** - each fingerprinted product is resolved to the ordered
   candidate product strings it can stand for via
   :meth:`CveDatabase.resolve_candidates` and looked up with
   :meth:`CveDatabase.lookup_cves` across all of them; rows sharing a CVE
   id merge into one finding. Matching CVEs yield ``cve_match`` findings
   (severity from the CVE's ``severity_label`` normalised onto the
   canonical scale, falling back to the CVSS score). Versions adjacent to
   the vulnerable range (±1 patch) yield a lower-confidence ``info``
   finding instead.
3. **Suspicious paths** - every request URL path is matched
   case-insensitively against the configured ``suspicious_paths`` regex
   list; a hit yields a ``vuln_path`` finding.
4. **IDOR references** - every request URL is checked for direct object
   references: a purely numeric path segment (unless a pagination word
   precedes it) or a query parameter with a configured reference name
   carrying a predictable value (digits or a short opaque token —
   unguessable identifiers such as UUIDs and hashes never fire); request
   bodies are checked the same way - a JSON body (nested objects and
   arrays included) or a form-encoded body contributes its
   identifier-named parameters. A hit yields an ``idor_reference``
   finding; requests sharing an endpoint shape fold into one finding.

A fifth pass, :meth:`VulnMatcher.match_libraries`, runs over the JS
library inventory instead of network records: every entry is resolved
against the same cache as the npm package the OSV and GitHub feeds key
their advisories by (``npm/<name>``), and in-range versions yield
``cve_match`` findings.

The CVE lookups run over whatever :class:`~wess.db.models.CveDatabase` the
scan hands the matcher: the synced file cache (``wess scan --offline``) or
the in-memory cache an online scan seeds from live feed queries
(:mod:`wess.db.online`). A missing, corrupt or unreachable CVE source
degrades gracefully: header and path findings still emit, CVE lookups
return nothing.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass, replace
from urllib.parse import parse_qsl, urlsplit

from wess.config.engine_models import FindingScoring, NetworkEngine, RiskMapping
from wess.core.cve import CveDetail
from wess.core.findings import Finding, normalize_severity, severity_rank
from wess.core.network import NetworkRecord
from wess.core.scanner.body_params import iter_body_params
from wess.core.scanner.libraries import Library
from wess.db.models import CveDatabase, CveRow
from wess.utils.logging import get_logger

log = get_logger("vuln")

#: Product/version extraction from Server-style headers.
_FINGERPRINT_RE = re.compile(r"(\w[\w.-]*)/(\d+\.\d+[\w.]*)")
#: Spaced values like ``Drupal 9.5.11`` / ``Joomla! 4.2.7`` (X-Generator).
_SPACED_RE = re.compile(r"([A-Za-z][\w.-]*)!?\s+(\d+\.\d+[\w.]*)")
#: Parenthesised values like ``Jetty(9.4.9.v20180320)`` (Server).
_PAREN_RE = re.compile(r"([A-Za-z][\w.-]*)\((\d+\.\d+[\w.]*)\)")
#: Any dotted version, for headers whose *name* identifies the product.
_VERSION_RE = re.compile(r"\d+\.\d+[\w.]*")
#: A purely numeric path segment: a direct object reference (``/users/1001``).
_IDOR_NUMERIC_SEGMENT_RE = re.compile(r"^\d{1,9}$")
#: Nesting bound for JSON request bodies: objects and arrays below the top
#: level are walked this many levels deep — the JS walker's JSON leaf
#: bound (``adapter.py``) applied to captured bodies.
_IDOR_BODY_DEPTH = 3


def _normalize_idor_name(name: str) -> str:
    """Fold a parameter name for comparison: lowercase, ``_`` and ``-``
    separators dropped — ``UserId``, ``user_id`` and ``USER-ID`` are the
    same reference name.  The configured list and a request's parameter
    names both go through it.
    """
    return name.lower().replace("_", "").replace("-", "")


@dataclass(frozen=True)
class _Fingerprint:
    """A product/version pair parsed out of a response header."""

    product: str
    version: str
    header_name: str
    header_value: str


@dataclass(frozen=True)
class _IdorFold:
    """One endpoint shape's folded IDOR references: the first record that
    carried them, their ``(descriptor, value)`` pairs, and how many captured
    requests share the shape."""

    record: NetworkRecord
    references: list[tuple[str, str]]
    count: int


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
    score bands below (a row with no score stays ``medium``).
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


#: Canonical feed order for accumulated ``source`` values — the order
#: :meth:`CveDatabase.upsert_cves` accumulates them in, too.
_SOURCE_ORDER = ("nvd", "github-advisory", "osv")


def _accumulate_sources(*sources: str) -> str:
    """The union of several rows' ``source`` tokens, in canonical feed order.

    Unknown tokens (none of the three feeds produce any today) keep their
    encounter order at the end rather than being dropped.
    """
    tokens: dict[str, None] = {}
    for source in sources:
        for token in source.split("+"):
            tokens.setdefault(token, None)
    ordered = [token for token in _SOURCE_ORDER if token in tokens]
    ordered.extend(token for token in tokens if token not in _SOURCE_ORDER)
    return "+".join(ordered)


def _merge_cve_row(first: CveRow, second: CveRow) -> CveRow:
    """Merge two rows of one CVE, the higher-CVSS row representing.

    The representative's product identity and severity label drive the
    finding (mixing labels across feeds would break label/score
    coherence); ``source`` accumulates in canonical feed order, the
    reference URLs union in encounter order, and the feed-specific
    enrichment fields (GHSA id, CWE, fixed version, CVSS vector, EPSS)
    fall back to whichever row cached them.
    """
    best, other = (second, first) if (second.cvss_score or 0.0) > (first.cvss_score or 0.0) else (first, second)
    return replace(
        best,
        source=_accumulate_sources(first.source, second.source),
        references=tuple(dict.fromkeys((*first.references, *second.references))),
        ghsa_id=best.ghsa_id or other.ghsa_id,
        cwe_id=best.cwe_id or other.cwe_id,
        cwe_name=best.cwe_name or other.cwe_name,
        fixed_version=best.fixed_version or other.fixed_version,
        cvss_vector=best.cvss_vector or other.cvss_vector,
        epss_score=best.epss_score if best.epss_score is not None else other.epss_score,
        epss_percentile=best.epss_percentile if best.epss_percentile is not None else other.epss_percentile,
    )


def _merge_cve_rows(rows: Sequence[CveRow]) -> list[CveRow]:
    """One row per ``cve_id``, in first-seen order.

    The same CVE can reach one token through several candidate products
    (an NVD ``"vendor product"`` row and a registry ``"ecosystem/name"``
    row of the same advisory, say): the cache's ``(cve_id, product)``
    upsert merge cannot dedup across those product spellings, so the
    matcher collapses them here — one finding per CVE, not one per feed.
    """
    merged: dict[str, CveRow] = {}
    for row in rows:
        first = merged.get(row.cve_id)
        if first is None:
            merged[row.cve_id] = row
        else:
            merged[row.cve_id] = _merge_cve_row(first, row)
    return list(merged.values())


class VulnMatcher:
    """Runs the vulnerability checks over captured network records."""

    def __init__(
        self,
        config: NetworkEngine,
        db: CveDatabase | None = None,
        *,
        risk_mapping: RiskMapping,
        scoring: FindingScoring,
        preview_limit: int,
    ) -> None:
        self._config = config
        self._db = db
        self._risk_mapping = risk_mapping
        self._scoring = scoring
        self._preview_limit = preview_limit
        self._path_patterns: list[tuple[str, re.Pattern[str]]] = []
        for pattern in config.suspicious_paths:
            try:
                # Case-insensitive by default: case variants ("/phpMyAdmin",
                # "/.ENV") are a trivial evasion of a case-sensitive list.
                self._path_patterns.append((pattern, re.compile(pattern, re.IGNORECASE)))
            except re.error as e:
                log.warning("invalid suspicious_paths pattern %r: %s", pattern, e)
        # IDOR surface detection state (see _match_idor): the reference names
        # folded through _normalize_idor_name, the pagination-word exclusions,
        # and the predictable-value shape — digits or a short opaque token,
        # the cap keeping unguessable identifiers (UUIDs, hashes, blobs) out.
        self._idor_names = frozenset(_normalize_idor_name(name) for name in config.idor_parameter_names)
        self._idor_exclusions = frozenset(word.lower() for word in config.idor_path_segment_exclusions)
        self._idor_value_re = re.compile(rf"[A-Za-z0-9][A-Za-z0-9._-]{{0,{config.idor_max_reference_length - 1}}}")

    # -- entry point ---------------------------------------------------------

    def match(self, records: list[NetworkRecord]) -> list[Finding]:
        """Run all checks and return the combined finding list."""
        findings: list[Finding] = []
        findings.extend(self._match_headers(records))
        findings.extend(self._match_paths(records))
        findings.extend(self._match_idor(records))
        return findings

    # -- header fingerprinting + CVE lookup ----------------------------------

    def header_fingerprints(self, records: list[NetworkRecord]) -> list[tuple[NetworkRecord, _Fingerprint]]:
        """The (record, fingerprint) pairs this matcher would report findings for.

        One pair per record whose *last* fingerprint-header value carries
        a product/version not yet seen — the deduped, authoritative set
        :meth:`_match_headers` turns into findings. The online CVE lookup
        (:mod:`wess.db.online`) consumes it to resolve exactly the
        products the match pass will query, before the pass runs.
        """
        pairs: list[tuple[NetworkRecord, _Fingerprint]] = []
        seen: set[tuple[str, str]] = set()
        for record in records:
            for header_name in self._config.fingerprint_headers:
                values = [h["value"] for h in record.response_header_list if h["name"].lower() == header_name.lower()]
                if not values:
                    value = record.response_headers.get(header_name.lower())
                    if value is None:
                        continue
                    values = [value]
                mapped = self._config.header_products.get(header_name.lower())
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
                        pairs.append((record, fp))
        return pairs

    def _match_headers(self, records: list[NetworkRecord]) -> list[Finding]:
        findings: list[Finding] = []
        for record, fp in self.header_fingerprints(records):
            findings.append(self._header_finding(record, fp))
            findings.extend(self._cve_findings(record, fp))
        return findings

    def _header_finding(self, record: NetworkRecord, fp: _Fingerprint) -> Finding:
        return Finding(
            finding_type="vuln_header",
            severity=self._scoring.vuln_header.severity,
            confidence=self._scoring.vuln_header.confidence,
            location=record.url,
            detail=f"Fingerprint detected: {fp.product}/{fp.version} (header {fp.header_name})",
            value_preview=fp.header_value[: self._preview_limit],
            matched_pattern=_FINGERPRINT_RE.pattern,
            source="network",
            risk=self._risk_mapping.describe("vuln_header"),
        )

    def _cve_findings(self, record: NetworkRecord, fp: _Fingerprint) -> list[Finding]:
        if self._db is None:
            return []
        candidates = self._db.resolve_candidates(fp.product)
        if not candidates:
            return []
        rows: list[CveRow] = []
        lookup_failed = False
        for product in candidates:
            try:
                rows.extend(self._db.lookup_cves(product, fp.version))
            except sqlite3.Error as e:  # corrupt/locked DB: degrade to no CVE findings
                lookup_failed = True
                log.warning("CVE lookup failed for %s/%s: %s", fp.product, fp.version, e)
        if not rows:
            if lookup_failed:
                # The exact-match queries failed and no candidate answered:
                # the adjacent pass would query the same untrustworthy
                # table — degrade to the header finding alone.
                return []
            # No exact match in any candidate: check for adjacent-version (±1 patch) hits.
            return self._adjacent_findings(record, fp, candidates)
        rows = _merge_cve_rows(rows)
        rows.sort(key=lambda r: (severity_rank(_severity_for(r)), -(r.cvss_score or 0)))
        return [
            Finding(
                finding_type="cve_match",
                severity=_severity_for(row),
                confidence=self._scoring.cve_match.confidence,
                location=record.url,
                detail=f"{fp.product}/{fp.version} is affected by {_cve_brief(row)}",
                value_preview=fp.header_value[: self._preview_limit],
                matched_pattern=row.product,
                source="network",
                risk=self._risk_mapping.describe("cve_match"),
                references=_cve_references(row),
                cve=CveDetail.from_row(row, row.product),
            )
            for row in rows
        ]

    def _adjacent_findings(self, record: NetworkRecord, fp: _Fingerprint, candidates: Sequence[str]) -> list[Finding]:
        if self._db is None:
            return []
        rows: list[CveRow] = []
        for product in candidates:
            try:
                rows.extend(self._db.lookup_product(product))
            except sqlite3.Error as e:
                log.warning("CVE product lookup failed for %s: %s", product, e)
        adjacent = [row for row in rows if _is_adjacent(row, fp.version)]
        return [
            Finding(
                finding_type="cve_match",
                severity=self._scoring.cve_match_adjacent.severity,
                confidence=self._scoring.cve_match_adjacent.confidence,
                location=record.url,
                detail=(
                    f"{fp.product}/{fp.version} is adjacent to the vulnerable range of "
                    f"{_cve_brief(row)} (±1 patch); verify manually"
                ),
                value_preview=fp.header_value[: self._preview_limit],
                matched_pattern=row.product,
                source="network",
                risk=self._risk_mapping.describe("cve_match"),
                references=_cve_references(row),
                cve=CveDetail.from_row(row, row.product),
            )
            for row in _merge_cve_rows(adjacent)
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
            except sqlite3.Error as e:  # corrupt/locked DB: degrade to no CVE findings
                log.warning("CVE lookup failed for %s/%s: %s", product, lib.version, e)
                continue
            if not rows:
                continue
            rows.sort(key=lambda r: (severity_rank(_severity_for(r)), -(r.cvss_score or 0)))
            findings.extend(
                Finding(
                    finding_type="cve_match",
                    severity=_severity_for(row),
                    confidence=self._scoring.cve_match.confidence,
                    location=lib.source_url,
                    detail=f"{lib.name}@{lib.version} is affected by {_cve_brief(row)}",
                    value_preview=f"{lib.name}@{lib.version}"[: self._preview_limit],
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
                            severity=self._scoring.vuln_path.severity,
                            confidence=self._scoring.vuln_path.confidence,
                            location=record.url,
                            detail=(f"Request to suspicious path matched pattern {pattern!r} (status {record.response_status})"),
                            value_preview=path[: self._preview_limit],
                            matched_pattern=pattern,
                            source="network",
                            risk=self._risk_mapping.describe("vuln_path"),
                        )
                    )
                    break  # one finding per record, first matching pattern wins
        return findings

    # -- IDOR surface detection ----------------------------------------------

    @staticmethod
    def _idor_path_shape(url: str) -> str:
        """The URL's path with every numeric segment folded to ``{id}``.

        The endpoint shape the fold key compares: ``/users/1001`` and
        ``/users/1002`` are the same shape — one reference surface.
        """
        segments = [segment for segment in urlsplit(url).path.split("/") if segment]
        folded = "/".join("{id}" if _IDOR_NUMERIC_SEGMENT_RE.match(segment) else segment for segment in segments)
        return "/" + folded

    def _idor_references(self, url: str) -> list[tuple[str, str]]:
        """The direct object references in *url*: ``(descriptor, value)`` pairs.

        Two shapes fire:

        - a purely numeric path segment (``/users/1001``), unless the
          segment before it is a pagination word (``/page/2``);
        - a query parameter whose name is a configured reference name and
          whose value looks predictable — digits or a short opaque token
          (a UUID or hash is unguessable by design and never fires).

        One pair per descriptor, the first value seen winning (a repeated
        parameter is one reference surface).  Non-http(s) URLs (``blob:``,
        ``data:``, ``about:``) carry no meaningful reference and return
        nothing.
        """
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            return []
        segments = [segment for segment in parsed.path.split("/") if segment]
        references: dict[str, str] = {}
        for index, segment in enumerate(segments):
            if not _IDOR_NUMERIC_SEGMENT_RE.match(segment):
                continue
            # A numeric segment right after a pagination word is a page
            # number, not an object reference.
            if index > 0 and segments[index - 1].lower() in self._idor_exclusions:
                continue
            references.setdefault("numeric path segment", segment)
        for name, value in parse_qsl(parsed.query, keep_blank_values=True):
            if not value or _normalize_idor_name(name) not in self._idor_names:
                continue
            if self._idor_value_re.fullmatch(value):
                references.setdefault(f"query parameter '{name}'", value)
        return list(references.items())

    def _idor_body_references(self, body: str, content_type: str = "") -> list[tuple[str, str]]:
        """The direct object references in a request body: ``(descriptor,
        value)`` pairs.

        The shared body parser (:func:`~wess.core.scanner.body_params.iter_body_params`)
        contributes the body's scalar parameters — nested JSON objects
        and arrays included (the descriptor carries the dotted path,
        ``user.id``), XML leaf elements included (the ``<`` sniff, the
        path carries the root element), ``multipart/form-data`` fields
        included (the request Content-Type names the boundary) — and the
        same guards as the URL pass apply: an identifier-named parameter
        with a predictable value fires, an unguessable one never does.
        Anything else — malformed JSON or XML, a plain-text body, an
        empty one — returns nothing.
        """
        references: dict[str, str] = {}
        for path, value in iter_body_params(body, _IDOR_BODY_DEPTH, content_type):
            leaf = path.rsplit(".", 1)[-1]
            if _normalize_idor_name(leaf) not in self._idor_names:
                continue
            if self._idor_value_re.fullmatch(value):
                references.setdefault(f"body parameter '{path}'", value)
        return list(references.items())

    def _match_idor(self, records: list[NetworkRecord]) -> list[Finding]:
        """Report the direct object references in the captured requests.

        One finding per endpoint shape: the references of every record
        sharing a shape — the path with numeric segments folded to ``{id}``
        plus the same set of reference descriptors — fold into the first
        record's finding, which names how many captured requests carried
        them: a page fetching ``/users/1001`` … ``/users/1050`` reports one
        reference surface, not fifty.  URL references (numeric path
        segments, query parameters) and body references (JSON or
        form-encoded parameters) fold separately — the descriptors name
        their channel, so the two never merge — and the detail says which
        channel the references ride.  The finding's location is the first
        record's URL; the detail names each descriptor with the first value
        seen for it and the record's status code.
        """
        folds: dict[tuple[str, tuple[str, ...]], _IdorFold] = {}
        for record in records:
            body_refs = self._idor_body_references(record.request_body_preview, record.request_headers.get("content-type", ""))
            for references in (self._idor_references(record.url), body_refs):
                if not references:
                    continue
                key = (self._idor_path_shape(record.url), tuple(sorted(descriptor for descriptor, _ in references)))
                if key in folds:
                    folds[key] = replace(folds[key], count=folds[key].count + 1)
                else:
                    folds[key] = _IdorFold(record=record, references=references, count=1)
        findings: list[Finding] = []
        for fold in folds.values():
            # Descriptors name their channel ("query parameter …" / "body
            # parameter …"), so a fold never mixes URL and body references.
            channel = "request body" if fold.references[0][0].startswith("body parameter") else "request URL"
            detail = f"Direct object reference in {channel}: " + ", ".join(
                f"{descriptor}='{value}'"
                if descriptor.startswith(("query parameter", "body parameter"))
                else f"{descriptor} '{value}'"
                for descriptor, value in fold.references
            )
            detail += f" (status {fold.record.response_status})"
            if fold.count > 1:
                detail += f" — {fold.count} captured requests share this endpoint shape"
            findings.append(
                Finding(
                    finding_type="idor_reference",
                    severity=self._scoring.idor_reference.severity,
                    confidence=self._scoring.idor_reference.confidence,
                    location=fold.record.url,
                    detail=detail,
                    value_preview=fold.references[0][1][: self._preview_limit],
                    matched_pattern="; ".join(descriptor for descriptor, _ in fold.references),
                    source="network",
                    risk=self._risk_mapping.describe("idor_reference"),
                )
            )
        return findings


__all__ = ["VulnMatcher", "fingerprint_header"]
