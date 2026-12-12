"""Shared feed parsing helpers: version ranges, CVSS/severity, CWE, references.

The parsing half every feed mapper and the sync loops draw on: the GitHub
``Link``/range parsers, the OSV range bounds, severity→score, the NVD CVSS
pick, first-CWE extraction, and the ranked-reference URL pickers.  Pure
functions over feed payloads — no I/O, no ``self``.
"""

from __future__ import annotations

import re
from typing import Any


def _parse_link_next(link_header: str) -> str | None:
    """Extract the ``rel="next"`` URL from a GitHub ``Link`` header."""
    if not link_header:
        return None
    for part in link_header.split(","):
        if 'rel="next"' in part:
            url = part.split(";")[0].strip()
            return url.removeprefix("<").removesuffix(">")
    return None


#: GitHub Advisory REST ecosystem tokens → the OSV ecosystem spellings the
#: cache keys ``product`` on (``"<ecosystem>/<package>"``).  The two package
#: feeds describe the same packages with different vocabularies — GitHub's
#: registry tokens vs OSV's canonical directory names (verified against the
#: advisory-database's supported-ecosystem list and the OSV dump's
#: ``ecosystems.txt``) — and without this map the same package-CVE never
#: collides on the ``(cve_id, product)`` upsert key, so the cross-feed source
#: accumulation and COALESCE enrichment stay dead and the cache holds
#: duplicate rows.  Tokens with no verified OSV counterpart (e.g. ``swift``)
#: pass through unchanged.  Caches written before this map keep the old
#: spellings; a ``wess sync-cache --fresh`` re-sync clears the transient
#: duplicates.
_GITHUB_ECOSYSTEM_TO_OSV = {
    "actions": "GitHub Actions",
    "composer": "Packagist",
    "erlang": "Hex",
    "go": "Go",
    "maven": "Maven",
    "npm": "npm",
    "nuget": "NuGet",
    "pip": "PyPI",
    "pub": "Pub",
    "rubygems": "RubyGems",
    "rust": "crates.io",
}


def _parse_github_range(raw: str) -> tuple[str, str, bool]:
    """Parse a GitHub ``vulnerable_version_range`` string.

    Returns ``(version_min, version_max, version_max_inclusive)``.  The
    upper bound is exclusive by default; ``version_max_inclusive`` is set
    when the bound came from a ``<=`` or ``=`` constraint.

    Supported forms:
      - ``*``                → ("", "", False)  (all versions)
      - ``= 1.2.3``          → ("1.2.3", "1.2.3", True)  (exact)
      - ``>= 1.2.3 < 2.0.0`` → ("1.2.3", "2.0.0", False)
      - ``>= 1.2.3, < 2.0.0`` → ("1.2.3", "2.0.0", False)  (comma-separated,
        as returned by the GitHub Advisory API)
      - ``>= 1.2.3, <= 2.0.0`` → ("1.2.3", "2.0.0", True)
      - ``>= 1.2.3``         → ("1.2.3", "", False)
      - ``> 1.2.3``          → ("1.2.3", "", False)  — ``>`` is treated as
        ``>=``: the cache's lower bound is always inclusive
      - ``< 2.0.0``          → ("", "2.0.0", False)
      - ``<= 2.0.0``         → ("", "2.0.0", True)
    """
    raw = raw.strip()
    if raw in ("", "*"):
        return "", "", False

    # The API separates multiple constraints with ", " — drop the commas so
    # they don't stick to version tokens ("0.4.4,").
    tokens = raw.replace(",", " ").split()
    version_min = ""
    version_max = ""
    version_max_inclusive = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in (">=", ">", "<=", "<", "="):
            if i + 1 < len(tokens):
                ver = tokens[i + 1]
                if tok == ">=" or tok == ">":
                    version_min = ver
                elif tok == "<=":
                    version_max = ver
                    version_max_inclusive = True
                elif tok == "<":
                    version_max = ver
                    version_max_inclusive = False
                elif tok == "=":
                    version_min = ver
                    version_max = ver
                    version_max_inclusive = True
                i += 2
                continue
        elif re.match(r"^\d", tok):
            version_min = tok
            version_max = tok
            version_max_inclusive = True
        i += 1

    return version_min, version_max, version_max_inclusive


def _osv_range_bounds(ranges: list[Any]) -> tuple[str, str, bool, str] | None:
    """Extract ``(version_min, version_max, version_max_inclusive, fixed_version)``
    from an OSV affected entry's ``ranges``.

    The first range carrying version events decides — ranges of type
    ``GIT`` name commits rather than versions and are skipped: its first
    ``introduced`` event is the inclusive lower bound (``"0"``, the OSV
    spelling of "since the beginning of the ecosystem", means unbounded
    below), its first ``fixed`` event the exclusive upper bound (also
    returned as ``fixed_version``), or its first ``last_affected`` event
    an inclusive upper bound when no fix exists.  Later events of the same
    range (re-opened or branched versions) do not widen the single range
    the cache stores per row.

    Returns ``None`` when no range carries version events — discrete
    ``versions``-only or commit-only records, which the cache's range
    model cannot represent.
    """
    for rng in ranges:
        if not isinstance(rng, dict) or rng.get("type") == "GIT":
            continue
        version_min = ""
        version_max = ""
        version_max_inclusive = False
        fixed_version = ""
        has_min = False
        has_max = False
        for event in rng.get("events") or []:
            if not isinstance(event, dict):
                continue
            introduced = event.get("introduced")
            if isinstance(introduced, str) and introduced and not has_min:
                version_min = "" if introduced == "0" else introduced
                has_min = True
            fixed = event.get("fixed")
            if isinstance(fixed, str) and fixed and not has_max:
                version_max = fixed
                fixed_version = fixed
                has_max = True
            last_affected = event.get("last_affected")
            if isinstance(last_affected, str) and last_affected and not has_max:
                version_max = last_affected
                version_max_inclusive = True
                has_max = True
        if has_min or has_max:
            return version_min, version_max, version_max_inclusive, fixed_version
    return None


def _severity_to_score(severity: str) -> float | None:
    """Map a feed severity label (GitHub / OSV ``database_specific``) to a
    representative CVSS score.
    """
    mapping = {
        "CRITICAL": 9.0,
        "HIGH": 7.5,
        "MODERATE": 5.0,
        "MEDIUM": 5.0,
        "LOW": 3.0,
    }
    return mapping.get(severity.upper())


def _pick_nvd_cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    """Pull ``(score, severity, vector)`` out of an NVD ``metrics`` object.

    The API 2.0 metric entries carry ``baseScore`` / ``baseSeverity`` /
    ``vectorString`` inside ``cvssData`` (for CVSS v2 the severity sits on
    the wrapper instead).  A ``type: "Primary"`` entry wins over other
    analysts' submissions; the newest CVSS version the CVE carries wins
    overall.
    """
    # Newest CVSS version first, matching the docstring's contract.
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or entry.get("baseSeverity")
        vector = data.get("vectorString")
        return (
            float(score) if isinstance(score, (int, float)) else None,
            severity if isinstance(severity, str) else None,
            vector if isinstance(vector, str) else None,
        )
    return None, None, None


#: A real CWE id (``NVD-CWE-Other`` / ``NVD-CWE-noinfo`` do not match).
_CWE_ID_RE = re.compile(r"CWE-\d+")


def _first_nvd_cwe(weaknesses: list[dict[str, Any]]) -> str | None:
    """First ``CWE-<n>`` id from an NVD ``weaknesses`` list, if any."""
    for weakness in weaknesses:
        for desc in weakness.get("description") or []:
            value = desc.get("value")
            # isinstance guard, matching the OSV twin: a non-string value
            # (malformed feed) must not crash the extraction.
            if isinstance(value, str) and _CWE_ID_RE.fullmatch(value):
                return value
    return None


def _first_osv_cwe(database_specific: dict[str, Any]) -> str | None:
    """First real ``CWE-<n>`` id from an OSV record's ``database_specific``.

    GHSA-sourced records carry ``cwe_ids`` (a list); other ecosystems use
    a singular ``cwe`` string.  Values that do not match ``CWE-<n>``
    are placeholders and ignored (same rule as :func:`_first_nvd_cwe`).
    """
    cwes = database_specific.get("cwe_ids")
    if isinstance(cwes, list):
        for cwe in cwes:
            if isinstance(cwe, str) and _CWE_ID_RE.fullmatch(cwe):
                return cwe
    cwe = database_specific.get("cwe")
    if isinstance(cwe, str) and _CWE_ID_RE.fullmatch(cwe):
        return cwe
    return None


#: Reference URLs kept per cached CVE are capped by the engine config
#: (``sync.max_feed_references``), injected by :class:`CveSync`.  NVD lists
#: every submitting source's copy of a URL (dozens for some CVEs); exploit /
#: patch / vendor-advisory links are ranked first and the rest trimmed to
#: the cap so the cache stays compact.
_RANKED_REFERENCE_TAGS = frozenset({"Exploit", "Patch", "Vendor Advisory"})


def _ranked_reference_urls(references: list[dict[str, Any]], max_references: int) -> tuple[str, ...]:
    """Dedupe NVD reference URLs (first occurrence wins), ranked URLs first, capped."""
    ranked: list[str] = []
    plain: list[str] = []
    seen: set[str] = set()
    for ref in references:
        url = ref.get("url", "")
        if not url or url in seen:
            continue
        seen.add(url)
        if _RANKED_REFERENCE_TAGS & set(ref.get("tags") or []):
            ranked.append(url)
        else:
            plain.append(url)
    return tuple((ranked + plain)[:max_references])


#: Reference types ranked ahead of the rest for OSV records (patch and
#: advisory links first — the OSV counterpart of NVD's
#: Exploit/Patch/Vendor-Advisory ranking).
_RANKED_OSV_REFERENCE_TYPES = frozenset({"FIX", "ADVISORY"})


def _osv_reference_urls(references: list[Any], max_references: int) -> tuple[str, ...]:
    """Dedupe OSV reference URLs (first occurrence wins), FIX/ADVISORY first, capped.

    Mirrors :func:`_ranked_reference_urls`: the same *max_references* cap,
    ranked links first, the rest in
    feed order.
    """
    ranked: list[str] = []
    plain: list[str] = []
    seen: set[str] = set()
    for ref in references:
        if not isinstance(ref, dict):
            continue
        url = ref.get("url", "")
        if not isinstance(url, str) or not url or url in seen:
            continue
        seen.add(url)
        if ref.get("type") in _RANKED_OSV_REFERENCE_TYPES:
            ranked.append(url)
        else:
            plain.append(url)
    return tuple((ranked + plain)[:max_references])
