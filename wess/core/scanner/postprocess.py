"""Cross-surface post-processing for the storage audit: value-hash dedup,
storage↔network correlation, network-side JWT analysis, request-URL query
scanning, and third-party domain marking.

Phase 7 of the client-side storage audit.  The probes and the cookie audit
each report findings with their own location; the same secret can surface on
several surfaces at once (a token in localStorage, the same token in a
cookie, the same token riding an Authorization header).  This module folds

- :func:`dedup_findings` — findings of the value-carrying types
  (``storage_secret``, ``token_analysis``, and the escape types) whose value previews are equal are
  the same value on several surfaces: the group collapses to its
  best-evidenced member (most severe, ties to higher confidence), the
  folded finding carries the group's highest confidence, and the other
  members are named in the keeper's detail as cross-references.  The
  preview IS the fingerprint — the ≤ 80-char value
  prefix the privacy policy already allows to cross the IPC boundary — so
  dedup needs no hash of the full value and nothing extra leaves the browser.
- :func:`correlate_findings` — a stored value's preview that also appears in
  a captured request header is a stronger signal than either surface alone:
  the finding is annotated with the header it was observed in.  Cookie
  findings skip the ``cookie`` header itself (every cookie rides its own
  Cookie header — presence there is not a signal) but still check
  ``authorization``.
- :func:`analyze_network_tokens` — captured request headers are decoded for
  JWT-shaped values with the same engine as the storage probes' in-browser
  ``analyzeJwt``: a token in a request header is a ``token_analysis`` finding
  at ``network:<header>``.
- :func:`scan_url_query_params` — every captured http(s) record URL's query
  parameters run through the same matcher tiers as the in-browser probes'
  query matching: the key/value/opaque tiers are rewritten to ``url_secret``
  (a secret riding a URL is not storage), a JWT keeps ``token_analysis``, and
  a demoted placeholder keeps ``secret_placeholder``.
- :func:`mark_third_party_findings` — sets each finding's ``third_party``
  flag from its location: a finding located at another domain's URL (the
  network findings) or carrying a cross-origin frame's ``@<origin>`` suffix
  is third-party; every other location describes the scanned page's own
  context.

All passes return new lists; :class:`~wess.core.scanner.secret.Finding` is
frozen, so annotations go through :func:`dataclasses.replace`.
"""

from __future__ import annotations

import time
from collections.abc import Collection, Iterable
from dataclasses import replace
from typing import Any
from urllib.parse import parse_qsl, urlparse

from wess.core.network import NetworkRecord
from wess.core.scanner.secret import Finding, severity_rank
from wess.core.scanner.secret_match import SecretMatch, SecretMatcher

#: Finding types whose value preview identifies the value they carry: dedup
#: and correlation only fold these.  Posture, flag, and registration
#: findings carry no value and pass through untouched.  The escape surfaces
#: (beacon, cross-tab, wildcard postMessage) and the request-URL query scan
#: (``url_secret``) join: a beacon payload, a broadcast message, or a URL
#: parameter carrying the same value is the same secret leaving by a
#: different route — folded, not re-reported.
VALUE_TYPES = frozenset(
    {"storage_secret", "token_analysis", "beacon_exposure", "cross_tab_leak", "wildcard_postmessage", "url_secret"}
)


def _value_key(finding: Finding) -> tuple[str, str] | None:
    """The dedup key for *finding*: ``(finding_type, value_preview)``, or
    ``None`` when the finding carries no value."""
    if finding.finding_type not in VALUE_TYPES or not finding.value_preview:
        return None
    return (finding.finding_type, finding.value_preview)


def dedup_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Collapse same-value findings across surfaces; return the folded list.

    Findings whose ``(finding_type, value_preview)`` keys match are the same
    value reported from several locations.  Each group keeps its
    best-evidenced member — the most severe, ties broken by higher
    confidence, then by first seen — and the folded finding carries the
    group's highest confidence: every member describes the same value, so
    the strongest single observation stands for all of them.  Every other
    member is appended to the keeper's detail as ``" (also reported at:
    ...)"``, their locations sorted and deduplicated.  The keeper also
    inherits the
    ``third_party`` flag when any group member carries it: the merged finding
    represents the same value on every surface in the group, so a third-party
    surface makes the finding involve a third-party domain.  A group is
    emitted at its first appearance, so report order roughly follows capture
    order; findings without a value key pass through untouched.
    """
    groups: dict[tuple[str, str], list[Finding]] = {}
    for finding in findings:
        key = _value_key(finding)
        if key is not None:
            groups.setdefault(key, []).append(finding)

    result: list[Finding] = []
    emitted: set[tuple[str, str]] = set()
    for finding in findings:
        key = _value_key(finding)
        if key is None:
            result.append(finding)
            continue
        if key in emitted:
            continue
        emitted.add(key)
        group = groups[key]
        keeper = min(group, key=lambda f: (severity_rank(f.severity), -f.confidence))
        others = sorted({f.location for f in group if f is not keeper})
        changes: dict[str, Any] = {}
        if others:
            changes["detail"] = keeper.detail + " (also reported at: " + ", ".join(others) + ")"
        best = max(f.confidence for f in group)
        if best != keeper.confidence:
            changes["confidence"] = best
        if any(f.third_party for f in group):
            changes["third_party"] = True
        if changes:
            keeper = replace(keeper, **changes)
        result.append(keeper)
    return result


def correlate_findings(findings: Iterable[Finding], records: Collection[NetworkRecord]) -> list[Finding]:
    """Annotate stored values that also ride a captured request header.

    For every value-carrying finding, its preview is searched in the captured
    records' request header values (capture order); the first hit annotates
    the finding's detail with ``" (value also observed in a captured <header>
    request header)"``.  Cookie findings skip the ``cookie`` header itself —
    every cookie rides its own Cookie header, so presence there is not a
    signal — but still check ``authorization``.  Findings without a value key
    pass through untouched; one annotation per finding at most.
    """
    header_values: list[tuple[str, str]] = []
    for record in records:
        header_values.extend(record.request_headers.items())

    result: list[Finding] = []
    for finding in findings:
        if _value_key(finding) is None:
            result.append(finding)
            continue
        skip_cookie = finding.location.startswith("cookie:")
        hit: str | None = None
        for name, value in header_values:
            if skip_cookie and name.lower() == "cookie":
                continue
            if finding.value_preview in value:
                hit = name
                break
        if hit is None:
            result.append(finding)
        else:
            result.append(
                replace(
                    finding,
                    detail=finding.detail + f" (value also observed in a captured {hit} request header)",
                )
            )
    return result


def analyze_network_tokens(
    records: Collection[NetworkRecord],
    matcher: SecretMatcher,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Decode JWT-shaped values in captured request headers; return raw findings.

    Per record, per request header value: :meth:`SecretMatcher.analyze_jwt`
    — the Python mirror of the in-browser ``analyzeJwt``.  A token in a
    request header is a ``token_analysis`` finding at ``network:<header>``
    (Playwright lowercases header names, so a Bearer token reads
    ``network:authorization``), source ``network``, no ``risk`` key (the
    StorageScanner injects it).  The seen-set keys on ``(header name,
    preview)``: the same token in the same header across records is reported
    once; different headers keep their own findings.  *now* overrides the
    expiry clock (tests); ``None`` means ``time.time()``.
    """
    clock = time.time() if now is None else now
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for record in records:
        for name, value in record.request_headers.items():
            for match in matcher.analyze_jwt(value, clock):
                if (name, match.value_preview) in seen:
                    continue
                seen.add((name, match.value_preview))
                findings.append(
                    {
                        "finding_type": match.finding_type,
                        "severity": match.severity,
                        "confidence": match.confidence,
                        "location": f"network:{name}",
                        "detail": match.detail,
                        "value_preview": match.value_preview,
                        "matched_pattern": match.matched_pattern,
                        "source": "network",
                    }
                )
    return findings


def scan_url_query_params(
    records: Iterable[NetworkRecord], matcher: SecretMatcher, now: float | None = None
) -> list[dict[str, Any]]:
    """Secret-match every captured http(s) record URL's query parameters.

    Each parameter runs through the same tiers as the in-browser probes'
    query matching (the Cache API and escape probes): the matcher's
    key/value/opaque tiers are rewritten to the ``url_secret`` type — a
    secret riding a URL query string is not storage — while a JWT keeps
    ``token_analysis`` (the semantics outrank the channel it rode).
    Locations are the record URL with its query string replaced by the
    matched parameter's name (``<scheme>://<host><path>?<name>``): query
    values never enter a location, parameter names do.  Non-http(s)
    records (blob:, data:, about:) carry no meaningful query and are
    skipped, as are records without a query string.  *now* overrides the
    JWT expiry clock (tests).
    """
    findings: list[dict[str, Any]] = []

    def emit(match: SecretMatch, location: str, finding_type: str | None = None) -> None:
        findings.append(
            {
                "finding_type": finding_type or match.finding_type,
                "severity": match.severity,
                "confidence": match.confidence,
                "location": location,
                "detail": match.detail,
                "value_preview": match.value_preview,
                "matched_pattern": match.matched_pattern,
                "source": "network",
            }
        )

    for record in records:
        parsed = urlparse(record.url)
        if parsed.scheme not in ("http", "https") or not parsed.query:
            continue
        # Query values never enter a location — parameter names do (the
        # cache and escape probes' rule).  Userinfo is dropped: a URL's
        # credentials must not ride into a report location either.
        netloc = parsed.netloc.rsplit("@", 1)[-1]
        base = f"{parsed.scheme}://{netloc}{parsed.path}"
        for name, value in parse_qsl(parsed.query, keep_blank_values=True):
            location = base + "?" + name
            for match in matcher.match(name, value):
                # A placeholder keeps its own type (the token_analysis
                # rule): the demotion is the finding's semantics, not the
                # channel it rode.
                keep = match.finding_type == "secret_placeholder"
                emit(match, location, None if keep else "url_secret")
            for match in matcher.analyze_jwt(value, now):
                emit(match, location)
    return findings


def _host_of(url: str) -> str | None:
    """Lowercased hostname of *url*, or ``None`` when it does not parse as http(s)."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    return parsed.hostname.lower()


def _location_is_third_party(location: str, target_host: str) -> bool:
    """True when a finding's *location* points at a domain other than *target_host*.

    Three location shapes carry a domain:

    - an absolute http(s) URL — the network findings (``vuln_header``,
      ``vuln_path``, ``cve_match``) are located at the record URL, which may
      be a third-party server (a CDN, a font host, an analytics endpoint);
    - an ``@<origin>`` suffix — storage findings from cross-origin frames
      carry the frame's origin (e.g. ``localStorage:token@https://cdn.example``).
    - a ``beacon:`` prefix — the escape probe locates beacon findings at
      ``beacon:<url>``; the endpoint's host is compared like any network
      URL (a beacon to a third-party analytics endpoint involves that
      domain).  The ``beacon:`` check runs before the ``@`` suffix: the
      endpoint host is the escape destination even when a foreign frame
      fired the beacon.

    Every other location (JS paths, ``cookie:<name>``, ``sw:<scope>``,
    ``network:<header>``, ...) describes the scanned page's own context and
    stays first-party.
    """
    if location.startswith(("http://", "https://")):
        host = _host_of(location)
        return host is not None and host != target_host
    if location.startswith("beacon:"):
        host = _host_of(location[len("beacon:") :])
        return host is not None and host != target_host
    if "@" in location:
        host = _host_of(location.rsplit("@", 1)[1])
        return host is not None and host != target_host
    return False


def mark_third_party_findings(findings: Iterable[Finding], target_url: str) -> list[Finding]:
    """Set each finding's ``third_party`` flag against the scan target's domain.

    A finding is third-party when its location names a host other than the
    target's — compared case-insensitively and exactly, so subdomains and
    CDN domains count as third-party.  Findings are frozen: the flag is set
    through :func:`dataclasses.replace`, only for findings that flip to
    ``True``.  An unparseable *target_url* leaves every flag ``False`` — the
    config validator guarantees an absolute http(s) target, so this is the
    degenerate programmatic-misuse path, never a scan path.
    """
    target_host = _host_of(target_url)
    if target_host is None:
        return list(findings)
    result: list[Finding] = []
    for finding in findings:
        if _location_is_third_party(finding.location, target_host):
            result.append(replace(finding, third_party=True))
        else:
            result.append(finding)
    return result


#: Location prefixes of the quota-managed storage buckets: when the owning
#: origin holds the persistent bucket, secrets found under these prefixes
#: survive eviction and browser restarts.  Cookie, service-worker, push,
#: and network findings live outside the buckets and are never elevated.
_DURABLE_STORAGE_PREFIXES = ("localStorage:", "sessionStorage:", "indexeddb:", "cache:", "opfs:")

#: One step up the canonical severity scale for a persistence elevation;
#: ``critical`` is absent (it stays critical), and an unrecognized severity
#: is left unchanged.
_SEVERITY_ELEVATION = {"info": "low", "low": "medium", "medium": "high", "high": "critical"}

#: Detail suffix naming the elevation on an elevated finding.
_ELEVATION_NOTE = " (persistent storage: survives eviction and browser restarts)"


def _finding_origin(location: str, main_origin: str) -> str:
    """The origin a finding belongs to: its ``@<origin>`` suffix when present
    and http(s)-shaped, else *main_origin* (un-suffixed findings belong to
    the main frame's origin)."""
    if "@" in location:
        suffix = location.rsplit("@", 1)[1]
        if suffix.startswith(("http://", "https://")):
            return suffix
    return main_origin


def elevate_persistent_storage_secrets(
    findings: Iterable[Finding],
    persisted_origins: Collection[str],
    main_origin: str,
) -> list[Finding]:
    """Raise ``storage_secret`` severity one step when its origin is persistent.

    A persistent bucket survives eviction and browser restarts, so a secret
    stored there is long-lived and replayable — one canonical severity step
    above the same secret in best-effort storage (``critical`` stays
    ``critical``; the detail names the elevation).  Only the quota-managed
    buckets count (Web Storage, IndexedDB, Cache API, OPFS).  Runs before
    dedup: the elevated severity can change which folded member a same-value
    group keeps.
    """
    result: list[Finding] = []
    for finding in findings:
        if (
            finding.finding_type == "storage_secret"
            and finding.location.startswith(_DURABLE_STORAGE_PREFIXES)
            and _finding_origin(finding.location, main_origin) in persisted_origins
        ):
            elevated = _SEVERITY_ELEVATION.get(finding.severity)
            if elevated is not None:
                result.append(replace(finding, severity=elevated, detail=finding.detail + _ELEVATION_NOTE))
                continue
        result.append(finding)
    return result


__all__ = [
    "VALUE_TYPES",
    "analyze_network_tokens",
    "correlate_findings",
    "dedup_findings",
    "elevate_persistent_storage_secrets",
    "mark_third_party_findings",
]
