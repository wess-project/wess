"""Cross-surface post-processing for the storage audit: value-preview dedup,
persistent-storage elevation, storage↔network correlation, network-side JWT
analysis, request-URL query scanning, request-header secret scanning,
request-body secret scanning, and third-party domain marking.

The probes and the cookie audit
each report findings with their own location; the same secret can surface on
several surfaces at once (a token in localStorage, the same token in a
cookie, the same token riding an Authorization header).  This module folds

- :func:`dedup_findings` — findings of the value-carrying types
  (``storage_secret``, ``token_analysis``, and the escape types) whose value previews are equal are
  the same value on several surfaces: the group collapses to its
  best-evidenced member (most severe, ties to higher confidence), the
  folded finding carries the group's highest confidence, and the other
  members are named in the keeper's detail as cross-references.  The
  preview IS the fingerprint — the ≤ preview_limit-char value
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
- :func:`scan_request_headers` — every captured request header value runs
  through the same tiers: the key/value/opaque tiers are rewritten to
  ``header_secret`` (a secret riding a request header is not storage), a
  decodable JWT is left to the token-analysis tier — a malformed
  JWT-look-alike runs the generic tiers — and a demoted placeholder keeps
  ``secret_placeholder``.  The excluded header names — the ``cookie``
  header and browser-generated noise — are skipped.
- :func:`scan_request_bodies` — every captured request body's parameters
  (JSON scalars, nested included; XML leaves; form fields; multipart
  fields) run through the same tiers:
  the key/value/opaque tiers are rewritten to ``body_secret`` (a secret
  riding a request body is not storage), a JWT keeps ``token_analysis`` —
  the body scan runs the token tier itself, no separate pass covers
  bodies — and a demoted placeholder keeps ``secret_placeholder``.  A
  ``(parameter path, value)`` pair seen once is not re-scanned: the same
  value in the same parameter across records is one observation.
- :func:`mark_third_party_findings` — sets each finding's ``third_party``
  flag from its location: a finding located at another domain's URL (the
  network findings) or carrying a cross-origin frame's ``@<origin>`` suffix
  is third-party; every other location describes the scanned page's own
  context.

All passes return new lists; :class:`~wess.core.findings.Finding` is
frozen, so annotations go through :func:`dataclasses.replace`.
"""

from __future__ import annotations

import time
from collections.abc import Collection, Iterable
from dataclasses import replace
from typing import Any
from urllib.parse import parse_qsl, urlparse

from wess.core.findings import Finding, severity_rank
from wess.core.locations import finding_origin, host_of, is_durable_bucket, is_third_party
from wess.core.network import NetworkRecord
from wess.core.scanner.body_params import iter_body_params
from wess.core.scanner.secret_match import RawFinding, SecretMatch, SecretMatcher

#: Finding types whose value preview identifies the value they carry: dedup
#: and correlation only fold these.  Posture, flag, and registration
#: findings carry no value and pass through untouched.  The escape surfaces
#: (beacon, cross-tab, wildcard postMessage) and the request-URL query scan
#: (``url_secret``) join: a beacon payload, a broadcast message, or a URL
#: parameter carrying the same value is the same secret leaving by a
#: different route — folded, not re-reported.  ``body_secret`` joins too:
#: its location names the body parameter, but correlation searches request
#: headers — a body value found in a header also rides one, a genuine
#: cross-surface signal, not the finding's own observation.  ``header_secret``
#: stays out: its location names the header the value was observed in, so
#: folding or correlating it against request headers would annotate a
#: finding with its own observation (the cookie-skip rule's logic, one step
#: earlier); the scan's seen-set already reports each (header, value) pair
#: once.
VALUE_TYPES = frozenset(
    {
        "storage_secret",
        "token_analysis",
        "beacon_exposure",
        "cross_tab_leak",
        "wildcard_postmessage",
        "url_secret",
        "body_secret",
    }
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
) -> list[RawFinding]:
    """Decode JWT-shaped values in captured request headers; return raw findings.

    Per record, per request header value: :meth:`SecretMatcher.analyze_jwt`
    — the Python mirror of the in-browser ``analyzeJwt``.  A token in a
    request header is a ``token_analysis`` finding at ``network:<header>``
    (Playwright lowercases header names, so a Bearer token reads
    ``network:authorization``), source ``network``, no ``risk`` key (the
    SecretScanner adapter injects it).  The seen-set keys on ``(header name,
    preview)``: the same token in the same header across records is reported
    once; different headers keep their own findings.  *now* overrides the
    expiry clock (tests); ``None`` means ``time.time()``.
    """
    clock = time.time() if now is None else now
    findings: list[RawFinding] = []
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


def scan_url_query_params(records: Iterable[NetworkRecord], matcher: SecretMatcher, now: float | None = None) -> list[RawFinding]:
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
    findings: list[RawFinding] = []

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


def scan_request_headers(
    records: Iterable[NetworkRecord], matcher: SecretMatcher, exclusions: Collection[str]
) -> list[RawFinding]:
    """Secret-match every captured record's request header values.

    Each header value runs through the same tiers as the in-browser probes'
    value matching (as :func:`scan_url_query_params` does for URL query
    strings): the key/value/opaque tiers are rewritten to the
    ``header_secret`` type — a secret riding a request header is not
    storage — and a demoted placeholder keeps ``secret_placeholder``.  A
    value carrying a decodable JWT is skipped: the token-analysis tier
    (:func:`analyze_network_tokens`) owns JWT semantics, and the generic
    tiers' entropy reading of the same string would double-report it.  A
    JWT-shaped value that fails the decode gate — truncated, corrupted, or
    never a JWT — is not owned by the token tier, and the generic tiers
    run on it.
    *exclusions* (``network.request_header_scan_exclusions``: the cookie
    header — the cookie surface owns cookie values — plus browser-generated
    headers) are skipped case-insensitively.  Locations are
    ``network:<header>`` (Playwright lowercases header names); a
    ``(header name, value)`` pair seen in one record is not re-scanned for
    another — the same value in the same header across records is one
    observation.
    """
    excluded = {name.lower() for name in exclusions}
    findings: list[RawFinding] = []
    seen: set[tuple[str, str]] = set()
    for record in records:
        for name, value in record.request_headers.items():
            if name.lower() in excluded or (name, value) in seen:
                continue
            if matcher.contains_decodable_jwt(value):
                continue
            seen.add((name, value))
            for match in matcher.match(name, value):
                # A placeholder keeps its own type (the URL-scan rule): the
                # demotion is the finding's semantics, not the channel.
                keep = match.finding_type == "secret_placeholder"
                findings.append(
                    {
                        "finding_type": match.finding_type if keep else "header_secret",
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


def scan_request_bodies(records: Iterable[NetworkRecord], matcher: SecretMatcher, now: float | None = None) -> list[RawFinding]:
    """Secret-match every captured request body's parameters.

    Each body's scalar parameters — JSON leaves, nested objects and arrays
    included (the parameter path is dotted, ``user.id``); XML leaf
    elements (the ``<`` sniff, paths dotted, namespace URIs stripped);
    form fields; ``multipart/form-data`` fields (the request Content-Type
    names the boundary) — run through the same tiers as
    :func:`scan_request_headers`: the
    key/value/opaque tiers are rewritten to the ``body_secret`` type (a
    secret riding a request body is not storage), a JWT keeps
    ``token_analysis`` — the body scan runs the token tier itself, no
    separate pass covers bodies — and a demoted placeholder keeps
    ``secret_placeholder``.  A decodable JWT skips the generic tiers
    (the header scan's rule): their entropy reading of the same string
    would double-report the token.  A JWT-shaped value that fails the
    decode gate runs them — the token tier owns decodable tokens, not
    malformed look-alikes.  Locations are ``network:body:<param>``
    — the parameter path, never the value; a ``(parameter path, value)``
    pair seen once is not re-scanned — the same value in the same
    parameter across records is one observation.  *now* overrides the JWT
    expiry clock (tests).
    """
    findings: list[RawFinding] = []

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

    seen: set[tuple[str, str]] = set()
    for record in records:
        content_type = record.request_headers.get("content-type", "")
        for path, value in iter_body_params(record.request_body_preview, content_type=content_type):
            if (path, value) in seen:
                continue
            seen.add((path, value))
            location = f"network:body:{path}"
            if not matcher.contains_decodable_jwt(value):
                for match in matcher.match(path, value):
                    # A placeholder keeps its own type (the URL-scan rule):
                    # the demotion is the finding's semantics, not the channel.
                    keep = match.finding_type == "secret_placeholder"
                    emit(match, location, None if keep else "body_secret")
            for match in matcher.analyze_jwt(value, now):
                emit(match, location)
    return findings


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
    target_host = host_of(target_url)
    if target_host is None:
        return list(findings)
    result: list[Finding] = []
    for finding in findings:
        if is_third_party(finding.location, target_host):
            result.append(replace(finding, third_party=True))
        else:
            result.append(finding)
    return result


#: One step up the canonical severity scale for a persistence elevation;
#: ``critical`` is absent (it stays critical), and an unrecognized severity
#: is left unchanged.
_SEVERITY_ELEVATION = {"info": "low", "low": "medium", "medium": "high", "high": "critical"}

#: Detail suffix naming the elevation on an elevated finding.
_ELEVATION_NOTE = " (persistent storage: survives eviction and browser restarts)"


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
            and is_durable_bucket(finding.location)
            and finding_origin(finding.location, main_origin) in persisted_origins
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
