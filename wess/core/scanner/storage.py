"""Client-side storage audit (first surface: cookies).

The audit inspects what the site leaves in the scan's own browser context,
with the same matching engine that covers the JS object graph.  Cookies are
audited entirely on the Python side (:class:`wess.core.browser.BrowserController.cookies`
scopes ``context.cookies()`` to the scanned URL — HttpOnly cookies the page's
``document.cookie`` cannot see are still in view, but only cookies the browser
would actually send there, so every script-readability claim stays truthful),
so no JS probe is needed for this surface.

Two finding types leave this module (as raw finding dicts, the same wire
shape the JS matcher emits — :class:`StorageScanner` turns them into
:class:`~wess.core.scanner.secret.Finding` dataclasses):

* ``storage_secret`` — the cookie name matches ``secrets.key_patterns``
  and/or its value matches a value pattern (over the raw value and its
  decoded forms), is high-entropy under such a name, or is an opaque
  token-shaped high-entropy value under any name; severity and confidence
  are inherited from the match tier.
* ``cookie_flags`` — flag hygiene on a per-check basis (medium, confidence
  0.8): a credential-like cookie readable by page scripts (missing
  ``HttpOnly``), a missing ``Secure`` flag on an ``https`` target,
  ``SameSite=None`` (split into the plain cross-site case and the invalid
  ``SameSite=None``-without-``Secure`` combination), a ``SameSite``
  attribute the server never sent, an over-broad ``Domain`` scope, a
  remaining lifetime over ``cookie_max_lifetime_days``, CHIPS
  ``PartitionKey`` state, and ``__Host-``/``__Secure-`` prefix violations.
  The ``SameSite`` absence is read from the captured ``Set-Cookie`` header
  text: Chromium normalizes attribute-less cookies to ``Lax`` in
  ``context.cookies()``, so the jar cannot show the difference.

Privacy policy carries over from the walker: values cross (from the browser
to Python, and into findings) only as ≤ 80-char previews.  The audit is
read-only: it never writes, expires or deletes a cookie.

The detail line names the cookie's provenance — *server-set* when the name
was seen in a captured ``Set-Cookie`` response header, *script-set*
otherwise — and the ``document.cookie`` / ``cookieStore`` cross-check
classifies what page scripts can actually read.
"""

from __future__ import annotations

import time
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from playwright.async_api import Page

from wess.config.models import RiskMapping, SecretPatterns, StorageConfig
from wess.core.network import NetworkRecord
from wess.core.scanner.secret import Finding, SecretScanner
from wess.core.scanner.secret_match import SecretMatcher
from wess.utils.logging import get_logger

log = get_logger("storage")

#: Severity/confidence of a cookie-flag hygiene finding.
_FLAG_SEVERITY = "medium"
_FLAG_CONFIDENCE = 0.8

#: Reads the cookie names page scripts can see: the ``document.cookie``
#: string plus the Cookie Store API view (``cookieStore.getAll()``,
#: secure contexts only).  Both corroborate the script-readability
#: cross-check — ``context.cookies()`` stays the source of truth for
#: secrets and flags.
_SCRIPT_COOKIE_NAMES_JS = """
async () => {
    const names = new Set(
        (document.cookie || '')
            .split(';')
            .map((c) => c.trim().split('=')[0])
            .filter(Boolean),
    );
    if (typeof cookieStore !== 'undefined' && cookieStore && typeof cookieStore.getAll === 'function') {
        try {
            for (const c of await cookieStore.getAll()) names.add(c.name);
        } catch {
            // cookieStore can reject outside a secure context; document.cookie alone still counts.
        }
    }
    return Array.from(names);
}
"""


class StorageScanner:
    """Adapter: converts raw storage finding dicts into Finding dataclasses.

    Storage findings (the Python cookie audit here, later the in-browser
    probes for Web Storage / IndexedDB / Cache API / OPFS) use exactly the
    secret findings' wire shape, so conversion — malformed-entry skipping,
    ``risk`` lookup by finding type through the injected
    :class:`~wess.config.models.RiskMapping`, and the severity/confidence
    sort — is delegated to the one adapter that already implements it.
    """

    def __init__(self, risk_mapping: RiskMapping) -> None:
        self._delegate = SecretScanner(risk_mapping)

    def scan(self, raw_findings: list[dict[str, object]]) -> list[Finding]:
        return self._delegate.scan(raw_findings)


async def script_cookie_names(page: Page) -> list[str]:
    """Return the cookie names visible to page scripts.

    Reads the ``document.cookie`` string plus the Cookie Store API view
    (``cookieStore.getAll()``, present in secure contexts); a failed read
    (closed page, blocked context) yields an empty list: the
    script-readability cross-check then relies on the ``context.cookies()``
    flag alone, which is the pre-cross-check behaviour, not a scan failure.
    """
    try:
        names = await page.evaluate(_SCRIPT_COOKIE_NAMES_JS)
    except Exception as e:
        log.debug("script cookie read failed: %s", e)
        return []
    return [str(name) for name in names] if isinstance(names, list) else []


@dataclass(frozen=True)
class SetCookieObservations:
    """What the captured ``Set-Cookie`` response headers say about cookie names.

    ``seen``: every name that appeared in at least one ``Set-Cookie`` header
    during the scan — the server-set provenance signal.

    ``samesite_absent``: the subset of ``seen`` whose header lines never
    carried a ``SameSite=`` attribute.  Chromium normalizes attribute-less
    cookies to ``SameSite=Lax`` in ``context.cookies()``, so an explicit
    ``SameSite=Lax`` and a missing attribute are indistinguishable there —
    the header text is the only place the absence is observable.
    """

    seen: frozenset[str]
    samesite_absent: frozenset[str]


def inspect_set_cookie_headers(records: Collection[NetworkRecord]) -> SetCookieObservations:
    """Read server-set provenance and ``SameSite`` presence off the captured headers.

    ``response_header_list`` keeps the raw header entries (duplicate names
    included), so every ``Set-Cookie`` line counts; only the leading
    ``name=`` pair of each value matters for the name, and only the
    ``;``-separated attributes after it for ``SameSite`` (a cookie value
    cannot contain a raw ``;``).  A name counts as SameSite-present when
    *any* of its lines carried the attribute.  Header names and attribute
    names compare case-insensitively (Playwright lowercases header names;
    RFC 6266 attributes are case-insensitive).
    """
    seen: set[str] = set()
    samesite_present: set[str] = set()
    for record in records:
        for header in record.response_header_list:
            if header["name"].lower() != "set-cookie":
                continue
            parts = header["value"].split(";")
            name = parts[0].split("=", 1)[0].strip()
            if not name:
                continue
            seen.add(name)
            if any(part.strip().lower().startswith("samesite=") for part in parts[1:]):
                samesite_present.add(name)
    return SetCookieObservations(seen=frozenset(seen), samesite_absent=frozenset(seen - samesite_present))


def _finding(
    *,
    finding_type: str,
    severity: str,
    confidence: float,
    location: str,
    detail: str,
    value_preview: str,
    matched_pattern: str,
) -> dict[str, Any]:
    """One raw storage finding dict — the wire shape SecretScanner converts."""
    return {
        "finding_type": finding_type,
        "severity": severity,
        "confidence": confidence,
        "location": location,
        "detail": detail,
        "value_preview": value_preview,
        "matched_pattern": matched_pattern,
        "source": "storage",
    }


def audit_cookies(
    context_cookies: Collection[Mapping[str, Any]],
    js_cookie_names: Collection[str],
    observations: SetCookieObservations,
    target_url: str,
    storage_cfg: StorageConfig,
    secret_cfg: SecretPatterns,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Audit the cookies that affect the scanned URL; return raw finding dicts.

    *context_cookies* is Playwright's serialization of ``context.cookies([url])``
    (every cookie the browser would send to the scanned URL, HttpOnly
    included); *js_cookie_names* are the names page scripts expose (the
    ``document.cookie`` / ``cookieStore`` union); *observations* are what
    the captured ``Set-Cookie`` headers say — provenance and ``SameSite``
    presence, labels never gates.  The ``Secure`` check applies only when
    *target_url* is ``https`` — demanding the flag on a plain-HTTP target
    would flag cookies the browser could never transport with it.
    *now* overrides the clock for expiry math (tests); ``None`` means
    ``time.time()``.

    Pure function of its inputs (no Playwright objects), so it is unit-
    testable on plain dicts.
    """
    findings: list[dict[str, Any]] = []
    matcher = SecretMatcher(secret_cfg)
    js_names = set(js_cookie_names)
    parsed = urlparse(target_url)
    is_https = parsed.scheme == "https"
    host = parsed.hostname or ""
    clock = time.time() if now is None else now

    for cookie in context_cookies:
        name = str(cookie.get("name", ""))
        if not name:
            continue
        value = str(cookie.get("value", ""))
        scope = f"{cookie.get('domain', '')}{cookie.get('path', '/')}"
        provenance = "server-set" if name in observations.seen else "script-set"
        location = f"cookie:{name}"

        for match in matcher.match(name, value):
            findings.append(
                _finding(
                    finding_type="storage_secret",
                    severity=match.severity,
                    confidence=match.confidence,
                    location=location,
                    detail=f"{match.detail} ({provenance})",
                    value_preview=match.value_preview,
                    matched_pattern=match.matched_pattern,
                )
            )

        if not storage_cfg.cookie_check_flags:
            continue

        # The jar is scoped to the scanned URL, so a non-HttpOnly cookie
        # here is one the browser sends to the page: its scripts can read
        # it.  The script-cookie view corroborates: a cookie the jar flags
        # as HttpOnly that still shows up there is script-readable in
        # practice (jar inconsistency) — report it.
        script_readable = (not bool(cookie.get("httpOnly", False))) or name in js_names
        if script_readable and matcher.key_matches(name):
            findings.append(
                _finding(
                    finding_type="cookie_flags",
                    severity=_FLAG_SEVERITY,
                    confidence=_FLAG_CONFIDENCE,
                    location=location,
                    detail=(
                        f"Credential-like cookie '{name}' ({scope}) is readable by page scripts "
                        f"(missing HttpOnly) ({provenance})"
                    ),
                    value_preview="",
                    matched_pattern="missing_httponly",
                )
            )
        if is_https and not bool(cookie.get("secure", False)):
            findings.append(
                _finding(
                    finding_type="cookie_flags",
                    severity=_FLAG_SEVERITY,
                    confidence=_FLAG_CONFIDENCE,
                    location=location,
                    detail=f"Cookie '{name}' ({scope}) is missing the Secure flag on an HTTPS site ({provenance})",
                    value_preview="",
                    matched_pattern="missing_secure",
                )
            )
        same_site = str(cookie.get("sameSite") or "")
        if same_site.lower() == "none":
            if bool(cookie.get("secure", False)):
                findings.append(
                    _finding(
                        finding_type="cookie_flags",
                        severity=_FLAG_SEVERITY,
                        confidence=_FLAG_CONFIDENCE,
                        location=location,
                        detail=(
                            f"Cookie '{name}' ({scope}) is sent on cross-site requests (SameSite=None) ({provenance})"
                        ),
                        value_preview="",
                        matched_pattern="samesite_none",
                    )
                )
            else:
                # RFC 6266bis: SameSite=None requires Secure; browsers
                # reject the combination.  A jar that holds it is seeded or
                # foreign-engine state — report it: if honored, it crosses
                # sites over plain HTTP.
                findings.append(
                    _finding(
                        finding_type="cookie_flags",
                        severity=_FLAG_SEVERITY,
                        confidence=_FLAG_CONFIDENCE,
                        location=location,
                        detail=(
                            f"Cookie '{name}' ({scope}) is SameSite=None without Secure — an invalid"
                            f" combination browsers reject; if honored it would be sent cross-site"
                            f" over plain HTTP ({provenance})"
                        ),
                        value_preview="",
                        matched_pattern="samesite_none_insecure",
                    )
                )
        elif name in observations.samesite_absent:
            # Chromium reports attribute-less cookies as Lax in the jar, so
            # the captured header — not the jar — is where the absence is
            # observable.  samesite_absent ⊆ seen: only server-set cookies
            # can ever land here (a script-set cookie's attributes are
            # unobservable), and its attribute was genuinely never sent.
            findings.append(
                _finding(
                    finding_type="cookie_flags",
                    severity=_FLAG_SEVERITY,
                    confidence=_FLAG_CONFIDENCE,
                    location=location,
                    detail=f"Cookie '{name}' ({scope}) has no SameSite attribute ({provenance})",
                    value_preview="",
                    matched_pattern="missing_samesite",
                )
            )

        # Domain breadth: a cookie whose Domain is a strict ancestor of the
        # target host is sent to every subdomain below it.  The JAR's Domain
        # is compared as-given minus a leading dot (engines disagree on
        # keeping it).  Set-Cookie-header Domain= text is deliberately not
        # parsed: the jar already carries the effective Domain.  The
        # two-label floor keeps single-label intranet names out; without a
        # public-suffix list, a registrable domain like example.co.uk flags
        # like any other ancestor scope, which is the conservative direction.
        domain = str(cookie.get("domain", "")).lstrip(".").lower()
        if domain and domain != host and domain.count(".") >= 1 and host.endswith("." + domain):
            findings.append(
                _finding(
                    finding_type="cookie_flags",
                    severity=_FLAG_SEVERITY,
                    confidence=_FLAG_CONFIDENCE,
                    location=location,
                    detail=(
                        f"Cookie '{name}' ({scope}) sets a broad Domain: sent to"
                        f" every subdomain of {domain} ({provenance})"
                    ),
                    value_preview="",
                    matched_pattern="broad_domain",
                )
            )

        # Expiry: remaining lifetime over the configured limit.  Session
        # cookies (no expiry) are never flagged.  Chromium caps cookie
        # lifetime at 400 days, so a live Chromium scan can only flag
        # cookies whose remaining life lands in (limit, 400] days; seeded
        # state or other engines can exceed the cap.
        expires = cookie.get("expires")
        if isinstance(expires, int | float) and float(expires) > 0:
            remaining_days = (float(expires) - clock) / 86400.0
            if remaining_days > storage_cfg.cookie_max_lifetime_days:
                findings.append(
                    _finding(
                        finding_type="cookie_flags",
                        severity=_FLAG_SEVERITY,
                        confidence=_FLAG_CONFIDENCE,
                        location=location,
                        detail=(
                            f"Cookie '{name}' ({scope}) persists for"
                            f" {remaining_days:.0f} more days, over the"
                            f" {storage_cfg.cookie_max_lifetime_days}-day limit ({provenance})"
                        ),
                        value_preview="",
                        matched_pattern="long_expiry",
                    )
                )

        # CHIPS: a PartitionKey means the cookie is partitioned by top-level
        # site and sent only within that partition.
        partition = cookie.get("partitionKey")
        if partition:
            site = str(partition.get("topLevelSite", "")) if isinstance(partition, Mapping) else str(partition)
            findings.append(
                _finding(
                    finding_type="cookie_flags",
                    severity=_FLAG_SEVERITY,
                    confidence=_FLAG_CONFIDENCE,
                    location=location,
                    detail=(
                        f"Cookie '{name}' ({scope}) is CHIPS-partitioned"
                        f" (top-level site {site}): sent only within that"
                        f" partition ({provenance})"
                    ),
                    value_preview="",
                    matched_pattern="chips_partitioned",
                )
            )

        # __Host- / __Secure- prefix rules.  Browsers enforce them on live
        # Set-Cookie, so a jar entry that violates them is seeded or
        # foreign-engine state — still reported: a conforming client would
        # reject (or silently reshape) such a cookie.  The Domain violation
        # check is conservative: any leading dot counts as a Domain
        # attribute, even where the jar may have dropped it.
        if name.startswith("__Host-"):
            violations: list[str] = []
            if not bool(cookie.get("secure", False)):
                violations.append("missing Secure")
            if str(cookie.get("domain", "")).startswith("."):
                violations.append("Domain attribute present")
            if str(cookie.get("path", "/")) != "/":
                violations.append("Path must be /")
            if violations:
                findings.append(
                    _finding(
                        finding_type="cookie_flags",
                        severity=_FLAG_SEVERITY,
                        confidence=_FLAG_CONFIDENCE,
                        location=location,
                        detail=(
                            f"Cookie '{name}' ({scope}) uses the __Host- prefix but"
                            f" violates its rules: {'; '.join(violations)} ({provenance})"
                        ),
                        value_preview="",
                        matched_pattern="host_prefix_misuse",
                    )
                )
        elif name.startswith("__Secure-") and not bool(cookie.get("secure", False)):
            findings.append(
                _finding(
                    finding_type="cookie_flags",
                    severity=_FLAG_SEVERITY,
                    confidence=_FLAG_CONFIDENCE,
                    location=location,
                    detail=(
                        f"Cookie '{name}' ({scope}) uses the __Secure- prefix"
                        f" but is missing the Secure flag ({provenance})"
                    ),
                    value_preview="",
                    matched_pattern="secure_prefix_misuse",
                )
            )

    log.info("cookie audit: %d finding(s) over %d cookie(s)", len(findings), len(context_cookies))
    return findings


__all__ = [
    "SetCookieObservations",
    "StorageScanner",
    "audit_cookies",
    "inspect_set_cookie_headers",
    "script_cookie_names",
]
