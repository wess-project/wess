"""The Python-side cookie audit.

Cookies are audited entirely on the Python side
(:class:`wess.core.browser.BrowserController.cookies` scopes
``context.cookies()`` to the scanned URL — HttpOnly cookies the page's
``document.cookie`` cannot see are still in view, but only cookies the
browser would actually send there, so every script-readability claim stays
truthful), so no JS probe is needed for this surface.

:func:`audit_cookies` is the audit proper — a pure function of its inputs
(the jar's cookie dicts, the script-visible names, the captured
``Set-Cookie`` observations, the target URL and the config), so it is
unit-testable on plain dict inputs.  Per cookie it runs, in order:

- the secret matcher (name and value patterns; a placeholder keeps its own
  ``secret_placeholder`` type — the demotion is the finding's semantics,
  not the channel),
- JWT analysis (``matcher.analyze_jwt`` — ``alg=none``, an expired ``exp``,
  sensitive claims), the same engine as the storage probes' in-browser
  analyzeJwt, and
- the flag checks, gated by ``storage.cookie_check_flags``: a
  credential-like cookie readable by page scripts (missing ``HttpOnly``,
  corroborated by the ``document.cookie`` / ``cookieStore`` union
  :func:`script_cookie_names` reads), a missing ``Secure`` flag on an
  ``https`` target, ``SameSite=None`` (split into the plain cross-site case
  and the invalid ``SameSite=None``-without-``Secure`` combination), a
  ``SameSite`` attribute the server never sent (read from the captured
  ``Set-Cookie`` header text: Chromium normalizes attribute-less cookies to
  ``Lax`` in ``context.cookies()``, so the jar cannot show the difference),
  an over-broad ``Domain`` scope, a remaining lifetime over
  ``cookie_max_lifetime_days``, CHIPS ``PartitionKey`` state, and
  ``__Host-``/``__Secure-`` prefix violations — all as ``cookie_flags``
  findings (medium, confidence 0.8).

The detail line names the cookie's provenance — *server-set* when the name
was seen in a captured ``Set-Cookie`` response header, *script-set*
otherwise.  The audit is read-only: it never writes, expires or deletes a
cookie.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from playwright.async_api import Error, Page

from wess.config.engine_models import RiskMapping, SecretPatterns
from wess.config.user_models import StorageConfig
from wess.core.findings import Finding
from wess.core.network import NetworkRecord
from wess.core.scanner.secret import SecretScanner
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

    Storage findings (the Python cookie audit here and the in-browser
    probes for Web Storage / IndexedDB / Cache API / OPFS) use exactly the
    secret findings' wire shape, so conversion — malformed-entry skipping,
    ``risk`` lookup by finding type through the injected
    :class:`~wess.config.engine_models.RiskMapping`, and the severity/confidence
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
    except Error as e:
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


@dataclass(frozen=True)
class _CookieCheckCtx:
    """One cookie's check context — everything the flag checks read.

    The flag checks are pure ``(ctx) -> findings`` functions over this
    context (the ``_FLAG_CHECKS`` tuple, iterated in report order), so the
    cookie loop stays a loop over checks and each check is testable on a
    plain context.
    """

    cookie: Mapping[str, Any]
    name: str
    scope: str
    location: str
    provenance: str
    host: str
    is_https: bool
    js_names: frozenset[str]
    observations: SetCookieObservations
    matcher: SecretMatcher
    max_lifetime_days: int
    clock: float


def _check_httponly(ctx: _CookieCheckCtx) -> list[dict[str, Any]]:
    """A credential-like cookie readable by page scripts (missing HttpOnly).

    The jar is scoped to the scanned URL, so a non-HttpOnly cookie here is
    one the browser sends to the page: its scripts can read it.  The
    script-cookie view corroborates: a cookie the jar flags as HttpOnly
    that still shows up there is script-readable in practice (jar
    inconsistency) — report it.
    """
    script_readable = (not bool(ctx.cookie.get("httpOnly", False))) or ctx.name in ctx.js_names
    if script_readable and ctx.matcher.key_matches(ctx.name):
        return [
            _finding(
                finding_type="cookie_flags",
                severity=_FLAG_SEVERITY,
                confidence=_FLAG_CONFIDENCE,
                location=ctx.location,
                detail=(
                    f"Credential-like cookie '{ctx.name}' ({ctx.scope}) is readable by page scripts"
                    f" (missing HttpOnly) ({ctx.provenance})"
                ),
                value_preview="",
                matched_pattern="missing_httponly",
            )
        ]
    return []


def _check_secure(ctx: _CookieCheckCtx) -> list[dict[str, Any]]:
    """A missing ``Secure`` flag on an https target.

    The check applies only when the target is https — demanding the flag
    on a plain-HTTP target would flag cookies the browser could never
    transport with it.
    """
    if ctx.is_https and not bool(ctx.cookie.get("secure", False)):
        return [
            _finding(
                finding_type="cookie_flags",
                severity=_FLAG_SEVERITY,
                confidence=_FLAG_CONFIDENCE,
                location=ctx.location,
                detail=f"Cookie '{ctx.name}' ({ctx.scope}) is missing the Secure flag on an HTTPS site ({ctx.provenance})",
                value_preview="",
                matched_pattern="missing_secure",
            )
        ]
    return []


def _check_samesite(ctx: _CookieCheckCtx) -> list[dict[str, Any]]:
    """The ``SameSite`` posture: the cross-site case, the invalid
    combination, and the attribute the server never sent.

    The absence is read from the captured ``Set-Cookie`` header text:
    Chromium normalizes attribute-less cookies to ``Lax`` in
    ``context.cookies()``, so the jar cannot show the difference.
    """
    same_site = str(ctx.cookie.get("sameSite") or "")
    if same_site.lower() != "none":
        if ctx.name in ctx.observations.samesite_absent:
            # Chromium reports attribute-less cookies as Lax in the jar, so
            # the captured header — not the jar — is where the absence is
            # observable.  samesite_absent ⊆ seen: only server-set cookies
            # can ever land here (a script-set cookie's attributes are
            # unobservable), and its attribute was genuinely never sent.
            return [
                _finding(
                    finding_type="cookie_flags",
                    severity=_FLAG_SEVERITY,
                    confidence=_FLAG_CONFIDENCE,
                    location=ctx.location,
                    detail=f"Cookie '{ctx.name}' ({ctx.scope}) has no SameSite attribute ({ctx.provenance})",
                    value_preview="",
                    matched_pattern="missing_samesite",
                )
            ]
        return []
    if bool(ctx.cookie.get("secure", False)):
        return [
            _finding(
                finding_type="cookie_flags",
                severity=_FLAG_SEVERITY,
                confidence=_FLAG_CONFIDENCE,
                location=ctx.location,
                detail=(f"Cookie '{ctx.name}' ({ctx.scope}) is sent on cross-site requests (SameSite=None) ({ctx.provenance})"),
                value_preview="",
                matched_pattern="samesite_none",
            )
        ]
    # RFC 6266bis: SameSite=None requires Secure; browsers
    # reject the combination.  A jar that holds it is seeded or
    # foreign-engine state — report it: if honored, it crosses
    # sites over plain HTTP.
    return [
        _finding(
            finding_type="cookie_flags",
            severity=_FLAG_SEVERITY,
            confidence=_FLAG_CONFIDENCE,
            location=ctx.location,
            detail=(
                f"Cookie '{ctx.name}' ({ctx.scope}) is SameSite=None without Secure — an invalid"
                f" combination browsers reject; if honored it would be sent cross-site"
                f" over plain HTTP ({ctx.provenance})"
            ),
            value_preview="",
            matched_pattern="samesite_none_insecure",
        )
    ]


def _check_domain(ctx: _CookieCheckCtx) -> list[dict[str, Any]]:
    """A ``Domain`` scope broad enough to reach every subdomain.

    A cookie whose Domain is a strict ancestor of the target host is sent
    to every subdomain below it.  The JAR's Domain is compared as-given
    minus a leading dot (engines disagree on keeping it).
    Set-Cookie-header Domain= text is deliberately not parsed: the jar
    already carries the effective Domain.  The two-label floor keeps
    single-label intranet names out; without a public-suffix list, a
    registrable domain like example.co.uk flags like any other ancestor
    scope, which is the conservative direction.
    """
    domain = str(ctx.cookie.get("domain", "")).lstrip(".").lower()
    if domain and domain != ctx.host and domain.count(".") >= 1 and ctx.host.endswith("." + domain):
        return [
            _finding(
                finding_type="cookie_flags",
                severity=_FLAG_SEVERITY,
                confidence=_FLAG_CONFIDENCE,
                location=ctx.location,
                detail=(
                    f"Cookie '{ctx.name}' ({ctx.scope}) sets a broad Domain:"
                    f" sent to every subdomain of {domain} ({ctx.provenance})"
                ),
                value_preview="",
                matched_pattern="broad_domain",
            )
        ]
    return []


def _check_expiry(ctx: _CookieCheckCtx) -> list[dict[str, Any]]:
    """A remaining lifetime over the configured limit.

    Session cookies (no expiry) are never flagged.  Chromium caps cookie
    lifetime at 400 days, so a live Chromium scan can only flag cookies
    whose remaining life lands in (limit, 400] days; seeded state or other
    engines can exceed the cap.
    """
    expires = ctx.cookie.get("expires")
    if isinstance(expires, int | float) and float(expires) > 0:
        remaining_days = (float(expires) - ctx.clock) / 86400.0
        if remaining_days > ctx.max_lifetime_days:
            return [
                _finding(
                    finding_type="cookie_flags",
                    severity=_FLAG_SEVERITY,
                    confidence=_FLAG_CONFIDENCE,
                    location=ctx.location,
                    detail=(
                        f"Cookie '{ctx.name}' ({ctx.scope}) persists for"
                        f" {remaining_days:.0f} more days, over the"
                        f" {ctx.max_lifetime_days}-day limit ({ctx.provenance})"
                    ),
                    value_preview="",
                    matched_pattern="long_expiry",
                )
            ]
    return []


def _check_chips(ctx: _CookieCheckCtx) -> list[dict[str, Any]]:
    """CHIPS ``PartitionKey`` state.

    A PartitionKey means the cookie is partitioned by top-level site and
    sent only within that partition.
    """
    partition = ctx.cookie.get("partitionKey")
    if partition:
        site = str(partition.get("topLevelSite", "")) if isinstance(partition, Mapping) else str(partition)
        return [
            _finding(
                finding_type="cookie_flags",
                severity=_FLAG_SEVERITY,
                confidence=_FLAG_CONFIDENCE,
                location=ctx.location,
                detail=(
                    f"Cookie '{ctx.name}' ({ctx.scope}) is CHIPS-partitioned"
                    f" (top-level site {site}): sent only within that"
                    f" partition ({ctx.provenance})"
                ),
                value_preview="",
                matched_pattern="chips_partitioned",
            )
        ]
    return []


def _check_prefixes(ctx: _CookieCheckCtx) -> list[dict[str, Any]]:
    """``__Host-`` / ``__Secure-`` prefix rules.

    Browsers enforce them on live Set-Cookie, so a jar entry that violates
    them is seeded or foreign-engine state — still reported: a conforming
    client would reject (or silently reshape) such a cookie.  The Domain
    violation check is conservative: any leading dot counts as a Domain
    attribute, even where the jar may have dropped it.
    """
    if ctx.name.startswith("__Host-"):
        violations: list[str] = []
        if not bool(ctx.cookie.get("secure", False)):
            violations.append("missing Secure")
        if str(ctx.cookie.get("domain", "")).startswith("."):
            violations.append("Domain attribute present")
        if str(ctx.cookie.get("path", "/")) != "/":
            violations.append("Path must be /")
        if violations:
            return [
                _finding(
                    finding_type="cookie_flags",
                    severity=_FLAG_SEVERITY,
                    confidence=_FLAG_CONFIDENCE,
                    location=ctx.location,
                    detail=(
                        f"Cookie '{ctx.name}' ({ctx.scope}) uses the __Host- prefix but"
                        f" violates its rules: {'; '.join(violations)} ({ctx.provenance})"
                    ),
                    value_preview="",
                    matched_pattern="host_prefix_misuse",
                )
            ]
    elif ctx.name.startswith("__Secure-") and not bool(ctx.cookie.get("secure", False)):
        return [
            _finding(
                finding_type="cookie_flags",
                severity=_FLAG_SEVERITY,
                confidence=_FLAG_CONFIDENCE,
                location=ctx.location,
                detail=(
                    f"Cookie '{ctx.name}' ({ctx.scope}) uses the __Secure- prefix but is missing"
                    f" the Secure flag ({ctx.provenance})"
                ),
                value_preview="",
                matched_pattern="secure_prefix_misuse",
            )
        ]
    return []


#: The flag checks in report order — a cookie's findings keep their
#: historical order (HttpOnly, Secure, SameSite, Domain, expiry, CHIPS,
#: prefixes); the cookie-audit tests pin it.
_FLAG_CHECKS: tuple[Callable[[_CookieCheckCtx], list[dict[str, Any]]], ...] = (
    _check_httponly,
    _check_secure,
    _check_samesite,
    _check_domain,
    _check_expiry,
    _check_chips,
    _check_prefixes,
)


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
    js_names = frozenset(js_cookie_names)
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
            # A placeholder keeps its own type (the token_analysis rule):
            # the demotion is the finding's semantics, not the channel.
            ftype = "storage_secret" if match.finding_type != "secret_placeholder" else match.finding_type
            findings.append(
                _finding(
                    finding_type=ftype,
                    severity=match.severity,
                    confidence=match.confidence,
                    location=location,
                    detail=f"{match.detail} ({provenance})",
                    value_preview=match.value_preview,
                    matched_pattern=match.matched_pattern,
                )
            )

        # Token analysis: a cookie value carrying a JWT is decoded here
        # (Python side — cookie values never enter the page): alg=none /
        # expired / sensitive-claim signals, the same engine as the
        # storage probes' in-browser analyzeJwt.
        findings.extend(
            _finding(
                finding_type=match.finding_type,
                severity=match.severity,
                confidence=match.confidence,
                location=location,
                detail=f"{match.detail} ({provenance})",
                value_preview=match.value_preview,
                matched_pattern=match.matched_pattern,
            )
            for match in matcher.analyze_jwt(value, clock)
        )

        if not storage_cfg.cookie_check_flags:
            continue

        ctx = _CookieCheckCtx(
            cookie=cookie,
            name=name,
            scope=scope,
            location=location,
            provenance=provenance,
            host=host,
            is_https=is_https,
            js_names=js_names,
            observations=observations,
            matcher=matcher,
            max_lifetime_days=storage_cfg.cookie_max_lifetime_days,
            clock=clock,
        )
        for check in _FLAG_CHECKS:
            findings.extend(check(ctx))

    log.info("cookie audit: %d finding(s) over %d cookie(s)", len(findings), len(context_cookies))
    return findings
