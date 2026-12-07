"""Client-side storage audit (shipped surfaces: cookies, Web Storage, IndexedDB, Cache API, OPFS,
Service Workers, Push, Posture, Quota inventory and the escape surfaces — beacon, cross-tab and
wildcard postMessage).

The audit inspects what the site leaves in the scan's own browser context,
with the same matching engine that covers the JS object graph.  Cookies are
audited entirely on the Python side (:class:`wess.core.browser.BrowserController.cookies`
scopes ``context.cookies()`` to the scanned URL — HttpOnly cookies the page's
``document.cookie`` cannot see are still in view, but only cookies the browser
would actually send there, so every script-readability claim stays truthful),
so no JS probe is needed for this surface.

The Web Storage surface (``localStorage``/``sessionStorage``) is probed
in-browser instead: ``storage_probe.js`` is spliced with the JS matcher and
evaluated in every frame's own context, so each frame is matched against
its own origin's storage. Only matched findings cross the IPC boundary;
same-origin frames share their origin's storage and are probed once.

The IndexedDB and Cache API surfaces are probed in-browser the same way
(``indexeddb_probe.js``, ``cache_probe.js``): IndexedDB is a bounded read-only
cursor walk over every database and object store, and the Cache API is a
keys-first enumeration — ``caches.keys()`` before any cache is opened,
``cache.keys()`` before any response is matched, never a blind
``matchAll()`` — over request URL paths (against
``network.suspicious_paths``), query parameters, response headers, and a
Content-Type-gated body excerpt under a byte cap.

The OPFS surface (``opfs_probe.js``) joins them: a recursive walk of the
origin-private file system from ``navigator.storage.getDirectory()``,
bounded by an entry budget and a depth cap, reading text-ish files
(extension gate plus NUL-byte sniff) as slices under a byte cap and
matching their content.

The Service Worker and Push surfaces (``sw_probe.js``) join them: the
Service Worker half enumerates ``navigator.serviceWorker.getRegistrations()``,
flags pages the origin's worker controls via ``navigator.serviceWorker.controller``,
and fetches each registration's scripts to match value-only; the Push half
reports each registration's ``pushManager.getSubscription()`` — the endpoint
(a bearer-like URL) and the VAPID ``applicationServerKey`` presence. One
probe asset serves both halves, with scan flags so each surface gates its
own data.

The Posture surface (``posture_probe.js``) joins them: the permission and
feature-policy posture half of the audit.  It queries
``navigator.permissions.query()`` for the security-relevant permission names
the plan lists (geolocation, clipboard-read, notifications, camera,
microphone, persistent-storage), reads the document's feature policy
(``document.featurePolicy``), and records the security-context state
(``window.isSecureContext``).  Only deterministic API state crosses the IPC
boundary — a granted permission, a blocked feature, or an insecure context —
as slim ``{location, detail}`` observations — :mod:`wess.core.scanner.posture`
builds them into :class:`~wess.core.scanner.posture.PostureFinding` models;
the probe never requests, revokes, or changes any permission.  The asset needs
no matcher splice: posture findings match no secrets.

Ten finding types leave this module as raw finding dicts; nine share the JS
matcher's wire shape (:class:`StorageScanner` turns them into
:class:`~wess.core.scanner.secret.Finding` dataclasses), and the posture type
leaves as a slim ``{location, detail}`` dict (:mod:`wess.core.scanner.posture`
builds the model):

* ``storage_secret`` — a cookie name (or a probed storage key, a cached
  URL's query parameter, a cached response header, a body excerpt, an OPFS
  file's content, or a service worker script's source) matches
  ``secrets.key_patterns`` and/or its value matches a value pattern (over
  the raw value and its decoded forms), is high-entropy under such a name,
  or is an opaque token-shaped high-entropy value under any name; severity
  and confidence are inherited from the match tier.
* ``vuln_path`` — a cached request URL whose path matches the configured
  ``network.suspicious_paths`` list (the Cache API probe; the network layer
  emits the same type for live requests).  Probe-native: the runner passes
  it through instead of remapping it to ``storage_secret``.
* ``service_worker`` — a service worker registration enumerated for the
  origin, or the page controlled by one (the Service Worker probe).
  Probe-native: the runner passes it through instead of remapping it.
* ``push_subscription`` — a push subscription endpoint present on one of
  the origin's service worker registrations (the Push probe).  Probe-native,
  same pass-through.
* ``permission_posture`` — a permission granted to the origin, a feature
  the document's policy blocks, or an insecure context (the Posture probe).
  Probe-native and slim: the runner passes the raw ``{location, detail}``
  dicts through instead of remapping them; no severity, confidence, risk, or value
  data crosses the boundary.
* ``token_analysis`` — a JSON Web Token decoded in place: ``alg=none``
  (unsigned), an expired ``exp``, or sensitive claims (the storage probes
  in-browser, the cookie audit and the network-side pass in Python).  The
  token's own text is its value preview, the same policy as every tier.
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
* ``beacon_exposure`` — data sent through ``navigator.sendBeacon`` matched a
  secret pattern: the endpoint URL's query parameters or the beacon payload
  (string-ish text, FormData form entries, Blob/File slices under a byte
  cap); severity and confidence are inherited from the match tier, like
  ``storage_secret``.
* ``cross_tab_leak`` — stored data escaping to other tabs: a
  BroadcastChannel message matched a secret pattern (channel name as key,
  message as value), a BroadcastChannel used, or a storage-event listener
  attached.
* ``wildcard_postmessage`` — a ``postMessage`` sent with a wildcard ``*``
  target origin, or its content matched a secret pattern.

Privacy policy carries over from the walker: values cross (from the browser
to Python, and into findings) only as ≤ 80-char previews.  The audit is
read-only: it never writes, expires or deletes a cookie.

The detail line names the cookie's provenance — *server-set* when the name
was seen in a captured ``Set-Cookie`` response header, *script-set*
otherwise — and the ``document.cookie`` / ``cookieStore`` cross-check
classifies what page scripts can actually read.

The quota/persistence inventory (``quota_probe.js``, read straight — no
matcher splice: inventory findings match no secrets) rounds the audit out:
per origin it reads ``navigator.storage.estimate()`` (usage-vs-quota; the
engine pads usage, so findings stay informational) and
``navigator.storage.persisted()`` (the persistent-bucket state), reports
``storage_quota`` info findings, and hands the persisted map to the
severity-elevation pass (a secret in persistent storage survives eviction
and browser restarts).

The lazy/SPA second-probe pass closes the single-snapshot gap (plan
Goal #5): a page can write storage after the initial snapshot — an SPA
route change, hydration, a timer — so :func:`probe_lazy_storage` waits
``storage.lazy_probe_settle_ms`` and re-runs the value-bearing probes,
and :func:`diff_lazy_findings` reports only what the snapshot missed: a
finding at a location the snapshot never saw is a lazy write, one whose
value (or cookie flags) changed at a known location is a mutation. Both
are annotated in the finding's detail and join the same post-processing
as every other surface.

The escape surfaces (the plan's "where stored data escapes" scope) complement
the at-rest audit: ``escapes_init.js`` is installed as a context init
script before navigation and wraps the page's own escape APIs —
``navigator.sendBeacon``, ``BroadcastChannel.prototype.postMessage``,
``window.postMessage`` (wildcard targets only) and the storage-event
listener — recording what the page itself sends out, bounded and
truncation-flagged.  ``escapes_probe.js`` matches the recordings with the
spliced matcher and reports ``beacon_exposure``, ``cross_tab_leak`` and
``wildcard_postmessage`` findings.  The probe is read-only in the
strictest sense: it never sends, posts, listens, or changes anything —
the recordings are the page's own past calls.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from playwright.async_api import Page

from wess.config.defaults import read_text
from wess.config.models import NetworkConfig, RiskMapping, SecretPatterns, StorageConfig
from wess.core.network import NetworkRecord
from wess.core.scanner.secret import Finding, SecretScanner
from wess.core.scanner.secret_match import SecretMatcher, patterns_payload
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
        for match in matcher.analyze_jwt(value, clock):
            findings.append(
                _finding(
                    finding_type=match.finding_type,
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


#: Hard cap on keys matched per store per frame. localStorage/sessionStorage
#: hold a handful of keys in real apps; the cap bounds pathological pages —
#: a store over the cap is reported truncated (and logged), never silently
#: dropped. Engine constant, not a config knob (same discipline as the
#: matcher's normalization caps).
_MAX_KEYS_PER_STORE = 256

#: IndexedDB walk bounds. ``_MAX_RECORDS_PER_STORE``: the per-store record
#: cap (a store over the cap is reported truncated, never silently
#: dropped). ``_MAX_BLOB_BYTES``: Blob/File payloads are sliced before
#: they are read, so a huge blob is never fully buffered.
#: ``_MAX_RECORD_DEPTH``: how deep the property walk descends into
#: plain-object records (record → own properties → one level of nested
#: properties). Engine constants, not config knobs (same discipline as
#: ``_MAX_KEYS_PER_STORE``).
_MAX_RECORDS_PER_STORE = 256
_MAX_BLOB_BYTES = 8192
_MAX_RECORD_DEPTH = 2

#: Cache API walk bounds. ``_MAX_CACHE_ENTRIES``: the per-cache entry cap
#: (an over-cap cache is reported truncated, never silently dropped).
#: ``_MAX_BODY_BYTES``: response bodies are read through their stream and
#: cancelled past the cap, so an oversized body is never fully buffered.
#: Engine constants, not config knobs (same discipline as
#: ``_MAX_KEYS_PER_STORE``).
_MAX_CACHE_ENTRIES = 256
_MAX_BODY_BYTES = 8192

#: OPFS walk bounds. ``_MAX_OPFS_ENTRIES``: the per-root entry budget —
#: file entries inspected plus directories visited alike, so the walk is
#: bounded even inside a directory holding a huge number of entries (an
#: over-budget tree is reported truncated, never silently dropped).
#: ``_MAX_OPFS_DEPTH``: how deep the recursive walk enters subdirectories.
#: ``_MAX_OPFS_FILE_BYTES``: file contents are read as a slice under the
#: cap, so a huge file is never fully buffered. Engine constants, not
#: config knobs (same discipline as ``_MAX_KEYS_PER_STORE``).
_MAX_OPFS_ENTRIES = 256
_MAX_OPFS_DEPTH = 4
_MAX_OPFS_FILE_BYTES = 8192

#: Service Worker probe bounds. ``_MAX_SW_REGISTRATIONS``: the per-origin
#: registration cap — real sites register a handful at most, and the cap
#: bounds the per-registration script fetches (an over-cap origin is
#: reported truncated, never silently dropped). ``_MAX_SW_SCRIPT_BYTES``:
#: each worker script is read through its stream and cancelled past the
#: cap, so an oversized worker bundle is never fully buffered; the excerpt
#: under the cap is still matched. The script cap is larger than the 8 KiB
#: content caps elsewhere on purpose: a worker script is source code the
#: audit deliberately scans, and 8 KiB would truncate most bundled workers
#: before their embedded secrets. Engine constants, not config knobs
#: (same discipline as ``_MAX_KEYS_PER_STORE``).
_MAX_SW_REGISTRATIONS = 16
_MAX_SW_SCRIPT_BYTES = 262144

_MATCHER_JS_PATH = Path(__file__).parent / "secret_matcher.js"
_STORAGE_PROBE_JS_PATH = Path(__file__).parent / "storage_probe.js"
_INDEXEDDB_PROBE_JS_PATH = Path(__file__).parent / "indexeddb_probe.js"
_CACHE_PROBE_JS_PATH = Path(__file__).parent / "cache_probe.js"
_OPFS_PROBE_JS_PATH = Path(__file__).parent / "opfs_probe.js"
_SW_PROBE_JS_PATH = Path(__file__).parent / "sw_probe.js"

#: The Posture probe asset is read straight (no matcher splice: posture
#: findings match no secrets).
_POSTURE_PROBE_JS_PATH = Path(__file__).parent / "posture_probe.js"

#: The quota/persistence inventory asset is read straight too (no matcher
#: splice: inventory findings match no secrets).
_QUOTA_PROBE_JS_PATH = Path(__file__).parent / "quota_probe.js"

#: The escape instrumentation is read straight (no matcher splice: it
#: matches nothing); the escape probe splices the matcher like the value
#: surfaces.
_ESCAPES_INIT_JS_PATH = Path(__file__).parent / "escapes_init.js"
_ESCAPES_PROBE_JS_PATH = Path(__file__).parent / "escapes_probe.js"


def _splice_matcher(probe_js_path: Path, probe_label: str) -> str:
    """Splice the matcher body into one of the in-browser probe assets.

    Same splice contract as :func:`wess.core.walker.build_walker_script`: the
    matcher module's ``module.exports`` line is stripped so the body
    (function declarations + ``buildMatcher``) can be inlined into the
    probe's arrow-function scope; both sources go through the cached
    shipped-asset reader.  The asset is a bare arrow-function expression
    (the runner splices it as ``(<script>)(<args>)``); prettier keeps
    module-style files in expression-statement form, so drop the
    statement-terminating semicolon the formatter adds.
    """
    matcher_js = read_text(_MATCHER_JS_PATH, label="Matcher script", cached=True)
    matcher_body = matcher_js.replace("module.exports = { buildMatcher };", "").strip()
    probe_js = read_text(probe_js_path, label=probe_label, cached=True).strip()
    if probe_js.endswith(";"):
        probe_js = probe_js[:-1]
    return probe_js.replace("__MATCHER_BODY__", matcher_body)


def build_storage_probe_script() -> str:
    """Return the Web Storage probe script with the matcher body spliced in."""
    return _splice_matcher(_STORAGE_PROBE_JS_PATH, "Storage probe script")


def build_indexeddb_probe_script() -> str:
    """Return the IndexedDB probe script with the matcher body spliced in."""
    return _splice_matcher(_INDEXEDDB_PROBE_JS_PATH, "IndexedDB probe script")


def build_cache_probe_script() -> str:
    """Return the Cache API probe script with the matcher body spliced in."""
    return _splice_matcher(_CACHE_PROBE_JS_PATH, "Cache API probe script")


def build_opfs_probe_script() -> str:
    """Return the OPFS probe script with the matcher body spliced in."""
    return _splice_matcher(_OPFS_PROBE_JS_PATH, "OPFS probe script")


def build_sw_probe_script() -> str:
    """Return the Service Worker + Push probe script with the matcher body spliced in."""
    return _splice_matcher(_SW_PROBE_JS_PATH, "Service Worker probe script")


def build_posture_probe_script() -> str:
    """Return the Posture probe script — no matcher splice: posture findings
    match no secrets, so the asset is read straight and its trailing ``;``
    stripped, like every other probe asset."""
    script = read_text(_POSTURE_PROBE_JS_PATH, label="Posture probe script", cached=True).strip()
    if script.endswith(";"):
        script = script[:-1]
    return script


def build_quota_probe_script() -> str:
    """Return the quota/persistence inventory probe script — no matcher
    splice: inventory findings match no secrets, so the asset is read
    straight and its trailing ``;`` stripped, like every other probe
    asset."""
    script = read_text(_QUOTA_PROBE_JS_PATH, label="Quota probe script", cached=True).strip()
    if script.endswith(";"):
        script = script[:-1]
    return script


#: The escape surfaces (the plan's "where stored data escapes" scope):
#: ``beacon`` (``navigator.sendBeacon`` endpoints), ``cross_tab``
#: (BroadcastChannel messages and storage-event listeners) and
#: ``postmessage`` (wildcard-``*`` postMessage calls).  One instrumentation
#: init script and one probe asset serve all three; the per-surface scan
#: flags gate each half, so deselecting one surface never leaks another's
#: recordings across the IPC boundary.
ESCAPE_SURFACES = ("beacon", "cross_tab", "postmessage")


def escape_probe_enabled(storage_cfg: StorageConfig) -> bool:
    """True when at least one escape surface is enabled.

    Gates both halves of the escape pass: the orchestrator installs the
    instrumentation init script (:func:`build_escapes_init_script`) only
    when this is true — a scan that audits no escape surface never
    patches the page's APIs — and :func:`probe_escapes` passes the
    per-surface scan flags from the same list.
    """
    return any(name in storage_cfg.surfaces for name in ESCAPE_SURFACES)


def build_escapes_init_script() -> str:
    """Return the escape instrumentation program — read straight (no
    matcher splice: it matches nothing), like the posture and quota
    assets.  Unlike those it is a plain program (Playwright evaluates it
    as script source at document start, in every frame), so its trailing
    semicolon stays."""
    return read_text(_ESCAPES_INIT_JS_PATH, label="Escape instrumentation script", cached=True).strip()


def build_escapes_probe_script() -> str:
    """Return the escape probe script with the matcher body spliced in."""
    return _splice_matcher(_ESCAPES_PROBE_JS_PATH, "Escape probe script")


def _origin_of(url: str) -> str:
    """Origin label for a frame URL: ``scheme://netloc`` for http(s); the URL
    itself otherwise (about:blank, data:, file: — opaque origins that carry
    no readable storage anyway)."""
    parsed = urlparse(url)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return url


async def _run_frame_probe(
    page: Page,
    script: str,
    args: str,
    surface_label: str,
    on_frame: Callable[[str, str, dict[str, Any]], None] | None = None,
) -> list[dict[str, Any]]:
    """Run one in-browser probe script in every distinct-origin frame.

    One ``frame.evaluate`` per frame: each probe runs in that frame's own
    execution context, so a cross-origin iframe is matched against *its*
    origin's storage (the CHIPS-partitioned bucket when the iframe is
    partitioned). Same-origin frames share their origin's storage with the
    main frame, so each origin is probed once — otherwise every same-origin
    iframe would re-report the same secrets. Findings from frames whose
    origin differs from the page's carry an ``@<origin>`` suffix on the
    location (e.g. ``localStorage:token@https://cdn.example``).

    A frame whose probe access throws (blocked cookies, opaque origin) or
    that detaches mid-probe is skipped with a debug log, never a failure.

    The optional *on_frame* hook observes each evaluated frame's raw result
    (``(origin, main_origin, result)``) before its findings are processed —
    :func:`probe_inventory` uses it to collect the per-origin persisted
    state.  Probes that return only findings leave it ``None``.
    """
    findings: list[dict[str, Any]] = []
    seen_origins: set[str] = set()
    main_origin = _origin_of(page.url)
    for frame in page.frames:
        origin = _origin_of(frame.url)
        if origin in seen_origins:
            continue
        seen_origins.add(origin)
        try:
            result = await frame.evaluate(f"({script})({args})")
        except Exception as e:
            # Detached frame, navigation in flight, or an opaque origin.
            log.debug("%s probe skipped frame %s: %s", surface_label, frame.url, e)
            continue
        if not isinstance(result, dict):
            continue
        if on_frame is not None:
            on_frame(origin, main_origin, result)
        frame_findings = result.get("findings")
        if not isinstance(frame_findings, list):
            continue
        for f in frame_findings:
            if not isinstance(f, dict):
                continue
            # The matcher emits walker-shaped types (secret_key/secret_value);
            # the storage audit reports them as storage_secret, the same as
            # the cookie path (the risk mapping keys off the type).
            # Probe-native types (the Cache API probe's vuln_path, the
            # IndexedDB probe's storage_secret presence findings) pass
            # through untouched.
            if f.get("finding_type") in ("secret_key", "secret_value"):
                f["finding_type"] = "storage_secret"
            if origin != main_origin and isinstance(f.get("location"), str):
                f["location"] = f"{f['location']}@{origin}"
            findings.append(f)
        scanned = result.get("stats") or {}
        truncated = result.get("truncated") or {}
        log.info(
            "%s probe [%s]: %d finding(s) from %d record(s)%s",
            surface_label,
            origin,
            len(frame_findings),
            sum(v for v in scanned.values() if isinstance(v, int)),
            " (truncated)" if any(truncated.values()) else "",
        )
    return findings


async def probe_web_storage(page: Page, secret_cfg: SecretPatterns) -> list[dict[str, Any]]:
    """Run the Web Storage probe in every frame; return raw finding dicts.

    One ``frame.evaluate`` per distinct origin via :func:`_run_frame_probe`:
    each probe runs in that frame's own execution context, so a cross-origin
    iframe is matched against *its* origin's storage (the CHIPS-partitioned
    bucket when the iframe is partitioned), and findings from frames whose
    origin differs from the page's carry an ``@<origin>`` suffix on the
    location (e.g. ``localStorage:token@https://cdn.example``).
    """
    script = build_storage_probe_script()
    args = json.dumps({"maxKeysPerStore": _MAX_KEYS_PER_STORE, "patterns": patterns_payload(secret_cfg)})
    return await _run_frame_probe(page, script, args, "Web Storage")


async def probe_indexeddb(page: Page, secret_cfg: SecretPatterns) -> list[dict[str, Any]]:
    """Run the IndexedDB probe in every frame; return raw finding dicts.

    Same per-frame discipline as :func:`probe_web_storage`: one
    ``frame.evaluate`` per distinct origin, findings from foreign frames
    carrying the ``@<origin>`` suffix. The probe is read-only: it opens
    only databases ``indexedDB.databases()`` confirmed, aborts any upgrade
    transaction rather than create a database, and walks each store with a
    capped cursor over record keys, record values, Blob/File payloads
    under a byte cap, and stored ``CryptoKey`` objects.
    """
    script = build_indexeddb_probe_script()
    args = json.dumps(
        {
            "maxRecordsPerStore": _MAX_RECORDS_PER_STORE,
            "maxBlobBytes": _MAX_BLOB_BYTES,
            "maxDepth": _MAX_RECORD_DEPTH,
            "patterns": patterns_payload(secret_cfg),
        }
    )
    return await _run_frame_probe(page, script, args, "IndexedDB")


async def probe_cache_api(page: Page, secret_cfg: SecretPatterns, network_cfg: NetworkConfig) -> list[dict[str, Any]]:
    """Run the Cache API probe in every frame; return raw finding dicts.

    Same per-frame discipline as :func:`probe_web_storage`: one
    ``frame.evaluate`` per distinct origin, findings from foreign frames
    carrying the ``@<origin>`` suffix. The probe is read-only and
    keys-first: ``caches.keys()`` lists the caches before any is opened and
    ``cache.keys()`` lists the entries before any response is matched, so a
    large cache is never blind-scanned. Cached request URL paths run against
    ``network.suspicious_paths`` (``vuln_path`` findings), query parameters
    and response headers through the matcher (signed/presigned URLs,
    ``?api_key=…``, ``Authorization``/``X-Api-Key`` replay surfaces), and a
    Content-Type-gated body excerpt under a byte cap is matched too. Query
    values never enter a finding location.
    """
    script = build_cache_probe_script()
    args = json.dumps(
        {
            "maxEntriesPerCache": _MAX_CACHE_ENTRIES,
            "maxBodyBytes": _MAX_BODY_BYTES,
            "suspiciousPaths": list(network_cfg.suspicious_paths),
            "patterns": patterns_payload(secret_cfg),
        }
    )
    return await _run_frame_probe(page, script, args, "Cache API")


async def probe_opfs(page: Page, secret_cfg: SecretPatterns) -> list[dict[str, Any]]:
    """Run the OPFS probe in every frame; return raw finding dicts.

    Same per-frame discipline as :func:`probe_web_storage`: one
    ``frame.evaluate`` per distinct origin, findings from foreign frames
    carrying the ``@<origin>`` suffix. The probe is read-only: a
    recursive walk of the origin-private file system from
    ``navigator.storage.getDirectory()``, bounded by an entry budget
    (files and directories alike) and a depth cap, reading text-ish files
    — extension gate plus NUL-byte sniff — as slices under a byte cap and
    matching their content with the spliced matcher. File names are never
    matched: the surface is scoped to file content. Locations are
    ``opfs:<relative-path>``. OPFS is a secure-context API: on plain
    http:// targets (other than localhost) the probe contributes nothing.
    """
    script = build_opfs_probe_script()
    args = json.dumps(
        {
            "maxEntries": _MAX_OPFS_ENTRIES,
            "maxDepth": _MAX_OPFS_DEPTH,
            "maxFileBytes": _MAX_OPFS_FILE_BYTES,
            "patterns": patterns_payload(secret_cfg),
        }
    )
    return await _run_frame_probe(page, script, args, "OPFS")


async def probe_service_worker(page: Page, secret_cfg: SecretPatterns) -> list[dict[str, Any]]:
    """Run the Service Worker probe in every frame; return raw finding dicts.

    Same per-frame discipline as :func:`probe_web_storage`: one
    ``frame.evaluate`` per distinct origin, findings from foreign frames
    carrying the ``@<origin>`` suffix. The probe is read-only: it
    enumerates ``navigator.serviceWorker.getRegistrations()`` (an origin
    over the registration cap is reported truncated, never silently
    dropped), reports each registration as a probe-native
    ``service_worker`` finding, flags a page the origin's worker controls
    via ``navigator.serviceWorker.controller``, and fetches each
    registration's scripts (active/waiting/installing, deduped) to match
    value-only under a stream-capped byte budget. Service Workers are a
    secure-context API: on plain http:// targets (other than localhost)
    the probe contributes nothing.
    """
    script = build_sw_probe_script()
    args = json.dumps(
        {
            "maxRegistrations": _MAX_SW_REGISTRATIONS,
            "maxScriptBytes": _MAX_SW_SCRIPT_BYTES,
            "scanServiceWorker": True,
            "scanPush": False,
            "patterns": patterns_payload(secret_cfg),
        }
    )
    return await _run_frame_probe(page, script, args, "Service Worker")


async def probe_push(page: Page, secret_cfg: SecretPatterns) -> list[dict[str, Any]]:
    """Run the Push probe in every frame; return raw finding dicts.

    Same per-frame discipline as :func:`probe_web_storage`: one
    ``frame.evaluate`` per distinct origin, findings from foreign frames
    carrying the ``@<origin>`` suffix. The probe is read-only: for each
    service worker registration it reads
    ``registration.pushManager.getSubscription()`` and reports an existing
    subscription as a probe-native ``push_subscription`` finding — the
    endpoint (a bearer-like URL) as a ≤ 80-char preview — noting whether a
    VAPID ``applicationServerKey`` was supplied. No subscription is ever
    created or modified.
    """
    script = build_sw_probe_script()
    args = json.dumps(
        {
            "maxRegistrations": _MAX_SW_REGISTRATIONS,
            "maxScriptBytes": _MAX_SW_SCRIPT_BYTES,
            "scanServiceWorker": False,
            "scanPush": True,
            "patterns": patterns_payload(secret_cfg),
        }
    )
    return await _run_frame_probe(page, script, args, "Push")


async def probe_posture(page: Page) -> list[dict[str, Any]]:
    """Run the Posture probe in every frame; return raw posture dicts.

    Same per-frame discipline as :func:`probe_web_storage`: one
    ``frame.evaluate`` per distinct origin.  The probe is read-only and
    needs no matcher — posture findings match no secrets: it queries
    ``navigator.permissions.query()`` for the security-relevant permission
    names (geolocation, clipboard-read, notifications, camera, microphone,
    persistent-storage), reads the document's feature policy
    (``document.featurePolicy``), and records the security-context state
    (``window.isSecureContext``).  Only granted permissions, blocked
    features, and an insecure context are reported, as slim
    ``{location, detail}`` dicts at ``permission:<name>`` /
    ``feature-policy:<feature>`` / ``security-context``; an unsupported name
    or absent API is skipped,
    never fatal.
    """
    script = build_posture_probe_script()
    return await _run_frame_probe(page, script, "{}", "Posture")


async def probe_escapes(page: Page, secret_cfg: SecretPatterns, storage_cfg: StorageConfig) -> list[dict[str, Any]]:
    """Run the escape probe in every frame; return raw finding dicts.

    Same per-frame discipline as :func:`probe_web_storage`: one
    ``frame.evaluate`` per distinct origin, findings from foreign frames
    carrying the ``@<origin>`` suffix.  The probe reads the per-frame
    recordings the pre-navigation instrumentation
    (:func:`build_escapes_init_script`) accumulated from document start
    and matches them with the spliced matcher: ``navigator.sendBeacon``
    endpoint URLs (query parameters as key/value records) and payloads
    (string-ish text, FormData form entries, Blob/File slices read under
    a byte cap), BroadcastChannel messages (channel name as key, message
    as value — plus one observation per channel used), storage-event
    listener presence, and wildcard-``*`` postMessage content (plus one
    aggregate observation).  The three scan flags come from
    ``storage_cfg.surfaces`` via :data:`ESCAPE_SURFACES`; the escape
    types are probe-native and pass through the runner untouched.  The
    probe is read-only in the strictest sense: it never sends, posts,
    listens, or changes anything — the recordings are the page's own
    past calls.  Escapes fired after this probe ran are not reported
    (the lazy second-probe pass does not re-probe them).
    """
    surfaces = storage_cfg.surfaces
    args = json.dumps(
        {
            "maxBlobBytes": _MAX_BLOB_BYTES,
            "scanBeacon": "beacon" in surfaces,
            "scanCrossTab": "cross_tab" in surfaces,
            "scanPostMessage": "postmessage" in surfaces,
            "patterns": patterns_payload(secret_cfg),
        }
    )
    script = build_escapes_probe_script()
    return await _run_frame_probe(page, script, args, "Escapes")


@dataclass(frozen=True)
class InventoryResult:
    """What the quota/persistence inventory probe collected."""

    #: Raw ``storage_quota`` finding dicts (full Finding shape).
    findings: list[dict[str, Any]]
    #: Per-origin persistent-bucket state (``navigator.storage.persisted()``).
    persisted: dict[str, bool]
    #: Origin of the main frame — the origin un-suffixed findings belong to.
    main_origin: str


async def probe_inventory(page: Page, usage_threshold: float) -> InventoryResult:
    """Run the quota/persistence inventory probe in every distinct-origin frame.

    Same per-frame discipline as :func:`probe_web_storage`: one
    ``frame.evaluate`` per distinct origin.  The probe is read-only and
    needs no matcher — inventory findings match no secrets: it reads
    ``navigator.storage.estimate()`` (usage-vs-quota; the engine pads
    usage, so the finding is informational) and
    ``navigator.storage.persisted()`` (the persistent-bucket state).  A
    usage ratio at or above *usage_threshold* and a granted persistence
    each become a ``storage_quota`` info finding; the persisted map
    (origin -> granted) and the main frame's origin come back for the
    severity-elevation pass in
    :mod:`wess.core.scanner.postprocess`.  The probe never calls
    ``persist()``, requests a permission, or clears anything.
    """
    script = build_quota_probe_script()
    args = json.dumps({"usage_threshold": usage_threshold})
    persisted: dict[str, bool] = {}

    def _collect(origin: str, _main_origin: str, result: dict[str, Any]) -> None:
        persisted[origin] = result.get("persisted") is True

    raw = await _run_frame_probe(page, script, args, "Inventory", on_frame=_collect)
    return InventoryResult(findings=raw, persisted=persisted, main_origin=_origin_of(page.url))


#: Detail suffixes the lazy second-probe pass appends: a finding whose
#: ``(finding_type, location)`` the initial snapshot never saw was
#: *written* after it; one whose location the snapshot saw but whose
#: value (or flags) changed was *mutated* after it.
_LAZY_WRITE_NOTE = " (lazy second probe: written after the initial snapshot)"
_LAZY_MUTATION_NOTE = " (lazy second probe: changed after the initial snapshot)"


def _lazy_key(finding: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """The diff key of one raw finding: ``(type, location, value, pattern)``.

    ``matched_pattern`` rides along because value-less findings
    (``cookie_flags``) distinguish checks by it: two different checks at
    one location are two observations, not one mutated value.
    """
    return (
        str(finding.get("finding_type", "")),
        str(finding.get("location", "")),
        str(finding.get("value_preview", "")),
        str(finding.get("matched_pattern", "")),
    )


def _lazy_location_key(finding: Mapping[str, Any]) -> tuple[str, str]:
    """The ``(finding_type, location)`` pair of one raw finding."""
    return (str(finding.get("finding_type", "")), str(finding.get("location", "")))


def diff_lazy_findings(
    first_pass: Collection[Mapping[str, Any]],
    second_pass: Collection[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Diff the lazy second-probe pass against the initial snapshot.

    The second pass (:func:`probe_lazy_storage`) re-runs the value-bearing
    probes after the settle delay; a finding it reports is only worth
    surfacing when the initial snapshot did not already report it. Each
    second-pass finding is keyed by :func:`_lazy_key`:

    - the key is in the first pass — the same observation twice: skipped;
    - the key differs but the ``(finding_type, location)`` pair was seen —
      the value (or the cookie flags) changed at a known location:
      reported with :data:`_LAZY_MUTATION_NOTE`;
    - neither — storage written after the initial snapshot: reported with
      :data:`_LAZY_WRITE_NOTE`.

    Reported findings are copies with the note appended to ``detail``; the
    inputs are never mutated. Downstream passes treat them like any other
    finding: dedup folds a lazy write carrying a value the snapshot
    already reported into that finding's cross-references, and a mutation
    (a different value) survives as its own finding.
    """
    first_keys = {_lazy_key(f) for f in first_pass}
    first_locations = {_lazy_location_key(f) for f in first_pass}
    result: list[dict[str, Any]] = []
    for finding in second_pass:
        if _lazy_key(finding) in first_keys:
            continue
        note = _LAZY_MUTATION_NOTE if _lazy_location_key(finding) in first_locations else _LAZY_WRITE_NOTE
        annotated = dict(finding)
        annotated["detail"] = str(finding.get("detail", "")) + note
        result.append(annotated)
    return result


async def probe_lazy_storage(
    page: Page,
    secret_cfg: SecretPatterns,
    network_cfg: NetworkConfig,
    storage_cfg: StorageConfig,
) -> list[dict[str, Any]]:
    """Second-probe pass for lazy/SPA-mutated storage (plan Goal #5).

    A single post-``networkidle`` snapshot misses storage the page writes
    later — an SPA route change, hydration, a timer, an interaction. This
    pass waits ``storage_cfg.lazy_probe_settle_ms`` for those writes to
    land, then re-runs the value-bearing in-browser probes — Web Storage,
    IndexedDB, Cache API, OPFS, each only when its surface is in
    ``storage_cfg.surfaces`` — and returns their raw findings for
    :func:`diff_lazy_findings` to diff against the initial snapshot. The
    cookie surface is re-audited Python-side by the caller: the settle
    window lets scripts set cookies too. Same probes, same caps, same
    read-only discipline as the first pass — the pass adds a wait and a
    re-probe, never new access.
    """
    if storage_cfg.lazy_probe_settle_ms > 0:
        await asyncio.sleep(storage_cfg.lazy_probe_settle_ms / 1000.0)
    surfaces = storage_cfg.surfaces
    findings: list[dict[str, Any]] = []
    if "web_storage" in surfaces:
        findings.extend(await probe_web_storage(page, secret_cfg))
    if "indexeddb" in surfaces:
        findings.extend(await probe_indexeddb(page, secret_cfg))
    if "cache" in surfaces:
        findings.extend(await probe_cache_api(page, secret_cfg, network_cfg))
    if "opfs" in surfaces:
        findings.extend(await probe_opfs(page, secret_cfg))
    return findings


__all__ = [
    "ESCAPE_SURFACES",
    "InventoryResult",
    "SetCookieObservations",
    "StorageScanner",
    "audit_cookies",
    "build_cache_probe_script",
    "build_escapes_init_script",
    "build_escapes_probe_script",
    "build_indexeddb_probe_script",
    "build_opfs_probe_script",
    "build_posture_probe_script",
    "build_quota_probe_script",
    "build_storage_probe_script",
    "build_sw_probe_script",
    "diff_lazy_findings",
    "escape_probe_enabled",
    "inspect_set_cookie_headers",
    "probe_cache_api",
    "probe_escapes",
    "probe_indexeddb",
    "probe_inventory",
    "probe_lazy_storage",
    "probe_opfs",
    "probe_posture",
    "probe_push",
    "probe_service_worker",
    "probe_web_storage",
    "script_cookie_names",
]
