"""The per-frame probe runner and the probe entry points.

Every in-browser probe runs the same discipline (:func:`_run_frame_probe`):
one ``frame.evaluate`` per distinct origin — each probe runs in that frame's
own execution context, so a cross-origin iframe is matched against *its*
origin's storage (the CHIPS-partitioned bucket when the iframe is
partitioned).  Same-origin frames share their origin's storage and are
probed once.  Findings from frames whose origin differs from the page's
carry an ``@<origin>`` suffix on the location.  A frame whose probe access
throws or that detaches mid-probe is skipped with a debug log, never a
failure.

The probe-native finding types pass through untouched: ``vuln_path`` (a
cached request URL whose path matches ``network.suspicious_paths``),
``service_worker`` (a registration enumerated for the origin, or the page
controlled by one), ``push_subscription`` (a push subscription endpoint
present on one of the origin's registrations), ``storage_quota`` (the
quota/persistence inventory's findings), and the escape types
``beacon_exposure``, ``cross_tab_leak`` and ``wildcard_postmessage``.  The
Posture probe's slim ``{location, detail}`` dicts pass through untyped —
:mod:`wess.core.scanner.posture` stamps the ``permission_posture`` type.
The matcher-shaped types (``storage_secret``, ``token_analysis``,
``secret_placeholder``) leave as the JS matcher's wire shape; the shared
:class:`~wess.core.scanner.adapter.SecretScanner` adapter turns them into
Finding dataclasses.

The escape surfaces (``ESCAPE_SURFACES``) share one instrumentation init
script and one probe asset; :func:`escape_probe_enabled` gates both halves
of the escape pass on ``storage.surfaces``.

Privacy policy: values cross the IPC boundary only as ≤ preview_limit-char previews,
and every probe is read-only — none writes, deletes, or changes anything it
inspects.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any, Final, cast

from playwright.async_api import Error, Page

from wess.config.engine_models import FindingScoring, NetworkEngine, PostureEngine, ProbeLimits, SecretPatterns
from wess.config.user_models import StorageConfig
from wess.core.locations import origin_of, with_origin
from wess.core.scanner.secret_match import RawFinding, patterns_payload
from wess.core.scanner.storage.assets import (
    build_cache_probe_script,
    build_escapes_probe_script,
    build_indexeddb_probe_script,
    build_opfs_probe_script,
    build_posture_probe_script,
    build_storage_probe_script,
    build_sw_probe_script,
)
from wess.utils.logging import get_logger

log = get_logger("storage")
#: The escape surfaces:
#: ``beacon`` (``navigator.sendBeacon`` endpoints), ``cross_tab``
#: (BroadcastChannel messages and storage-event listeners) and
#: ``postmessage`` (wildcard-``*`` postMessage calls).  One instrumentation
#: init script and one probe asset serve all three; the per-surface scan
#: flags gate each half, so deselecting one surface never leaks another's
#: recordings across the IPC boundary.
ESCAPE_SURFACES = ("beacon", "cross_tab", "postmessage")

#: The value-bearing surfaces: the surfaces whose stored values can change
#: after first paint, and whose first-pass findings form the snapshot the
#: lazy second-probe pass diffs against
#: (:mod:`~wess.core.scanner.storage.lazy`).  The orchestrator marks a
#: storage stage baseline when its surface belongs to this set; the lazy
#: pass re-probes every member but ``cookies`` in-browser — the
#: orchestrator re-audits cookies Python-side, because the audit is not a
#: browser probe.  A new value-bearing surface belongs here, in the
#: orchestrator's stage table, and in the lazy pass's dispatch: the parity
#: test in ``tests/test_storage_probes.py`` fails when the dispatch and
#: this set disagree.
VALUE_BEARING_SURFACES: Final[frozenset[str]] = frozenset({"web_storage", "indexeddb", "cache", "opfs", "cookies"})


def escape_probe_enabled(storage_cfg: StorageConfig) -> bool:
    """True when at least one escape surface is enabled.

    Gates both halves of the escape pass: the orchestrator installs the
    instrumentation init script (:func:`build_escapes_init_script`) only
    when this is true — a scan that audits no escape surface never
    patches the page's APIs — and :func:`probe_escapes` passes the
    per-surface scan flags from the same list.
    """
    return any(name in storage_cfg.surfaces for name in ESCAPE_SURFACES)


async def _run_frame_probe(
    page: Page,
    script: str,
    args: str,
    surface_label: str,
    on_frame: Callable[[str, str, dict[str, Any]], None] | None = None,
) -> list[RawFinding]:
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
    findings: list[RawFinding] = []
    seen_origins: set[str] = set()
    main_origin = origin_of(page.url)
    for frame in page.frames:
        origin = origin_of(frame.url)
        if origin in seen_origins:
            continue
        seen_origins.add(origin)
        try:
            result = await frame.evaluate(f"({script})({args})")
        except Error as e:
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
                f["location"] = with_origin(f["location"], origin)
            # The probe ran in the browser: the dict carries the wire
            # shape, the values are untrusted until the adapter validates.
            findings.append(cast("RawFinding", f))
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


async def probe_web_storage(page: Page, secret_cfg: SecretPatterns, limits: ProbeLimits) -> list[RawFinding]:
    """Run the Web Storage probe in every frame; return raw finding dicts.

    One ``frame.evaluate`` per distinct origin via :func:`_run_frame_probe`:
    each probe runs in that frame's own execution context, so a cross-origin
    iframe is matched against *its* origin's storage (the CHIPS-partitioned
    bucket when the iframe is partitioned), and findings from frames whose
    origin differs from the page's carry an ``@<origin>`` suffix on the
    location (e.g. ``localStorage:token@https://cdn.example``).
    """
    script = build_storage_probe_script()
    args = json.dumps({"maxKeysPerStore": limits.max_keys_per_store, "patterns": patterns_payload(secret_cfg)})
    return await _run_frame_probe(page, script, args, "Web Storage")


async def probe_indexeddb(
    page: Page, secret_cfg: SecretPatterns, limits: ProbeLimits, scoring: FindingScoring
) -> list[RawFinding]:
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
            "maxRecordsPerStore": limits.max_records_per_store,
            "maxBlobBytes": limits.max_blob_bytes,
            "maxDepth": limits.max_record_depth,
            "patterns": patterns_payload(secret_cfg),
            "scoring": scoring.model_dump(),
        }
    )
    return await _run_frame_probe(page, script, args, "IndexedDB")


async def probe_cache_api(
    page: Page, secret_cfg: SecretPatterns, network_engine: NetworkEngine, limits: ProbeLimits, scoring: FindingScoring
) -> list[RawFinding]:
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
            "maxEntriesPerCache": limits.max_cache_entries,
            "maxBodyBytes": limits.max_body_bytes,
            "suspiciousPaths": list(network_engine.suspicious_paths),
            "patterns": patterns_payload(secret_cfg),
            "scoring": scoring.model_dump(),
        }
    )
    return await _run_frame_probe(page, script, args, "Cache API")


async def probe_opfs(page: Page, secret_cfg: SecretPatterns, limits: ProbeLimits) -> list[RawFinding]:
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
            "maxEntries": limits.max_opfs_entries,
            "maxDepth": limits.max_opfs_depth,
            "maxFileBytes": limits.max_opfs_file_bytes,
            "patterns": patterns_payload(secret_cfg),
        }
    )
    return await _run_frame_probe(page, script, args, "OPFS")


async def probe_service_worker(
    page: Page, secret_cfg: SecretPatterns, limits: ProbeLimits, scoring: FindingScoring
) -> list[RawFinding]:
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
            "maxRegistrations": limits.max_sw_registrations,
            "maxScriptBytes": limits.max_sw_script_bytes,
            "scanServiceWorker": True,
            "scanPush": False,
            "patterns": patterns_payload(secret_cfg),
            "scoring": scoring.model_dump(),
        }
    )
    return await _run_frame_probe(page, script, args, "Service Worker")


async def probe_push(page: Page, secret_cfg: SecretPatterns, limits: ProbeLimits, scoring: FindingScoring) -> list[RawFinding]:
    """Run the Push probe in every frame; return raw finding dicts.

    Same per-frame discipline as :func:`probe_web_storage`: one
    ``frame.evaluate`` per distinct origin, findings from foreign frames
    carrying the ``@<origin>`` suffix. The probe is read-only: for each
    service worker registration it reads
    ``registration.pushManager.getSubscription()`` and reports an existing
    subscription as a probe-native ``push_subscription`` finding — the
    endpoint (a bearer-like URL) as a ≤ preview_limit-char preview — noting whether a
    VAPID ``applicationServerKey`` was supplied. No subscription is ever
    created or modified.
    """
    script = build_sw_probe_script()
    args = json.dumps(
        {
            "maxRegistrations": limits.max_sw_registrations,
            "maxScriptBytes": limits.max_sw_script_bytes,
            "scanServiceWorker": False,
            "scanPush": True,
            "patterns": patterns_payload(secret_cfg),
            "scoring": scoring.model_dump(),
        }
    )
    return await _run_frame_probe(page, script, args, "Push")


async def probe_posture(page: Page, posture_engine: PostureEngine) -> list[RawFinding]:
    """Run the Posture probe in every frame; return raw posture dicts.

    Same per-frame discipline as :func:`probe_web_storage`: one
    ``frame.evaluate`` per distinct origin.  The probe is read-only and
    needs no matcher — posture findings match no secrets: it queries
    ``navigator.permissions.query()`` for the security-relevant permission
    names the engine config lists (``posture.permissions``), reads the
    document's feature policy
    (``document.featurePolicy``), and records the security-context state
    (``window.isSecureContext``).  Only granted permissions, blocked
    features, and an insecure context are reported, as slim
    ``{location, detail}`` dicts at ``permission:<name>`` /
    ``feature-policy:<feature>`` / ``security-context``; an unsupported name
    or absent API is skipped,
    never fatal.
    """
    script = build_posture_probe_script()
    return await _run_frame_probe(
        page,
        script,
        json.dumps({"permissions": list(posture_engine.permissions), "features": list(posture_engine.features)}),
        "Posture",
    )


async def probe_escapes(
    page: Page, secret_cfg: SecretPatterns, storage_cfg: StorageConfig, limits: ProbeLimits, scoring: FindingScoring
) -> list[RawFinding]:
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
            "maxBlobBytes": limits.max_blob_bytes,
            "scanBeacon": "beacon" in surfaces,
            "scanCrossTab": "cross_tab" in surfaces,
            "scanPostMessage": "postmessage" in surfaces,
            "patterns": patterns_payload(secret_cfg),
            "scoring": scoring.model_dump(),
        }
    )
    script = build_escapes_probe_script()
    return await _run_frame_probe(page, script, args, "Escapes")
