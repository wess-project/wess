"""Scan orchestration: browser lifecycle → network capture → JS walk →
secret + vulnerability matching → report.

v0.2 adds passive network capture: the interceptor attaches before
navigation, and after the walk the captured records are matched for
server fingerprints, suspicious paths, and offline CVE lookups, and
fingerprinted for JS libraries (the name + version inventory the
library CVE pass resolves against the same cache).

The client-side storage audit (Phase 7) adds the posture probe and the
post-processing passes — network-side JWT analysis, request-URL query-parameter
secret matching, cross-surface dedup by value preview, and storage↔network
correlation (wess.core.scanner.postprocess).

The lazy/SPA second-probe pass (plan Goal #5) re-runs the value-bearing
surfaces after a settle delay and diffs them against the initial
snapshot, so storage written after first paint is reported too.

The escape surfaces (the plan's "where stored data escapes" scope) are
instrumented before navigation — a context init script wraps the page's
sendBeacon / BroadcastChannel / postMessage / storage-listener APIs — and
probed after the walk, reporting what the page itself sent across the
boundary.

Exit codes:
    0 = scan completed (no findings, or findings below --fail-on threshold)
    1 = findings above --fail-on threshold (v0.5)
    2 = error (bad config, unreachable host, timeout)
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rich.console import Console

from wess.config.models import AppConfig
from wess.core.browser import BrowserController
from wess.core.network import NetworkInterceptor
from wess.core.report import render_report
from wess.core.scanner.libraries import identify_libraries
from wess.core.scanner.library_signatures import evaluate_library_probe
from wess.core.scanner.postprocess import (
    analyze_network_tokens,
    correlate_findings,
    dedup_findings,
    elevate_persistent_storage_secrets,
    mark_third_party_findings,
    scan_url_query_params,
)
from wess.core.scanner.posture import PostureFinding, build_posture_findings
from wess.core.scanner.secret import (
    Finding,
    SecretScanner,
    drop_below_severity,
    drop_low_confidence,
    severity_rank,
    sort_findings,
)
from wess.core.scanner.secret_match import SecretMatcher
from wess.core.scanner.storage import (
    InventoryResult,
    StorageScanner,
    audit_cookies,
    build_escapes_init_script,
    diff_lazy_findings,
    escape_probe_enabled,
    inspect_set_cookie_headers,
    probe_cache_api,
    probe_escapes,
    probe_indexeddb,
    probe_inventory,
    probe_lazy_storage,
    probe_opfs,
    probe_posture,
    probe_push,
    probe_service_worker,
    probe_web_storage,
    script_cookie_names,
)
from wess.core.scanner.vuln import VulnMatcher, open_cve_db
from wess.core.walker import walk_and_match
from wess.utils.logging import get_logger

log = get_logger("orchestrator")


def _report_filename(output_format: str, timestamp: datetime) -> str:
    """Build the report filename: ``<timestamp>-scan-report.<format>``."""
    return f"{timestamp.strftime('%Y-%m-%d-%H-%M-%S')}-scan-report.{output_format}"


def _severity_summary(findings: list[Finding]) -> str:
    """Build a short per-severity count string, e.g. ``2 critical, 1 high``."""
    if not findings:
        return "no findings"
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    parts = [f"{counts[s]} {s}" for s in sorted(counts, key=severity_rank)]
    return ", ".join(parts)


def _write_report(output_dir: Path, filename: str, content: str, console: Console) -> Path:
    """Write rendered report to *output_dir* and return the file path."""
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / filename
    path.write_text(content, encoding="utf-8")
    console.print(f"\n  [green]✓[/green] Report written: [cyan]{path}[/cyan]")
    return path


async def run_scan(app_config: AppConfig, console: Console) -> int:
    """Run a full scan of the target. Returns the process exit code.

    *app_config* composes the user config (``app_config.scan``: target,
    surfaces) with the engine config (``app_config.engine``: probe bounds,
    secret-detection patterns, posture name lists, binary content-type
    gating).  The body
    destructures it into ``config`` and ``engine`` so each layer is read from
    its own source.

    ``config.cli.scan.output_format`` selects the result rendering: "console"
    prints to *console*; "csv", "json", "html" write a report file named
    ``<timestamp>-scan-report.<format>`` into ``config.output_dir``.

    ``config.cli.scan.min_confidence`` names the engine confidence band whose
    floor filters the report; a label the engine's table does not define
    fails fast (exit 2) before the scan starts.  ``config.cli.scan.min_severity``
    keeps findings at or above that severity level; the scale is fixed in
    code, so an invalid level fails config validation instead.

    ``engine.risk_mapping`` supplies every finding's ``risk`` text; it is
    validated with the engine config before the scan starts, so no
    scanner reads a file while the scan runs.
    """
    config = app_config.scan
    engine = app_config.engine
    url = config.target_url
    output_format = config.cli.scan.output_format
    # Resolve the report filter's band before any scan work: a label the
    # engine's confidence_bands table does not define fails fast (exit 2)
    # instead of after the browser has run.
    bands = engine.confidence_bands
    band = config.cli.scan.min_confidence
    if band not in bands:
        console.print(f"[bold red]error:[/bold red] unknown confidence band {band!r}; engine bands: {', '.join(bands)}")
        return 2
    min_confidence = bands[band]

    console.print(f"[bold]Wess[/bold] scanning [cyan]{url}[/cyan]")
    console.print(f"  headless={config.headless}  timeout={config.timeout_seconds}s")

    try:
        ctrl = BrowserController()
        await ctrl.start(config)
    except Exception as e:
        console.print(f"\n[bold red]✗ failed to start browser:[/bold red] {e}")
        log.exception("browser start failed")
        return 2

    # Open the CVE cache (offline lookups only). A missing cache is the
    # normal pre-sync state: the scan continues without CVE data.
    cve_db = open_cve_db(engine.cache.db_path)

    try:
        async with ctrl:
            # Attach network capture BEFORE navigation so no request is missed.
            interceptor = NetworkInterceptor(engine.network)
            interceptor.attach(ctrl.page)

            # Escape-surface instrumentation (the plan's "where stored data
            # escapes" scope): wrap the page's sendBeacon / BroadcastChannel /
            # postMessage / storage-listener APIs before any page script runs,
            # so the escape probe can report what the page itself sent across
            # the boundary.  Installed only when an escape surface is enabled:
            # a scan that audits no escape never patches the page.
            if config.storage.enabled and escape_probe_enabled(config.storage):
                await ctrl.add_init_script(build_escapes_init_script(engine.probe_limits))

            await ctrl.navigate(url)
            title = await ctrl.title()
            console.print(f"  [green]✓[/green] Page loaded: [italic]{title}[/italic]")
            log.warning("captured %d network record(s)", len(interceptor.records))

            # JS object graph traversal + secret matching (in-browser).
            raw_findings = await walk_and_match(ctrl.page, config.walker, engine.secrets)
            findings = SecretScanner(engine.risk_mapping).scan(raw_findings)
            posture_findings: list[PostureFinding] = []
            # Raw findings of the surfaces the lazy second-probe pass
            # re-probes (Web Storage, IndexedDB, Cache API, OPFS, cookies):
            # the initial snapshot the lazy pass diffs against. Service
            # worker, push, posture and inventory findings are not
            # re-probed, so they are not part of the baseline.
            first_pass_raw: list[dict[str, Any]] = []

            # v0.2: header fingerprinting, suspicious paths, offline CVE lookup.
            vuln_matcher = VulnMatcher(engine.network, db=cve_db, risk_mapping=engine.risk_mapping)
            findings.extend(vuln_matcher.match(interceptor.records))

            # JS library inventory: name + version from the captured script
            # URLs, license banners, and runtime globals.  The inventory is
            # reported alongside findings as its own set; its CVE pass
            # resolves every entry against the local cache (the npm/<name>
            # rows the OSV and GitHub feeds key their advisories by) and
            # turns in-range hits into cve_match findings.  Without a cache
            # DB the inventory is still reported, unsearched.
            probed = await evaluate_library_probe(ctrl.page)
            libraries = identify_libraries(interceptor.records, probed=probed, page_url=url)
            findings.extend(vuln_matcher.match_libraries(libraries))

            # Web Storage probe (in-browser, per frame): localStorage and
            # sessionStorage in every frame's own execution context, matched
            # with the spliced JS matcher; only matched findings cross the
            # IPC boundary. Same-origin frames share their origin's storage,
            # so each origin is probed once (see probe_web_storage).
            if config.storage.enabled and "web_storage" in config.storage.surfaces:
                ws_raw = await probe_web_storage(ctrl.page, engine.secrets, engine.probe_limits)
                first_pass_raw.extend(ws_raw)
                findings.extend(StorageScanner(engine.risk_mapping).scan(ws_raw))

            # IndexedDB probe (in-browser, per frame): a read-only bounded
            # walk of every database and object store — record keys, record
            # values, Blob/File payloads under a byte cap, CryptoKey
            # presence — matched in-browser with the spliced JS matcher
            # (see probe_indexeddb).
            if config.storage.enabled and "indexeddb" in config.storage.surfaces:
                idb_raw = await probe_indexeddb(ctrl.page, engine.secrets, engine.probe_limits)
                first_pass_raw.extend(idb_raw)
                findings.extend(StorageScanner(engine.risk_mapping).scan(idb_raw))

            # Cache API probe (in-browser, per frame): keys-first
            # enumeration of every cache — cached request URL paths and
            # query parameters, response headers, and Content-Type-gated
            # body excerpts under a byte cap — matched in-browser with the
            # spliced JS matcher (see probe_cache_api).
            if config.storage.enabled and "cache" in config.storage.surfaces:
                cache_raw = await probe_cache_api(ctrl.page, engine.secrets, engine.network, engine.probe_limits)
                first_pass_raw.extend(cache_raw)
                findings.extend(StorageScanner(engine.risk_mapping).scan(cache_raw))

            # OPFS probe (in-browser, per frame): a recursive, budget- and
            # depth-capped walk of the origin-private file system —
            # text-ish file contents under a byte cap — matched in-browser
            # with the spliced JS matcher (see probe_opfs).
            if config.storage.enabled and "opfs" in config.storage.surfaces:
                opfs_raw = await probe_opfs(ctrl.page, engine.secrets, engine.probe_limits)
                first_pass_raw.extend(opfs_raw)
                findings.extend(StorageScanner(engine.risk_mapping).scan(opfs_raw))

            # Service Worker probe (in-browser, per frame): the origin's
            # service worker registrations — enumerated as findings, the
            # controlled page flagged, and each registration's scripts
            # fetched and scanned as JS with the spliced matcher (see
            # probe_service_worker).
            if config.storage.enabled and "service_worker" in config.storage.surfaces:
                sw_raw = await probe_service_worker(ctrl.page, engine.secrets, engine.probe_limits)
                findings.extend(StorageScanner(engine.risk_mapping).scan(sw_raw))

            # Push probe (in-browser, per frame): the push subscriptions
            # hanging off the origin's service worker registrations — the
            # endpoint (a bearer-like URL) reported as a finding, VAPID
            # applicationServerKey presence noted (see probe_push).
            if config.storage.enabled and "push" in config.storage.surfaces:
                push_raw = await probe_push(ctrl.page, engine.secrets, engine.probe_limits)
                findings.extend(StorageScanner(engine.risk_mapping).scan(push_raw))

            # Escape probe (in-browser, per frame): reads the recordings the
            # pre-navigation instrumentation accumulated from document start —
            # sendBeacon endpoints (URL query parameters and payload),
            # BroadcastChannel / storage-event cross-tab propagation, and
            # wildcard postMessage content — and matches them with the spliced
            # matcher (see probe_escapes).  Not part of the lazy-pass baseline:
            # the recordings are read once, after the walk.
            if config.storage.enabled and escape_probe_enabled(config.storage):
                escapes_raw = await probe_escapes(ctrl.page, engine.secrets, config.storage, engine.probe_limits)
                findings.extend(StorageScanner(engine.risk_mapping).scan(escapes_raw))

            # Client-side storage audit (cookies), after the page has
            # populated its storage: cookies([url]) covers every cookie the
            # browser sends to the scanned URL, HttpOnly ones included; the
            # document.cookie / cookieStore view cross-checks what page
            # scripts can read; the captured Set-Cookie headers say which
            # cookies were server-set vs script-set and whether SameSite
            # was ever sent.
            if config.storage.enabled and "cookies" in config.storage.surfaces:
                cookie_raw = audit_cookies(
                    await ctrl.cookies(url),
                    await script_cookie_names(ctrl.page),
                    inspect_set_cookie_headers(interceptor.records),
                    url,
                    config.storage,
                    engine.secrets,
                )
                first_pass_raw.extend(cookie_raw)
                findings.extend(StorageScanner(engine.risk_mapping).scan(cookie_raw))

            # Lazy/SPA second-probe pass (plan Goal #5): the initial
            # snapshot ran right after the page settled, but SPAs write
            # storage later — route changes, hydration, timers.  Wait the
            # configured settle delay, re-run the value-bearing probes
            # (and the Python-side cookie audit — the settle window lets
            # scripts set cookies too), and report only what the snapshot
            # missed: new writes and value/flag mutations, each annotated
            # in its detail.  The findings join the same post-processing
            # (elevation, dedup, correlation) as every other surface.
            if config.storage.enabled and config.storage.lazy_probe_enabled:
                second_raw = await probe_lazy_storage(
                    ctrl.page, engine.secrets, engine.network, config.storage, engine.probe_limits
                )
                if "cookies" in config.storage.surfaces:
                    second_raw.extend(
                        audit_cookies(
                            await ctrl.cookies(url),
                            await script_cookie_names(ctrl.page),
                            inspect_set_cookie_headers(interceptor.records),
                            url,
                            config.storage,
                            engine.secrets,
                        )
                    )
                lazy_raw = diff_lazy_findings(first_pass_raw, second_raw)
                if lazy_raw:
                    log.info(
                        "lazy second probe: %d finding(s) written or changed after the initial snapshot",
                        len(lazy_raw),
                    )
                findings.extend(StorageScanner(engine.risk_mapping).scan(lazy_raw))

            # Quota/persistence inventory (in-browser, per origin): the
            # origin's storage usage-vs-quota and persistent-bucket state as
            # storage_quota info findings; the persisted map feeds the
            # severity elevation below (a secret in persistent storage
            # survives eviction and restarts).
            inventory = InventoryResult([], {}, "")
            if config.storage.enabled and config.storage.quota_enabled and "quota" in config.storage.surfaces:
                inventory = await probe_inventory(ctrl.page, config.storage.quota_usage_threshold)
                findings.extend(StorageScanner(engine.risk_mapping).scan(inventory.findings))

            # Mark findings whose location points at a domain other than the
            # scan target's: network findings are located at the record URL
            # (a third-party CDN, font host, or analytics endpoint), and
            # storage findings from cross-origin frames carry an @<origin>
            # suffix.  Runs before dedup so a folded finding can inherit the
            # flag from any of its members.
            findings = mark_third_party_findings(findings, url)

            # Posture probe (in-browser, per frame): permission grants via
            # navigator.permissions.query(), feature-policy blocks, and the
            # security-context state — deterministic API state, reported as
            # slim observations (no severity or confidence); no permission is
            # ever requested or changed (see probe_posture).
            if config.storage.enabled and config.storage.posture_enabled and "posture" in config.storage.surfaces:
                posture_raw = await probe_posture(ctrl.page, engine.posture)
                posture_findings.extend(build_posture_findings(posture_raw))

            # Phase 7: network-side JWT analysis, request-URL query-parameter
            # secret matching, cross-surface dedup by value preview, and
            # storage↔network correlation.  These run under the
            # storage master switch alone (not the surfaces list): a stored
            # token that also rides a captured request header is a stronger
            # signal than either surface alone, and the passes fold whatever
            # the enabled surfaces reported.
            if config.storage.enabled:
                # Persistence elevates storage_secret severity before dedup:
                # the elevated rank can change which folded member a
                # same-value group keeps.
                if any(inventory.persisted.values()):
                    findings = elevate_persistent_storage_secrets(
                        findings,
                        {origin for origin, granted in inventory.persisted.items() if granted},
                        inventory.main_origin,
                    )
                matcher = SecretMatcher(engine.secrets)
                net_raw = analyze_network_tokens(interceptor.records, matcher)
                url_raw = scan_url_query_params(interceptor.records, matcher)
                findings.extend(StorageScanner(engine.risk_mapping).scan(net_raw))
                findings.extend(StorageScanner(engine.risk_mapping).scan(url_raw))
                findings = dedup_findings(findings)
                findings = correlate_findings(findings, interceptor.records)

            sort_findings(findings)

            # The report filters: the resolved confidence floor (the band named
            # by cli.scan.min_confidence) and the severity level named by
            # cli.scan.min_severity each drop findings the report would
            # otherwise show.  Posture findings carry no severity or confidence
            # and pass through untouched.
            findings = drop_low_confidence(findings, min_confidence)
            findings = drop_below_severity(findings, config.cli.scan.min_severity)

            if output_format == "console":
                render_report(
                    [*findings, *posture_findings],
                    output_format="console",
                    console=console,
                    url=url,
                    libraries=libraries,
                    bands=engine.confidence_bands,
                )
            else:
                rendered = render_report(
                    [*findings, *posture_findings],
                    output_format=output_format,
                    console=console,
                    url=url,
                    libraries=libraries,
                    bands=engine.confidence_bands,
                )
                if rendered is not None:
                    filename = _report_filename(output_format, datetime.now(UTC))
                    _write_report(config.output_dir, filename, rendered, console)

            console.print(f"\n[bold]Scan complete[/bold] — {_severity_summary(findings)}")
            return 0
    except Exception as e:
        console.print(f"\n[bold red]✗ Scan error:[/bold red] {e}")
        log.exception("scan failed")
        return 2


__all__ = ["run_scan"]
