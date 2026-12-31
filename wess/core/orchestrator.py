"""Scan orchestration: browser lifecycle → network capture → JS walk →
secret + vulnerability matching → report.

Passive network capture: the interceptor attaches before navigation, and
after the walk the captured records are matched for server fingerprints,
suspicious paths, direct object references (the IDOR surface), and CVE
lookups — online feed queries by default, the synced local cache with
``--offline`` — and fingerprinted for JS libraries (the name + version
inventory the library CVE pass resolves against the same source).

The client-side storage audit runs the posture probe and the
post-processing passes — network-side JWT analysis, request-URL
query-parameter secret matching, request-header secret matching,
request-body secret matching, cross-surface dedup by value preview,
persistent-storage elevation, and storage↔network correlation
(wess.core.scanner.postprocess).

The lazy/SPA second-probe pass re-runs the value-bearing surfaces after
a settle delay and diffs them against the initial snapshot, so storage
written after first paint is reported too.

The escape surfaces are instrumented before navigation — a context init
script wraps the page's sendBeacon / BroadcastChannel / postMessage /
storage-listener APIs — and probed after the walk, reporting what the
page itself sent across the boundary.

The pipeline is an ordered registry of named stages (:data:`STAGES`) over
a mutable :class:`ScanContext`: ``run_scan`` builds the context, opens
the browser and the CVE source (the synced cache file, or the online
feed lookup that seeds a throwaway in-memory cache), runs the stages in
order, and renders.
The order is a correctness contract — the escape instrumentation before
navigation, capture before collection, third-party marking before
post-process (a fold inherits the flag), filters last — and
``tests/test_orchestrator.py`` asserts it.

Exit codes:
    0 = scan completed
    1 = gate violation (--fail-on: a reported finding at or above the level)
    2 = error (bad config, unreachable host, timeout, or a gated --offline
        scan whose CVE cache cannot supply data)
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple

import httpx
from rich.console import Console
from rich.markup import escape

from wess.config.engine_models import AppConfig, EngineConfig
from wess.config.user_models import ScanConfig, StorageConfig
from wess.config.vocabulary import FAIL_ON_OFF
from wess.core.browser import BrowserController
from wess.core.findings import (
    Finding,
    drop_below_severity,
    drop_low_confidence,
    severity_rank,
    sort_findings,
)
from wess.core.network import NetworkInterceptor
from wess.core.report import _placeholder_note, _severity_summary, _split_placeholders, render_report, render_summary
from wess.core.scanner.adapter import SecretScanner
from wess.core.scanner.libraries import Library, identify_libraries
from wess.core.scanner.library_signatures import evaluate_library_probe
from wess.core.scanner.postprocess import (
    analyze_network_tokens,
    correlate_findings,
    dedup_findings,
    elevate_persistent_storage_secrets,
    mark_third_party_findings,
    scan_request_bodies,
    scan_request_headers,
    scan_url_query_params,
)
from wess.core.scanner.posture import PostureFinding, build_posture_findings
from wess.core.scanner.secret_match import RawFinding, SecretMatcher
from wess.core.scanner.storage import (
    VALUE_BEARING_SURFACES,
    InventoryResult,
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
from wess.core.scanner.vuln import VulnMatcher
from wess.core.walker import walk_and_match
from wess.db.models import CveDatabase, open_cve_db
from wess.db.online import OnlineCveLookup, PackageQuery, ProductQuery
from wess.utils.logging import get_logger

log = get_logger("orchestrator")


def _report_filename(output_format: str, timestamp: datetime) -> str:
    """Build the report filename: ``<timestamp>-scan-report.<format>``."""
    return f"{timestamp.strftime('%Y-%m-%d-%H-%M-%S')}-scan-report.{output_format}"


def _summary_filename(timestamp: datetime) -> str:
    """Build the executive-summary filename: ``<timestamp>-scan-summary.txt``.

    Shares the report's timestamp stem, so one scan's report file and
    summary file sit side by side in the output directory.
    """
    return f"{timestamp.strftime('%Y-%m-%d-%H-%M-%S')}-scan-summary.txt"


def _write_report(output_dir: Path, filename: str, content: str, console: Console, label: str = "Report written") -> Path:
    """Write rendered report to *output_dir* and return the file path.

    *label* names the artifact on the console's confirmation line —
    ``Report written`` for the scan report, ``Summary written`` for the
    executive summary written beside it.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / filename
    path.write_text(content, encoding="utf-8")
    console.print(f"\n  [green]✓[/green] {label}: [cyan]{path}[/cyan]")
    return path


#: Copy-pasteable way to populate the local cache an offline scan reads.
SYNC_CACHE_STEPS = "uv run wess sync-cache --source all"


def _warn_offline_cve_cache(console: Console, db_path: Path, state: str) -> None:
    """Warn on the live console that an offline scan will skip CVE lookups.

    *state* names why the cache is unusable (``is empty``, ``is missing or
    unusable``).  The warning goes to the live *console*, so it is shown
    whatever ``--output-format`` is; it always carries the copy-pasteable
    steps to populate the cache.
    """
    console.print(
        f"\n[bold yellow]warning:[/bold yellow] local CVE cache {state} ({db_path}) — "
        "this offline scan will skip CVE lookups.\n"
        "To populate the cache run the following, then re-run the scan:\n"
        f"  {SYNC_CACHE_STEPS}\n"
    )


def _open_offline_cve_db(engine: EngineConfig, console: Console) -> CveDatabase | None:
    """Open the synced file cache for an offline scan.

    An empty cache — missing, unusable, or holding zero rows — is the
    normal pre-sync state: the scan proceeds without CVE data, but the
    console gets the warning with the steps to populate the cache.
    """
    cve_db = open_cve_db(engine.cache.db_path)
    if cve_db is None:
        _warn_offline_cve_cache(console, engine.cache.db_path, "is missing or unusable")
    elif cve_db.count_cves() == 0:
        _warn_offline_cve_cache(console, engine.cache.db_path, "is empty")
    return cve_db


def _summary_notes(config: ScanConfig, cve_db: CveDatabase | None) -> list[str]:
    """Coverage notes for the executive summary: what the scan could not see.

    An offline scan whose cache cannot supply CVE data skipped every
    component-vulnerability lookup; the summary says so in as many words —
    a finding-free report from such a run is not a clean bill of health.
    Online scans query the live feeds, so they carry no note.
    """
    notes: list[str] = []
    if config.cli.scan.offline and (cve_db is None or cve_db.count_cves() == 0):
        notes.append(
            "CVE lookups were skipped: the local cache is empty or missing, so component "
            f"vulnerabilities were not assessed. Populate the cache with: {SYNC_CACHE_STEPS}"
        )
    return notes


def _hollow_gate_refusal(config: ScanConfig, db_path: Path) -> str | None:
    """Why a gated offline scan must refuse to run — ``None`` when it may proceed.

    A ``--fail-on`` gate counts CVE findings among its violations, so an
    offline scan whose cache cannot supply CVE data would gate on a report
    that never looked: the cache file is missing or unusable, or it holds
    zero rows.  An ungated scan keeps the lenient pre-sync behaviour (the
    console warning plus the summary's coverage note), and an online scan
    queries the live feeds — neither is ever refused.
    """
    if config.cli.scan.fail_on == FAIL_ON_OFF or not config.cli.scan.offline:
        return None
    cve_db = open_cve_db(db_path)
    if cve_db is None:
        return "is missing or unusable"
    if cve_db.count_cves() == 0:
        return "is empty"
    return None


def _gate_violations(findings: Sequence[Finding], fail_on: str) -> list[Finding]:
    """The *findings* that fail a ``--fail-on`` gate: the ones at or above *fail_on*.

    The gate counts the reported set — *findings* is the context's post-filter
    list, exactly what the report shows.  Demoted placeholder values never
    gate: the vendor-documented dummies the summary footnotes are not
    actionable, and failing a build over them would train operators to ignore
    the gate.
    """
    threshold = severity_rank(fail_on)
    return [f for f in findings if f.finding_type != "secret_placeholder" and severity_rank(f.severity) <= threshold]


class _SurfaceStage(NamedTuple):
    """One storage surface in collection order.

    *enabled* is the stage's gating predicate — a ``storage.surfaces``
    list entry (the predicate names the surface it gates), an affine
    flag, or the escape predicate; *probe* returns the surface's raw
    finding dicts; *baseline* marks the value-bearing surfaces — a stage
    is baseline when its surface belongs to
    :data:`~wess.core.scanner.storage.runners.VALUE_BEARING_SURFACES`,
    the single source of that set (Web Storage, IndexedDB, Cache API,
    OPFS, cookies): their raw findings form the snapshot the lazy
    second-probe pass diffs against.  Service worker, push and escape
    findings are not re-probed, so they are not part of the baseline.
    """

    enabled: Callable[[StorageConfig], bool]
    probe: Callable[[], Awaitable[list[RawFinding]]]
    baseline: bool


def _in_surfaces(surface: str) -> Callable[[StorageConfig], bool]:
    """The gating predicate of a ``storage.surfaces`` list entry."""
    return lambda cfg: surface in cfg.surfaces


async def _collect_findings(
    ctrl: BrowserController,
    config: ScanConfig,
    engine: EngineConfig,
    interceptor: NetworkInterceptor,
    url: str,
    findings: list[Finding],
) -> tuple[list[Finding], InventoryResult]:
    """Probe the enabled storage surfaces; return the findings and the quota inventory.

    The storage master switch is checked once here, and every surface is a
    named stage probed in order (see :class:`_SurfaceStage`).  The lazy
    second-probe pass follows the surfaces it re-probes, and the
    quota/persistence inventory follows them too — its persisted map feeds
    the elevation in :func:`_postprocess`.  The posture probe and the
    report filters are later stages of :data:`STAGES`: their own
    lifetimes.
    """
    storage_cfg = config.storage
    inventory = InventoryResult([], {}, "")
    if not storage_cfg.enabled:
        return findings, inventory

    scanner = SecretScanner(engine.risk_mapping)
    first_pass_raw: list[RawFinding] = []

    async def _cookie_raw() -> list[RawFinding]:
        """The Python-side cookie audit over the current jar, script view and captured headers."""
        return audit_cookies(
            await ctrl.cookies(url),
            await script_cookie_names(ctrl.page),
            inspect_set_cookie_headers(interceptor.records),
            url,
            storage_cfg,
            engine.secrets,
            scoring=engine.finding_scoring,
        )

    stages: tuple[_SurfaceStage, ...] = (
        _SurfaceStage(
            _in_surfaces("web_storage"),
            lambda: probe_web_storage(ctrl.page, engine.secrets, engine.probe_limits),
            "web_storage" in VALUE_BEARING_SURFACES,
        ),
        _SurfaceStage(
            _in_surfaces("indexeddb"),
            lambda: probe_indexeddb(ctrl.page, engine.secrets, engine.probe_limits, engine.finding_scoring),
            "indexeddb" in VALUE_BEARING_SURFACES,
        ),
        _SurfaceStage(
            _in_surfaces("cache"),
            lambda: probe_cache_api(ctrl.page, engine.secrets, engine.network, engine.probe_limits, engine.finding_scoring),
            "cache" in VALUE_BEARING_SURFACES,
        ),
        _SurfaceStage(
            _in_surfaces("opfs"),
            lambda: probe_opfs(ctrl.page, engine.secrets, engine.probe_limits),
            "opfs" in VALUE_BEARING_SURFACES,
        ),
        _SurfaceStage(
            _in_surfaces("service_worker"),
            lambda: probe_service_worker(ctrl.page, engine.secrets, engine.probe_limits, engine.finding_scoring),
            False,
        ),
        _SurfaceStage(
            _in_surfaces("push"),
            lambda: probe_push(ctrl.page, engine.secrets, engine.probe_limits, engine.finding_scoring),
            False,
        ),
        # The escape family: one stage for sendBeacon, cross-tab and
        # postMessage recordings, gated on the escape predicate.
        _SurfaceStage(
            escape_probe_enabled,
            lambda: probe_escapes(ctrl.page, engine.secrets, storage_cfg, engine.probe_limits, engine.finding_scoring),
            False,
        ),
        _SurfaceStage(_in_surfaces("cookies"), _cookie_raw, "cookies" in VALUE_BEARING_SURFACES),
    )
    for stage in stages:
        if not stage.enabled(storage_cfg):
            continue
        raw = await stage.probe()
        if stage.baseline:
            first_pass_raw.extend(raw)
        findings.extend(scanner.scan(raw))

    # Lazy/SPA second-probe pass: the initial snapshot ran right after the
    # page settled, but SPAs write storage later — route changes,
    # hydration, timers.  Wait the configured settle delay, re-run the
    # value-bearing probes (and the Python-side cookie audit — the settle
    # window lets scripts set cookies too), and report only what the
    # snapshot missed: new writes and value/flag mutations, each annotated
    # in its detail.  The findings join the same post-processing
    # (elevation, dedup, correlation) as every other surface.
    if storage_cfg.lazy_probe_enabled:
        second_raw = await probe_lazy_storage(
            ctrl.page, engine.secrets, engine.network, storage_cfg, engine.probe_limits, engine.finding_scoring
        )
        if "cookies" in storage_cfg.surfaces:
            second_raw.extend(await _cookie_raw())
        lazy_raw = diff_lazy_findings(first_pass_raw, second_raw)
        if lazy_raw:
            log.info("lazy second probe: %d finding(s) written or changed after the initial snapshot", len(lazy_raw))
        findings.extend(scanner.scan(lazy_raw))

    # Quota/persistence inventory (in-browser, per origin): the origin's
    # storage usage-vs-quota and persistent-bucket state as storage_quota
    # info findings; the persisted map feeds the severity elevation in
    # _postprocess (a secret in persistent storage survives eviction and
    # restarts).
    if storage_cfg.quota_enabled and "quota" in storage_cfg.surfaces:
        inventory = await probe_inventory(ctrl.page, storage_cfg.quota_usage_threshold, engine.finding_scoring)
        findings.extend(scanner.scan(inventory.findings))

    return findings, inventory


def _postprocess(
    findings: list[Finding],
    interceptor: NetworkInterceptor,
    config: ScanConfig,
    engine: EngineConfig,
    inventory: InventoryResult,
) -> list[Finding]:
    """The storage-gated cross-surface passes, in their load-bearing order.

    The order is the contract: persistence elevation runs before dedup
    (an elevated rank can change which folded member a same-value group
    keeps), and dedup runs before correlate (correlate annotates the
    folded set).  Mark-third-party already ran — an earlier stage of
    :data:`STAGES` — so a fold inherits the flag from any of its
    members.  The passes run under the storage master switch alone (not
    the surfaces list): a stored token that also rides a captured request
    header is a stronger signal than either surface alone, and the passes
    fold whatever the enabled surfaces reported.
    """
    if not config.storage.enabled:
        return findings
    if any(inventory.persisted.values()):
        findings = elevate_persistent_storage_secrets(
            findings,
            {origin for origin, granted in inventory.persisted.items() if granted},
            inventory.main_origin,
        )
    matcher = SecretMatcher(engine.secrets)
    net_raw = analyze_network_tokens(interceptor.records, matcher)
    url_raw = scan_url_query_params(interceptor.records, matcher)
    hdr_raw = scan_request_headers(interceptor.records, matcher, engine.network.request_header_scan_exclusions)
    body_raw = scan_request_bodies(interceptor.records, matcher)
    scanner = SecretScanner(engine.risk_mapping)
    findings.extend(scanner.scan(net_raw))
    findings.extend(scanner.scan(url_raw))
    findings.extend(scanner.scan(hdr_raw))
    findings.extend(scanner.scan(body_raw))
    findings = dedup_findings(findings)
    return correlate_findings(findings, interceptor.records)


@dataclass
class ScanContext:
    """One scan's mutable state, threaded through the stage pipeline.

    The inputs — the user config, the engine config, the target, the
    resolved confidence floor, the console — and the live scan handles
    (controller, interceptor, vulnerability matcher) are fixed when
    :func:`run_scan` builds the context, before the first stage runs.
    The outputs (findings, posture findings, quota inventory, library
    inventory) start empty and are filled in :data:`STAGES` order; the
    order is the contract and a test asserts it.
    """

    config: ScanConfig
    engine: EngineConfig
    url: str
    min_confidence: float
    console: Console
    controller: BrowserController
    interceptor: NetworkInterceptor
    vuln_matcher: VulnMatcher

    #: The online CVE lookup (default scans): the ``vuln_match`` and
    #: ``libraries`` stages seed its in-memory cache from live feed
    #: queries before their match passes run, and the matcher reads that
    #: cache exactly like the synced file cache.  ``None`` in offline
    #: mode, where the matcher's DB is the cache file opened at startup.
    online: OnlineCveLookup | None = None

    findings: list[Finding] = field(default_factory=list)
    posture_findings: list[PostureFinding] = field(default_factory=list)
    inventory: InventoryResult = field(default_factory=lambda: InventoryResult([], {}, ""))
    libraries: list[Library] = field(default_factory=list)


StageFn = Callable[[ScanContext], Awaitable[None]]


class _Stage(NamedTuple):
    """One pipeline stage: *name* identifies it in the registry and the
    order test, *run* is the async pass over the context."""

    name: str
    run: StageFn


async def _stage_escape_instrumentation(ctx: ScanContext) -> None:
    """Install the escape-surface instrumentation before any page script runs.

    The init script wraps the page's sendBeacon / BroadcastChannel /
    postMessage / storage-listener APIs, so the escape probe can report
    what the page itself sent across the boundary.  Installed only when
    an escape surface is enabled: a scan that audits no escape never
    patches the page.
    """
    storage_cfg = ctx.config.storage
    if storage_cfg.enabled and escape_probe_enabled(storage_cfg):
        await ctx.controller.add_init_script(build_escapes_init_script(ctx.engine.probe_limits))


async def _stage_navigate(ctx: ScanContext) -> None:
    """Navigate to the target — network capture is already attached."""
    await ctx.controller.navigate(ctx.url)
    title = await ctx.controller.title()
    ctx.console.print(f"  [green]✓[/green] Page loaded: [italic]{title}[/italic]")
    # Routine per-scan count, not an anomaly: INFO keeps it out of the
    # default (WARNING) output instead of warning on every healthy scan.
    log.info("captured %d network record(s)", len(ctx.interceptor.records))


async def _stage_walk(ctx: ScanContext) -> None:
    """JS object graph traversal + secret matching (in-browser)."""
    raw = await walk_and_match(ctx.controller.page, ctx.config.walker, ctx.engine.secrets)
    ctx.findings.extend(SecretScanner(ctx.engine.risk_mapping).scan(raw))


async def _stage_vuln_match(ctx: ScanContext) -> None:
    """Header fingerprinting, suspicious paths, IDOR references, CVE lookup.

    Online by default: the fingerprinted products are queried against
    the online feeds (NVD, GitHub Advisory, OSV) and seeded into the
    matcher's in-memory cache before the match pass runs.  ``--offline``
    resolves them from the synced file cache instead — no query; the
    matcher reads the cache as built.
    """
    if ctx.online is not None:
        fingerprints = ctx.vuln_matcher.header_fingerprints(ctx.interceptor.records)
        await ctx.online.add_products([ProductQuery(fp.product, fp.version) for _, fp in fingerprints])
    ctx.findings.extend(ctx.vuln_matcher.match(ctx.interceptor.records))


async def _stage_libraries(ctx: ScanContext) -> None:
    """JS library inventory: name + version from the captured script URLs,
    license banners, and runtime globals.

    The inventory is reported alongside findings as its own set; its CVE
    pass resolves every entry against the npm/<name> rows the OSV and
    GitHub feeds key their advisories by and turns in-range hits into
    cve_match findings.  Online by default those rows are queried live
    and seeded into the matcher's in-memory cache before the pass runs;
    ``--offline`` reads them from the synced file cache.  Without any
    CVE data the inventory is still reported, unsearched.
    """
    probed = await evaluate_library_probe(ctx.controller.page, ctx.engine.libraries)
    ctx.libraries = identify_libraries(ctx.interceptor.records, ctx.engine.libraries, probed=probed, page_url=ctx.url)
    if ctx.online is not None:
        await ctx.online.add_packages([PackageQuery(lib.name, lib.version) for lib in ctx.libraries])
    ctx.findings.extend(ctx.vuln_matcher.match_libraries(ctx.libraries))


async def _stage_storage(ctx: ScanContext) -> None:
    """The storage surfaces, the lazy second-probe pass and the quota
    inventory — one gated pass, in stage order.
    """
    findings, inventory = await _collect_findings(ctx.controller, ctx.config, ctx.engine, ctx.interceptor, ctx.url, ctx.findings)
    ctx.findings = findings
    ctx.inventory = inventory


async def _stage_mark_third_party(ctx: ScanContext) -> None:
    """Mark findings whose location points at a domain other than the scan
    target's.

    Network findings are located at the record URL (a third-party CDN,
    font host, or analytics endpoint), and storage findings from
    cross-origin frames carry an @<origin> suffix.  Runs before dedup so
    a folded finding can inherit the flag from any of its members.
    """
    ctx.findings = mark_third_party_findings(ctx.findings, ctx.url)


async def _stage_posture(ctx: ScanContext) -> None:
    """Posture probe (in-browser, per frame): permission grants via
    navigator.permissions.query(), feature-policy blocks, and the
    security-context state.

    Deterministic API state, reported as slim observations (no severity
    or confidence); no permission is ever requested or changed (see
    probe_posture).
    """
    storage_cfg = ctx.config.storage
    if storage_cfg.enabled and storage_cfg.posture_enabled and "posture" in storage_cfg.surfaces:
        posture_raw = await probe_posture(ctx.controller.page, ctx.engine.posture)
        ctx.posture_findings.extend(build_posture_findings(posture_raw))


async def _stage_postprocess(ctx: ScanContext) -> None:
    """The storage-gated cross-surface passes, in their load-bearing
    order (:func:`_postprocess`).
    """
    ctx.findings = _postprocess(ctx.findings, ctx.interceptor, ctx.config, ctx.engine, ctx.inventory)


async def _stage_sort(ctx: ScanContext) -> None:
    """Order the findings for the report (severity rank, then confidence)."""
    sort_findings(ctx.findings)


async def _stage_filter(ctx: ScanContext) -> None:
    """The report filters: the resolved confidence floor (the band named by
    cli.scan.min_confidence) and the severity level named by
    cli.scan.min_severity each drop findings the report would otherwise
    show.

    Posture findings carry no severity or confidence and pass through
    untouched.
    """
    ctx.findings = drop_low_confidence(ctx.findings, ctx.min_confidence)
    ctx.findings = drop_below_severity(ctx.findings, ctx.config.cli.scan.min_severity)


#: The pipeline in order — the correctness contract the stage docstrings
#: and ``tests/test_orchestrator.py`` pin.
STAGES: tuple[_Stage, ...] = (
    _Stage("escape_instrumentation", _stage_escape_instrumentation),
    _Stage("navigate", _stage_navigate),
    _Stage("walk", _stage_walk),
    _Stage("vuln_match", _stage_vuln_match),
    _Stage("libraries", _stage_libraries),
    _Stage("storage", _stage_storage),
    _Stage("mark_third_party", _stage_mark_third_party),
    _Stage("posture", _stage_posture),
    _Stage("postprocess", _stage_postprocess),
    _Stage("sort", _stage_sort),
    _Stage("filter", _stage_filter),
)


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

    Every scan also writes the plain-text executive summary —
    ``<timestamp>-scan-summary.txt`` into ``config.output_dir``, sharing
    the report file's timestamp stem (a console run gets the summary file
    too) — and prints its path: a paste-ready stakeholder brief — verdict,
    counts, top findings, actions — with a pointer to the full report.

    ``config.cli.scan.min_confidence`` names the engine confidence band whose
    floor filters the report; a label the engine's table does not define
    fails fast (exit 2) before the scan starts.  ``config.cli.scan.min_severity``
    keeps findings at or above that severity level; the scale is fixed in
    code, so an invalid level fails config validation instead.

    ``config.cli.scan.fail_on`` gates the exit code: set to a severity
    level, the scan exits 1 when the reported findings — the post-filter
    set, posture observations and demoted placeholder values excluded —
    include one at or above that level; ``none`` (the default) disables the
    gate.  A gated ``--offline`` scan refuses to start against a CVE cache
    that cannot supply data (exit 2): a gate that cannot see component
    vulnerabilities would pass on a scan that never looked.

    ``engine.risk_mapping`` supplies every finding's ``risk`` text; it is
    validated with the engine config before the scan starts, so no
    scanner reads a file while the scan runs.

    The scan passes are an ordered registry (:data:`STAGES`) of named
    stages over a :class:`ScanContext`: this function builds the context,
    opens the browser and the CVE source, runs the stages in order, and
    renders the result.
    """
    config = app_config.scan
    engine = app_config.engine
    url = config.target_url
    output_format = config.cli.scan.output_format
    fail_on = config.cli.scan.fail_on
    gating = fail_on != FAIL_ON_OFF
    # Resolve the report filter's band before any scan work: a label the
    # engine's confidence_bands table does not define fails fast (exit 2)
    # instead of after the browser has run.
    bands = engine.confidence_bands
    band = config.cli.scan.min_confidence
    if band not in bands:
        console.print(f"[bold red]error:[/bold red] unknown confidence band {band!r}; engine bands: {', '.join(bands)}")
        return 2
    min_confidence = bands[band]

    # The hollow-gate guard: a gated --offline scan whose CVE cache cannot
    # supply data would gate on a report that never looked at component
    # vulnerabilities.  Refuse before the browser starts; the message carries
    # the same populate-the-cache step the offline warning prints.
    refusal = _hollow_gate_refusal(config, engine.cache.db_path)
    if refusal is not None:
        console.print(
            f"\n[bold red]✗ gate refused:[/bold red] --fail-on {fail_on} needs CVE data, but the offline cache "
            f"{refusal} ({engine.cache.db_path}).\n"
            "To populate the cache run the following, then re-run the scan:\n"
            f"  {SYNC_CACHE_STEPS}"
        )
        return 2

    console.print(f"[bold]Wess[/bold] scanning [cyan]{url}[/cyan]")
    console.print(
        f"  headless={config.headless}  timeout={config.timeout_seconds}s"
        f"  cve={'offline' if config.cli.scan.offline else 'online'}"
    )

    try:
        ctrl = BrowserController()
        await ctrl.start(config)
    except Exception as e:
        # The exception type prefixes the message: several failure classes
        # (bare ConnectionError, empty-message errors) stringify to nothing.
        # ``escape`` keeps rich from misreading brackets in the exception text.
        console.print(f"\n[bold red]✗ failed to start browser:[/bold red] {type(e).__name__}: {escape(str(e))}")
        log.exception("browser start failed")
        return 2

    # CVE lookups: online by default — the stages query the live feeds
    # and seed a throwaway in-memory cache the matcher reads, and the
    # local cache file is never opened.  --offline opens the synced file
    # cache instead, where an empty cache is the normal pre-sync state:
    # the console gets a warning with the steps to populate it, and the
    # scan continues without CVE data.
    online: OnlineCveLookup | None = None
    feed_client: httpx.AsyncClient | None = None
    if config.cli.scan.offline:
        cve_db = _open_offline_cve_db(engine, console)
    else:
        feed_client = httpx.AsyncClient(timeout=float(engine.cache.sync_timeout_seconds))
        online = OnlineCveLookup(
            feed_client,
            engine.cache.sync,
            api_key=engine.cache.nvd_api_key,
            max_references=engine.sync.max_feed_references,
            osv_details_cap=engine.cache.sync.osv.details_cap,
            query_timeout=float(engine.cache.online_query_timeout_seconds),
        )
        cve_db = online.cache

    # The pass the scan is in, for crash context: the on-call reader of a
    # "✗ Scan error" must be able to tell which stage failed without opening
    # the traceback.  Initialized before the body so a setup failure still
    # names a phase.
    phase = "scan setup"
    try:
        async with ctrl:
            # Attach network capture BEFORE navigation so no request is missed.
            interceptor = NetworkInterceptor(engine.network)
            interceptor.attach(ctrl.page)

            # The vulnerability matcher is built once: it reads the
            # pre-validated risk mapping and the CVE cache, and both match
            # passes (records, libraries) share it.  The preview cap is
            # owned by the secrets section but shared by every surface.
            vuln_matcher = VulnMatcher(
                engine.network,
                db=cve_db,
                risk_mapping=engine.risk_mapping,
                scoring=engine.finding_scoring,
                preview_limit=engine.secrets.preview_limit,
            )

            ctx = ScanContext(
                config=config,
                engine=engine,
                url=url,
                min_confidence=min_confidence,
                console=console,
                controller=ctrl,
                interceptor=interceptor,
                vuln_matcher=vuln_matcher,
                online=online,
            )
            for stage in STAGES:
                phase = stage.name
                await stage.run(ctx)

            phase = "report rendering"
            # One timestamp for the run: the report file and the executive
            # summary file share its stem, so a scan's two files sit side by
            # side in the output directory.
            timestamp = datetime.now(UTC)
            report_path: Path | None = None
            if output_format == "console":
                render_report(
                    [*ctx.findings, *ctx.posture_findings],
                    output_format="console",
                    console=console,
                    url=url,
                    libraries=ctx.libraries,
                    bands=engine.confidence_bands,
                )
            else:
                rendered = render_report(
                    [*ctx.findings, *ctx.posture_findings],
                    output_format=output_format,
                    console=console,
                    url=url,
                    libraries=ctx.libraries,
                    bands=engine.confidence_bands,
                )
                if rendered is not None:
                    filename = _report_filename(output_format, timestamp)
                    report_path = _write_report(config.output_dir, filename, rendered, console)

            # The executive summary: plain text on every scan — whatever the
            # output format — beside the report, its path printed for the
            # operator to copy into a stakeholder email.
            summary = render_summary(
                [*ctx.findings, *ctx.posture_findings],
                url=url,
                timestamp=timestamp,
                report_path=report_path,
                bands=engine.confidence_bands,
                notes=_summary_notes(config, cve_db),
            )
            _write_report(config.output_dir, _summary_filename(timestamp), summary, console, label="Summary written")

            # The closing tally and the executive summary's verdict count the
            # same set: demoted placeholders are footnoted on both surfaces,
            # never counted on either.
            counted, placeholders = _split_placeholders(ctx.findings)
            console.print(f"\n[bold]Scan complete[/bold] — {_severity_summary(counted)}")
            if placeholders:
                console.print(f"[dim]{_placeholder_note(len(placeholders))}[/dim]")

            # The CI gate: the reported set decides the exit code.  Posture
            # observations live in their own context list and never gate;
            # demoted placeholder values never gate either (_gate_violations).
            if gating:
                violations = _gate_violations(ctx.findings, fail_on)
                if violations:
                    console.print(
                        f"\n[bold red]✗ Gate failed:[/bold red] {len(violations)} finding(s) at or above "
                        f"[bold]{fail_on}[/bold] — exit 1."
                    )
                    return 1
                console.print(f"[green]✓ Gate passed:[/green] no finding(s) at or above {fail_on}.")
            return 0
    except Exception as e:
        # Phase + exception type + escaped message: enough context to route
        # the crash (which pass failed, what kind) from the console alone.
        console.print(f"\n[bold red]✗ Scan error[/bold red] during {phase}: {type(e).__name__}: {escape(str(e))}")
        log.exception("scan failed during %s", phase)
        return 2
    finally:
        if feed_client is not None:
            await feed_client.aclose()


__all__ = ["run_scan"]
