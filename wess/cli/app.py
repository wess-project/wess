"""Typer CLI application.

Commands:
    wess scan <url> [--config PATH] [--output DIR] [--headless/--no-headless]
                [--timeout SECS] [--max-depth N] [--output-format console|csv|json|html]
                [-v] [-vv]
    wess show-config [--config PATH]
    wess sync-cache [--source nvd|github-advisory|osv|all]
                [--config PATH] [--fresh/--no-fresh]

Every option below declares the single configuration key it overrides in its
``Annotated`` metadata (:class:`ConfigKey`), and ``wess show-config`` prints
them all; an option the user does not give leaves the key to ``--config`` or
to ``wess/config/default.yaml``.  Only ``--verbose`` stays per-run.

Exit codes: 0 = ok, 1 = gate violation (a reported finding at or above --fail-on),
2 = error (bad config, unreachable target, internal, or a gated --offline scan
whose CVE cache cannot supply data).
"""

from __future__ import annotations

import asyncio
import inspect
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, cast

import typer
import yaml
from rich.console import Console

from wess.config.defaults import ConfigError, set_dotted
from wess.config.engine_models import AppConfig, EngineConfig
from wess.config.loading import load_config, load_engine_config
from wess.config.user_models import ScanConfig
from wess.config.vocabulary import OUTPUT_FORMATS
from wess.core.orchestrator import run_scan
from wess.db.models import CveDatabase, CveRow
from wess.utils.logging import setup_logging

app = typer.Typer(
    name="wess",
    help="Webpage Security Scanner: in-browser JS introspection + network analysis.",
    no_args_is_help=True,
    add_completion=False,
)

# Typer renders -v/-vv as repeated flags; count=True makes each occurrence
# increment the value (0, 1, or 2).
VerboseOption = Annotated[
    int,
    typer.Option(
        "--verbose",
        "-v",
        count=True,
        help="Increase log verbosity (default: WARNING, -v: INFO, -vv: DEBUG).",
    ),
]


@dataclass(frozen=True)
class ConfigKey:
    """Annotated metadata binding one command option to the ``default.yaml`` key it overrides."""

    dotted: str


@dataclass(frozen=True)
class _CacheSummary:
    """The post-sync cache summary: total, last-sync marker, per-feed row counts, one sample row.

    Assembled through :class:`~wess.db.models.CveDatabase`'s public API —
    the CLI never queries the cache schema itself.
    """

    total: int
    state: tuple[str, str] | None
    by_source: dict[str, int]
    sample_row: CveRow | None


def _config_overrides(command: Callable[..., object], values: Mapping[str, object]) -> dict[str, object]:
    """Build the CLI override map from the command's own option annotations.

    Every knob names its config key exactly once, in its ``Annotated``
    metadata (a :class:`ConfigKey` next to the ``typer.Option``/``typer.Argument``),
    so both commands share one derivation and no separate flag table can
    drift: an option the user did not give is ``None`` and is dropped,
    letting a ``--config`` file or the shipped default win (see
    :func:`wess.config.loading.load_config`).  Parameters without a
    :class:`ConfigKey` (``--config``, ``--verbose``) are not configuration and are skipped.
    """
    overrides: dict[str, object] = {}
    for name, param in inspect.signature(command, eval_str=True).parameters.items():
        for item in getattr(param.annotation, "__metadata__", ()):
            if isinstance(item, ConfigKey):
                value = values[name]
                if value is not None:
                    set_dotted(overrides, item.dotted, value)
                break
    return overrides


def _load_or_exit(
    config_path: Path | None,
    overrides: dict[str, object],
    console: Console | None = None,
    *,
    report_violations: bool = False,
) -> ScanConfig:
    """Load and validate the config or print a clear error and exit 2.

    Merge and validation happen in a single pass (see
    :func:`wess.config.loading.load_config`).  With *report_violations* (the
    ``scan`` command) every invalid value is enumerated; other commands get
    the compact one-line error.
    """
    out = console or Console()
    try:
        return load_config(config_path, overrides)
    except ConfigError as e:
        if report_violations and e.violations:
            out.print(f"[bold red]config validation failed with {len(e.violations)} violation(s):[/bold red]")
            for v in e.violations:
                out.print(f"  [red]✗[/red] {v}")
            out.print("[dim]Fix the values above and re-run. No scan was started.[/dim]")
        else:
            out.print(f"[bold red]config error:[/bold red] {e}")
        raise typer.Exit(code=2) from None


def _load_engine_or_exit(console: Console) -> EngineConfig:
    """Load the engine config, printing a clear error and exiting 2 if invalid.

    The engine config (``wess/config/engine/``) is a shipped asset, so a
    validation failure here is a maintainer bug rather than a user typo — but
    it still gets a clean message instead of a traceback.  Engine values are
    never user-overridable, so there are no per-field violations to enumerate.
    """
    try:
        return load_engine_config()
    except ConfigError as e:
        console.print(f"[bold red]engine config error:[/bold red] {e}")
        raise typer.Exit(code=2) from None


def config_to_yaml(config: ScanConfig) -> str:
    """Serialize a ScanConfig back to YAML (for ``wess show-config``)."""
    return yaml.safe_dump(config.model_dump(mode="json"), sort_keys=False, default_flow_style=False)


@app.command()
def scan(
    url: Annotated[
        str,
        typer.Argument(help="Target URL to scan."),
        ConfigKey("target_url"),
    ],
    config: Annotated[Path | None, typer.Option("--config", help="Path to YAML config file.")] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", help="Report output directory."),
        ConfigKey("output_dir"),
    ] = None,
    headless: Annotated[
        bool | None,
        typer.Option("--headless/--no-headless", help="Run browser headless."),
        ConfigKey("headless"),
    ] = None,
    timeout: Annotated[
        int | None,
        typer.Option("--timeout", help="Page load timeout in seconds."),
        ConfigKey("timeout_seconds"),
    ] = None,
    max_depth: Annotated[
        int | None,
        typer.Option("--max-depth", help="Max JS object graph depth."),
        ConfigKey("walker.max_depth"),
    ] = None,
    storage_enabled: Annotated[
        bool | None,
        typer.Option("--storage/--no-storage", help="Run the client-side storage audit."),
        ConfigKey("storage.enabled"),
    ] = None,
    storage_surface: Annotated[
        list[str] | None,
        typer.Option(
            "--storage-surface",
            help="Storage surface to probe; repeatable, replaces the configured surfaces list.",
            show_default=False,
        ),
        ConfigKey("storage.surfaces"),
    ] = None,
    output_format: Annotated[
        str | None,
        typer.Option(
            "--output-format",
            help=f"Output format: {', '.join(OUTPUT_FORMATS)} (default: console).",
            show_default=False,
        ),
        ConfigKey("cli.scan.output_format"),
    ] = None,
    min_confidence: Annotated[
        str | None,
        typer.Option(
            "--min-confidence",
            help=(
                "Keep findings at or above this confidence band — a label from the engine's "
                "confidence_bands table (shipped: high, medium, low; default: low — keep everything)."
            ),
        ),
        ConfigKey("cli.scan.min_confidence"),
    ] = None,
    min_severity: Annotated[
        str | None,
        typer.Option(
            "--min-severity",
            help=(
                "Keep findings at or above this severity level — one of critical, high, "
                "medium, low, info (default: info — keep everything)."
            ),
        ),
        ConfigKey("cli.scan.min_severity"),
    ] = None,
    offline: Annotated[
        bool | None,
        typer.Option(
            "--offline",
            help=(
                "Resolve CVE findings from the local CVE cache (wess sync-cache) instead of "
                "querying the live feeds — scans query NVD, GitHub Advisory and OSV online by default."
            ),
        ),
        ConfigKey("cli.scan.offline"),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help=(
                "Fail the scan (exit 1) when the reported findings include one at or above this severity "
                "level — one of critical, high, medium, low, info; 'none' (default) disables the gate. "
                "A gated --offline scan refuses a missing or empty CVE cache (exit 2)."
            ),
        ),
        ConfigKey("cli.scan.fail_on"),
    ] = None,
    verbose: VerboseOption = 0,
) -> None:
    """Scan a single page (plus its iframes/shadow roots)."""
    console = setup_logging(verbose)

    # The shipped default target_url is empty by design; a scan always needs
    # a real target, enforced here (not by config synthesis).
    if not url.strip():
        console.print("[bold red]error:[/bold red] target_url must not be empty.")
        raise typer.Exit(code=2)

    # The override map comes from the ConfigKey annotations above: an option
    # the user did not give stays None and is dropped, so a --config file or
    # default.yaml value wins; the model (wess.config.user_models.CliScanSettings
    # and friends) validates the merged result, including the output format.
    overrides = _config_overrides(scan, locals())

    # Validate every configuration value (one merge + validate pass) before
    # any scan work starts.
    cfg = _load_or_exit(config, overrides, console, report_violations=True)
    engine = _load_engine_or_exit(console)
    app_cfg = AppConfig(scan=cfg, engine=engine)

    code = asyncio.run(run_scan(app_cfg, console))
    raise typer.Exit(code=code)


@app.command("show-config")
def show_config(
    config: Annotated[Path | None, typer.Option("--config", help="Path to YAML config file.")] = None,
) -> None:
    """Print the merged configuration as YAML."""
    console = setup_logging(0)
    # No target_url override: show-config prints the config with the shipped
    # (empty) target_url; only the scan command requires one.
    overrides: dict[str, object] = {}
    cfg = _load_or_exit(config, overrides, console)
    # Data, not a log line: the YAML goes to stdout (diagnostics above stay
    # on the logging console's stderr).  soft_wrap keeps it byte-exact — long
    # risk texts and pattern lists must not be word-wrapped into unparseable
    # lines.
    Console().print(config_to_yaml(cfg), soft_wrap=True)


@app.command("sync-cache")
def sync_cache(
    source: Annotated[
        str | None,
        typer.Option(
            "--source",
            help="CVE data source: nvd, github-advisory, osv, or all (default: all).",
            show_default=False,
        ),
        ConfigKey("cli.sync_cache.source"),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Path to YAML config file."),
    ] = None,
    fresh: Annotated[
        bool | None,
        typer.Option(
            "--fresh/--no-fresh",
            help=(
                "Ignore any stored checkpoint and start from page 1 (full re-sync; "
                "NVD bypasses its incremental last-modified window and re-downloads the whole corpus)."
            ),
            show_default=False,
        ),
        ConfigKey("cli.sync_cache.fresh"),
    ] = None,
    verbose: VerboseOption = 0,
) -> None:
    """Sync the local CVE cache from NVD, GitHub Advisory and/or OSV.

    By default, a previously interrupted run is resumed from its stored
    checkpoint (last successfully downloaded page; for OSV, the last
    completed ecosystem dump).  Use --fresh to force a full re-sync from
    page 1.

    Which feeds to run and whether to resume come from the ``cli.sync_cache``
    section; endpoints, page sizes, inter-page delays and retry budgets come
    from the engine config (the ``cache.sync`` section of ``wess/config/engine/cache.yaml``).
    """
    from rich.table import Table

    from wess.db.sync import SYNC_ORDER, CveSync, SyncSource

    console = setup_logging(verbose)
    overrides = _config_overrides(sync_cache, locals())
    cfg = _load_or_exit(config, overrides, console)
    engine = _load_engine_or_exit(console)
    # CliSyncCacheSettings already restricts the value to CVE_SOURCES, which is
    # exactly the SyncSource literal in wess.db.sync.
    sync_source = cast("SyncSource", cfg.cli.sync_cache.source)

    db_path_resolved = engine.cache.db_path
    try:
        db = CveDatabase(db_path_resolved)
    except (OSError, sqlite3.Error) as e:
        console.print(f"[bold red]error:[/bold red] cannot open cache DB at {db_path_resolved}: {e}")
        raise typer.Exit(code=2) from None

    sync = CveSync(
        db,
        api_key=engine.cache.nvd_api_key,
        timeout=float(engine.cache.sync_timeout_seconds),
        feed=engine.cache.sync,
        sync_engine=engine.sync,
    )

    def progress(source: str, page: int, total: int | None, done: bool) -> None:
        if not total:
            count = ""
        elif source == "osv":
            count = f" (…{total} ecosystems)"
        else:
            count = f" (…{total} results)"
        if done:
            console.print(f"[green]  ✓ {source}: page {page} downloaded{count}[/green]")
        else:
            console.print(f"[dim]  {source}: downloading page {page}{count} …[/dim]")

    resume = not cfg.cli.sync_cache.fresh
    console.print(f"[bold]Syncing CVE cache[/bold] (source={sync_source}, db={db_path_resolved})")
    if resume:
        # The resume lines are the sync layer's: it owns the checkpoint
        # encoding (and the NVD full-pass validity rule), so the CLI prints
        # what it says instead of re-deriving page numbers from raw points.
        for src in SYNC_ORDER:
            if sync_source in (src, "all"):
                line = sync.describe_resume(src, resume=resume)
                if line is not None:
                    console.print(f"[yellow]{line}[/yellow]")
    else:
        console.print("[dim]  --fresh: starting from page 1, ignoring any stored checkpoint[/dim]")

    summary: _CacheSummary | None = None
    summary_error: str | None = None
    try:
        result = asyncio.run(sync.sync(sync_source, progress=progress, resume=resume))
        # The summary reads the cache through the still-open connection —
        # one open for the whole command, no re-opening, no schema queries
        # outside wess.db; a failure here is report-only, the sync result
        # and the exit code stand.
        try:
            summary = _CacheSummary(
                total=db.count_cves(),
                state=db.get_sync_state(result.source if result.source != "all" else "nvd"),
                by_source=db.count_by_source(),
                sample_row=db.sample_row(),
            )
        except (OSError, sqlite3.Error) as e:
            summary_error = str(e)
    finally:
        db.close()

    table = Table(title="Sync Result")
    table.add_column("Source")
    table.add_column("Fetched", justify="right")
    table.add_column("Upserted", justify="right")
    table.add_column("Pages", justify="right")
    table.add_column("Status")
    status = "[green]ok[/green]" if result.error is None else f"[red]{result.error}[/red]"
    table.add_row(
        result.source,
        str(result.fetched),
        str(result.inserted),
        str(result.pages),
        status,
    )
    console.print(table)

    if summary_error is not None:
        console.print(f"[yellow]cache summary unavailable: {summary_error}[/yellow]")
    elif summary is not None:
        console.print(f"[bold]Total CVEs in cache:[/bold] {summary.total}")
        if summary.state:
            console.print(f"[dim]last synced: {summary.state[0]}[/dim]")
        # Provenance: every cached row carries its source feed; URLs are
        # reconstructed from the stored identifiers (cve_id, ghsa_id).
        if summary.by_source:
            console.print("[dim]sources:[/dim] " + ", ".join(f"{src}={n}" for src, n in sorted(summary.by_source.items())))
        if summary.sample_row is not None:
            sample_row = summary.sample_row
            urls = [sample_row.nvd_url()] if sample_row.is_cve else []
            urls.extend(url for url in (sample_row.github_advisory_url(), sample_row.osv_url()) if url)
            if urls:
                console.print(f"[dim]e.g. {sample_row.cve_id} → {urls[0]}[/dim]")
                for extra in urls[1:]:
                    console.print(f"[dim]     {sample_row.cve_id} → {extra}[/dim]")

    raise typer.Exit(code=0 if result.error is None else 2)


def main() -> None:
    """Console-script entry point (``wess``)."""
    app()


if __name__ == "__main__":
    main()
