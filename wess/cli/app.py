"""Typer CLI application.

Commands:
    wess scan <url> [--config PATH] [--output DIR] [--headless/--no-headless]
                [--active/--no-active] [--timeout SECS] [--request-delay MS]
                [--max-depth N] [--output-format console|csv|json|html]
                [--confirm-authorization TEXT_OR_FILE] [-v] [-vv]
    wess show-config [--config PATH]
    wess sync-cache [--source nvd|github-advisory|osv|all] [--db-path PATH]
                [--config PATH] [--fresh/--no-fresh]

Every option below declares the single configuration key it overrides in its
``Annotated`` metadata (:class:`ConfigKey`), and ``wess show-config`` prints
them all; an option the user does not give leaves the key to ``--config`` or
to ``wess/config/default.yaml``.  Only ``--verbose`` and
``--confirm-authorization`` stay per-run.

Exit codes: 0 = ok, 2 = error (bad config, unreachable target, internal).
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, cast

import typer
import yaml
from rich.console import Console

from wess.config.defaults import ConfigError, set_dotted
from wess.config.loading import load_config
from wess.config.models import OUTPUT_FORMATS, ScanConfig
from wess.core.orchestrator import run_scan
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


def _config_overrides(command: Callable[..., object], values: Mapping[str, object]) -> dict[str, object]:
    """Build the CLI override map from the command's own option annotations.

    Every knob names its config key exactly once, in its ``Annotated``
    metadata (a :class:`ConfigKey` next to the ``typer.Option``/``typer.Argument``),
    so both commands share one derivation and no separate flag table can
    drift: an option the user did not give is ``None`` and is dropped,
    letting a ``--config`` file or the shipped default win (see
    :func:`wess.config.loading.load_config`).  Parameters without a
    :class:`ConfigKey` (``--config``, ``--verbose``,
    ``--confirm-authorization``) are not configuration and are skipped.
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


def config_to_yaml(config: ScanConfig) -> str:
    """Serialize a ScanConfig back to YAML (for ``wess show-config``)."""
    return yaml.safe_dump(config.model_dump(mode="json"), sort_keys=False, default_flow_style=False)


def _read_authorization(text_or_file: str, console: Console) -> None:
    """Enforce the --confirm-authorization requirement.

    Accepts inline text or a path to an authorization document. Missing or
    empty authorization is a hard error (exit 2).
    """
    candidate = Path(text_or_file)
    content = candidate.read_text(encoding="utf-8").strip() if candidate.is_file() else text_or_file.strip()
    if not content:
        console.print(
            "[bold red]error:[/bold red] --confirm-authorization is empty. "
            "Provide inline text or a path to a signed authorization document."
        )
        raise typer.Exit(code=2)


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
    active: Annotated[
        bool | None,
        typer.Option("--active/--no-active", help="Enable interaction mode (v0.3)."),
        ConfigKey("active"),
    ] = None,
    timeout: Annotated[
        int | None,
        typer.Option("--timeout", help="Page load timeout in seconds."),
        ConfigKey("timeout_seconds"),
    ] = None,
    request_delay: Annotated[
        int | None,
        typer.Option("--request-delay", help="Delay between requests (ms)."),
        ConfigKey("request_delay_ms"),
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
            help=f"Output format: {', '.join(OUTPUT_FORMATS)}. Defaults to cli.scan.output_format.",
            show_default=False,
        ),
        ConfigKey("cli.scan.output_format"),
    ] = None,
    confirm_authorization: Annotated[
        str | None,
        typer.Option(
            "--confirm-authorization",
            help="Inline authorization text or path to a signed authorization document.",
            show_default=False,
        ),
    ] = None,
    verbose: VerboseOption = 0,
) -> None:
    """Scan a single page (plus its iframes/shadow roots)."""
    console = setup_logging(verbose)
    if confirm_authorization is None:
        console.print(
            "[bold red]error:[/bold red] --confirm-authorization is required. "
            "Provide inline text or a path to a signed authorization document."
        )
        raise typer.Exit(code=2)
    _read_authorization(confirm_authorization, console)

    # The shipped default target_url is empty by design; a scan always needs
    # a real target, enforced here (not by config synthesis).
    if not url.strip():
        console.print("[bold red]error:[/bold red] target_url must not be empty.")
        raise typer.Exit(code=2)

    # The override map comes from the ConfigKey annotations above: an option
    # the user did not give stays None and is dropped, so a --config file or
    # default.yaml value wins; the model (wess.config.models.CliScanSettings
    # and friends) validates the merged result, including the output format.
    overrides = _config_overrides(scan, locals())

    # Validate every configuration value (one merge + validate pass) before
    # any scan work starts.
    cfg = _load_or_exit(config, overrides, console, report_violations=True)

    code = asyncio.run(run_scan(cfg, console))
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
    # soft_wrap: the YAML must reach stdout byte-exact (long risk texts and
    # pattern lists must not be word-wrapped into unparseable lines).
    console.print(config_to_yaml(cfg), soft_wrap=True)


@app.command("sync-cache")
def sync_cache(
    source: Annotated[
        str | None,
        typer.Option(
            "--source",
            help="CVE data source: nvd, github-advisory, osv, or all. Defaults to cli.sync_cache.source.",
            show_default=False,
        ),
        ConfigKey("cli.sync_cache.source"),
    ] = None,
    db_path: Annotated[
        Path | None,
        typer.Option("--db-path", help="Custom path to the CVE cache database."),
        ConfigKey("cache.db_path"),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Path to YAML config file (tunes cache.sync feed settings)."),
    ] = None,
    fresh: Annotated[
        bool | None,
        typer.Option(
            "--fresh/--no-fresh",
            help="Ignore any stored checkpoint and start from page 1 (full re-sync).",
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
    from ``cache.sync`` (see ``wess show-config`` or --config).
    """
    from rich.table import Table

    from wess.db.models import CveDatabase, CveRow
    from wess.db.sync import CveSync, SyncSource

    console = setup_logging(verbose)
    overrides = _config_overrides(sync_cache, locals())
    cfg = _load_or_exit(config, overrides, console)
    # CliSyncCacheSettings already restricts the value to CVE_SOURCES, which is
    # exactly the SyncSource literal in wess.db.sync.
    sync_source = cast("SyncSource", cfg.cli.sync_cache.source)

    db_path_resolved = cfg.cache.db_path
    try:
        db = CveDatabase(db_path_resolved)
    except Exception as e:
        console.print(f"[bold red]error:[/bold red] cannot open cache DB at {db_path_resolved}: {e}")
        raise typer.Exit(code=2) from None

    sync = CveSync(
        db,
        api_key=cfg.cache.nvd_api_key,
        timeout=float(cfg.cache.sync_timeout_seconds),
        feed=cfg.cache.sync,
    )

    def progress(src: str, page: int, total: int | None, done: bool) -> None:
        if not total:
            count = ""
        elif src == "osv":
            count = f" (…{total} ecosystems)"
        else:
            count = f" (…{total} results)"
        if done:
            console.print(f"[green]  ✓ {src}: page {page} downloaded{count}[/green]")
        else:
            console.print(f"[dim]  {src}: downloading page {page}{count} …[/dim]")

    resume = not cfg.cli.sync_cache.fresh
    console.print(f"[bold]Syncing CVE cache[/bold] (source={sync_source}, db={db_path_resolved})")
    if resume:
        for src in ("nvd", "github-advisory", "osv"):
            if sync_source in (src, "all"):
                point = db.get_resume_point(src)
                if point is not None:
                    if src == "nvd" and point[0] is not None:
                        console.print(
                            f"[yellow]resuming {src} from startIndex={point[0]} "
                            f"(page {point[0] // cfg.cache.sync.nvd_page_size + 1})[/yellow]"
                        )
                    elif src == "osv" and point[0] is not None:
                        console.print(f"[yellow]resuming {src} from ecosystem {point[0] + 1}[/yellow]")
                    elif point[1]:
                        console.print(f"[yellow]resuming {src} from stored cursor[/yellow]")
    else:
        console.print("[dim]  --fresh: starting from page 1, ignoring any stored checkpoint[/dim]")
    try:
        result = asyncio.run(sync.sync(sync_source, progress=progress, resume=resume))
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

    # Re-open briefly for the total count (db was closed above).
    try:
        with CveDatabase(db_path_resolved) as rdb:
            total = rdb.count_cves()
            state = rdb.get_sync_state(result.source if result.source != "all" else "nvd")
    except Exception:
        total = -1
        state = None
    console.print(f"[bold]Total CVEs in cache:[/bold] {total}")
    if state:
        console.print(f"[dim]last synced: {state[0]}[/dim]")

    # Provenance: every cached row carries its source feed; URLs are
    # reconstructed from the stored identifiers (cve_id, ghsa_id).
    try:
        with CveDatabase(db_path_resolved) as rdb:
            by_source: dict[str, int] = {}
            for row in rdb._conn.execute("SELECT source, COUNT(*) FROM server_cves GROUP BY source"):
                by_source[row[0]] = row[1]
            sample = rdb._conn.execute("SELECT * FROM server_cves ORDER BY cve_id LIMIT 1").fetchone()
            sample_row = (
                CveRow(
                    cve_id=sample["cve_id"],
                    product=sample["product"],
                    version_min=sample["version_min"] or "",
                    version_max=sample["version_max"] or "",
                    cvss_score=sample["cvss_score"],
                    description=sample["description"] or "",
                    published_date=sample["published_date"] or "",
                    source=sample["source"],
                    ghsa_id=sample["ghsa_id"],
                )
                if sample is not None
                else None
            )
    except Exception:
        by_source = {}
        sample_row = None
    if by_source:
        console.print("[dim]sources:[/dim] " + ", ".join(f"{src}={n}" for src, n in sorted(by_source.items())))
    if sample_row is not None:
        urls = [sample_row.nvd_url()] if sample_row.is_cve else []
        for url in (sample_row.github_advisory_url(), sample_row.osv_url()):
            if url:
                urls.append(url)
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
