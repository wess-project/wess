"""Typer CLI application.

Commands:
    wess scan <url> [--config PATH] [--output DIR] [--headless] [--active]
                [--timeout SECS] [--request-delay MS] [--max-depth N]
                [--output-format console|csv|json|html]
                [--confirm-authorization TEXT_OR_FILE] [-v] [-vv]
    wess show-config [--config PATH]
    wess sync-cache [--source nvd|github-advisory|all]

Exit codes: 0 = ok, 2 = error (bad config, unreachable target, internal).
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from wess.cli.config import ConfigError, ScanConfig, config_to_yaml, load_config, merge_config_data, validate_config
from wess.core.orchestrator import run_scan
from wess.core.report import OUTPUT_FORMATS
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


def _load_or_exit(config_path: Path | None, overrides: dict[str, object]) -> ScanConfig:
    """Load config or print a clear error and exit 2."""
    console = Console()
    try:
        return load_config(config_path, overrides)
    except ConfigError as e:
        console.print(f"[bold red]config error:[/bold red] {e}")
        raise typer.Exit(code=2) from None


def _validate_or_exit(config_path: Path | None, overrides: dict[str, object], console: Console) -> bool:
    """Validate all configuration values before a scan runs.

    Merges the same sources the scan would use (shipped defaults, optional
    --config file, CLI flags) and checks every value against its
    constraints. Prints every violation found and returns False (caller
    must exit 2) when any exist.
    """
    try:
        data = merge_config_data(config_path, overrides)
    except ConfigError as e:
        console.print(f"[bold red]config error:[/bold red] {e}")
        return False
    violations = validate_config(data)
    if violations:
        console.print(f"[bold red]config validation failed with {len(violations)} violation(s):[/bold red]")
        for v in violations:
            console.print(f"  [red]✗[/red] {v}")
        console.print("[dim]Fix the values above and re-run. No scan was started.[/dim]")
        return False
    return True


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
    url: Annotated[str, typer.Argument(help="Target URL to scan.")],
    config: Annotated[Path | None, typer.Option("--config", help="Path to YAML config file.")] = None,
    output: Annotated[Path | None, typer.Option("--output", help="Report output directory.")] = None,
    headless: Annotated[bool | None, typer.Option("--headless/--no-headless", help="Run browser headless.")] = None,
    active: Annotated[bool, typer.Option("--active", help="Enable interaction mode (v0.3).")] = False,
    timeout: Annotated[int | None, typer.Option("--timeout", help="Page load timeout in seconds.")] = None,
    request_delay: Annotated[int | None, typer.Option("--request-delay", help="Delay between requests (ms).")] = None,
    max_depth: Annotated[int | None, typer.Option("--max-depth", help="Max JS object graph depth.")] = None,
    output_format: Annotated[
        str,
        typer.Option(
            "--output-format",
            help=f"Output format: {', '.join(OUTPUT_FORMATS)} (default: console).",
            show_default=False,
        ),
    ] = "console",
    confirm_authorization: Annotated[
        str | None,
        typer.Option(
            "--confirm-authorization",
            help="Inline authorization text or path to a signed authorization file.",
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

    # Only include explicitly-set flags so config-file values win over
    # defaults; `active` is a bool flag (default False) so it's always set.
    overrides: dict[str, object] = {"target_url": url, "active": active}
    if output is not None:
        overrides["output_dir"] = output
    if headless is not None:
        overrides["headless"] = headless
    if timeout is not None:
        overrides["timeout_seconds"] = timeout
    if request_delay is not None:
        overrides["request_delay_ms"] = request_delay
    if max_depth is not None:
        overrides["walker"] = {"max_depth": max_depth}

    if output_format not in OUTPUT_FORMATS:
        console.print(
            f"[bold red]error:[/bold red] unknown output format: {output_format}. "
            f"Use one of: {', '.join(OUTPUT_FORMATS)}."
        )
        raise typer.Exit(code=2)

    # Validate every configuration value before any scan work starts.
    if not _validate_or_exit(config, overrides, console):
        raise typer.Exit(code=2)

    cfg = _load_or_exit(config, overrides)

    code = asyncio.run(run_scan(cfg, console, output_format=output_format))
    raise typer.Exit(code=code)


@app.command("show-config")
def show_config(
    config: Annotated[Path | None, typer.Option("--config", help="Path to YAML config file.")] = None,
) -> None:
    """Print the merged configuration as YAML."""
    console = setup_logging(0)
    # Placeholder only: show-config has no URL argument, so the required
    # target_url is synthesized unless the config file provides one.
    overrides: dict[str, object] = {}
    cfg = _load_or_exit(config, overrides)
    console.print(config_to_yaml(cfg))


@app.command("sync-cache")
def sync_cache(
    source: Annotated[
        str,
        typer.Option(
            "--source",
            help="CVE data source: nvd, github-advisory, or all.",
            show_default=True,
        ),
    ] = "all",
    db_path: Annotated[
        Path | None,
        typer.Option("--db-path", help="Custom path to the CVE cache database."),
    ] = None,
    fresh: Annotated[
        bool,
        typer.Option(
            "--fresh",
            help="Ignore any stored checkpoint and start from page 1 (full re-sync).",
            show_default=True,
        ),
    ] = False,
    verbose: VerboseOption = 0,
) -> None:
    """Sync the local CVE cache from NVD and/or GitHub Advisory.

    By default, a previously interrupted run is resumed from its stored
    checkpoint (last successfully downloaded page).  Use --fresh to force
    a full re-sync from page 1.
    """
    from rich.table import Table

    from wess.db.models import CveDatabase, CveRow
    from wess.db.sync import NVD_PAGE_SIZE, CveSync, SyncSource

    console = setup_logging(verbose)
    if source not in ("nvd", "github-advisory", "all"):
        console.print(f"[bold red]error:[/bold red] unknown source: {source}")
        raise typer.Exit(code=2)
    source_typed: SyncSource = source  # type: ignore[assignment]

    overrides: dict[str, object] = {}
    if db_path is not None:
        overrides = {"cache": {"db_path": db_path}}
    cfg = _load_or_exit(None, overrides)

    db_path_resolved = cfg.cache.db_path
    try:
        db = CveDatabase(db_path_resolved)
    except Exception as e:
        console.print(f"[bold red]error:[/bold red] cannot open cache DB at {db_path_resolved}: {e}")
        raise typer.Exit(code=2) from None

    sync = CveSync(db, api_key=cfg.cache.nvd_api_key, timeout=float(cfg.cache.sync_timeout_seconds))

    def progress(src: str, page: int, total: int | None, done: bool) -> None:
        count = f" (…{total} results)" if total else ""
        if done:
            console.print(f"[green]  ✓ {src}: page {page} downloaded{count}[/green]")
        else:
            console.print(f"[dim]  {src}: downloading page {page}{count} …[/dim]")

    resume = not fresh
    console.print(f"[bold]Syncing CVE cache[/bold] (source={source}, db={db_path_resolved})")
    if resume:
        for src in ("nvd", "github-advisory"):
            if source in (src, "all"):
                point = db.get_resume_point(src)
                if point is not None:
                    if src == "nvd" and point[0] is not None:
                        console.print(
                            f"[yellow]resuming {src} from startIndex={point[0]} "
                            f"(page {point[0] // NVD_PAGE_SIZE + 1})[/yellow]"
                        )
                    elif point[1]:
                        console.print(f"[yellow]resuming {src} from stored cursor[/yellow]")
    else:
        console.print("[dim]  --fresh: starting from page 1, ignoring any stored checkpoint[/dim]")
    try:
        result = asyncio.run(sync.sync(source_typed, progress=progress, resume=resume))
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
        gh_url = sample_row.github_advisory_url()
        if gh_url:
            urls.append(gh_url)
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
