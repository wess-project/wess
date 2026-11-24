"""Scan orchestration: browser lifecycle → JS walk → report.

Exit codes:
    0 = scan completed (no findings, or findings below --fail-on threshold)
    1 = findings above --fail-on threshold (v0.5)
    2 = error (missing auth, bad config, unreachable host, timeout)
"""

from __future__ import annotations

from rich.console import Console

from wess.cli.config import ScanConfig
from wess.core.browser import BrowserController
from wess.core.scanner.secret import SecretScanner
from wess.core.walker import walk_and_match
from wess.utils.logging import get_logger

log = get_logger("orchestrator")


async def run_scan(config: ScanConfig, console: Console) -> int:
    """Run a full scan of config.target_url. Returns the process exit code."""
    url = config.target_url
    console.print(f"[bold]Wess[/bold] scanning [cyan]{url}[/cyan]")
    console.print(f"  headless={config.headless}  active={config.active}  timeout={config.timeout_seconds}s")

    try:
        ctrl = BrowserController()
        await ctrl.start(config)
    except Exception as e:
        console.print(f"\n[bold red]✗ failed to start browser:[/bold red] {e}")
        log.exception("browser start failed")
        return 2

    try:
        async with ctrl:
            await ctrl.navigate(url)
            title = await ctrl.title()
            console.print(f"  [green]✓[/green] Page loaded: [italic]{title}[/italic]")

            # JS object graph traversal + secret matching (in-browser).
            raw_findings = await walk_and_match(ctrl.page, config.walker, config.secrets)
            findings = SecretScanner().scan(raw_findings)

            if findings:
                console.print(f"\n[bold yellow]{len(findings)} finding(s)[/bold yellow]")
                for f in findings:
                    sev_color = {"critical": "red", "high": "red", "medium": "yellow", "low": "cyan"}.get(
                        f.severity, "white"
                    )
                    console.print(
                        f"  [{sev_color}]{f.severity.upper():<8}[/{sev_color}] "
                        f"[{sev_color}]{f.finding_type}[/{sev_color}] "
                        f"at [cyan]{f.location}[/cyan] "
                        f"(confidence {f.confidence:.1f})"
                    )
                    console.print(f"      {f.detail}")
                    if f.value_preview:
                        console.print(f"      value: [dim]{f.value_preview}[/dim]")
            else:
                console.print("\n  [green]✓[/green] No secrets detected in JS object graph")

            console.print("\n[bold]Scan complete[/bold]")
            return 0
    except Exception as e:
        console.print(f"\n[bold red]✗ Scan error:[/bold red] {e}")
        log.exception("scan failed")
        return 2


__all__ = ["run_scan"]
