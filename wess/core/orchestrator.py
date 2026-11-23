"""Scan lifecycle orchestration.

v0.0: trivial end-to-end path — start browser, navigate, print title,
stop. Secret walking, network capture and reporting land in later versions.
"""

from __future__ import annotations

from typing import Any

from rich.console import Console

from wess.cli.config import ScanConfig
from wess.core.browser import BrowserController
from wess.utils.logging import get_logger

log = get_logger("orchestrator")


class ScanError(Exception):
    """Raised when the scan cannot complete (unreachable target, timeout, crash)."""


async def run_scan(config: ScanConfig, console: Console) -> int:
    """Run the v0.0 scan path. Returns the process exit code (0 or 2)."""
    controller = BrowserController()
    try:
        await controller.start(config)
    except Exception as e:
        console.print(f"[bold red]error:[/bold red] failed to start browser: {e}")
        log.error("Browser start failed: %s", e)
        return 2

    try:
        await controller.navigate(config.target_url)
        title = await controller.title()
        console.print(f"[bold]Title:[/bold] {title}")
        console.print(f"[green]Scan complete:[/green] {config.target_url}")
        return 0
    except Exception as e:
        console.print(f"[bold red]error:[/bold red] scan failed: {e}")
        log.error("Scan failed: %s", e)
        return 2
    finally:
        await controller.stop()


__all__: list[Any] = ["ScanError", "run_scan"]
