"""Rich-based structured logging setup."""

from __future__ import annotations

import logging
from typing import Any

from rich.console import Console
from rich.logging import RichHandler


def setup_logging(verbosity: int = 0) -> Console:
    """Configure root logging with a Rich handler.

    verbosity 0 -> WARNING, 1 (-v) -> INFO, 2+ (-vv) -> DEBUG.
    Returns the console used for both logging and direct CLI output.
    """
    level = logging.WARNING
    if verbosity >= 2:
        level = logging.DEBUG
    elif verbosity == 1:
        level = logging.INFO

    console = Console(stderr=True)
    handler: logging.Handler = RichHandler(
        console=console,
        show_path=False,
        rich_tracebacks=True,
        markup=False,
    )
    handler.setLevel(level)
    root = logging.getLogger("wess")
    root.handlers = [handler]
    root.setLevel(level)
    root.propagate = False
    return console


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"wess.{name}")


def redact(value: str, keep: int = 8) -> str:
    """Truncate a secret-like value for safe display: first ``keep`` chars + ellipsis."""
    if len(value) <= keep:
        return value
    return value[:keep] + "…"


__all__: list[Any] = ["get_logger", "redact", "setup_logging"]
