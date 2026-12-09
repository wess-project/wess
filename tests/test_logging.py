"""Unit tests for the logging setup (wess/utils/logging.py)."""

from __future__ import annotations

import logging
import sys
from collections.abc import Iterator

import pytest
from rich.console import Console
from rich.logging import RichHandler

from wess.utils.logging import get_logger, setup_logging


@pytest.fixture
def wess_logger() -> Iterator[logging.Logger]:
    """The ``wess`` logger, with its handlers/level/propagate restored afterwards."""
    logger = logging.getLogger("wess")
    saved = (logger.handlers[:], logger.level, logger.propagate)
    yield logger
    logger.handlers[:] = saved[0]
    logger.level = saved[1]
    logger.propagate = saved[2]


class TestSetupLogging:
    def test_default_verbosity_is_warning(self, wess_logger: logging.Logger) -> None:
        setup_logging()
        assert wess_logger.level == logging.WARNING
        assert wess_logger.handlers[0].level == logging.WARNING

    def test_single_verbose_is_info(self, wess_logger: logging.Logger) -> None:
        setup_logging(1)
        assert wess_logger.level == logging.INFO
        assert wess_logger.handlers[0].level == logging.INFO

    @pytest.mark.parametrize("verbosity", [2, 5])
    def test_double_verbose_is_debug(self, wess_logger: logging.Logger, verbosity: int) -> None:
        setup_logging(verbosity)
        assert wess_logger.level == logging.DEBUG

    def test_propagate_disabled(self, wess_logger: logging.Logger) -> None:
        setup_logging(0)
        assert wess_logger.propagate is False

    def test_second_call_replaces_the_handler(self, wess_logger: logging.Logger) -> None:
        setup_logging(0)
        first = wess_logger.handlers[0]
        setup_logging(2)
        assert len(wess_logger.handlers) == 1
        assert wess_logger.handlers[0] is not first

    def test_returns_the_stderr_console(self, wess_logger: logging.Logger) -> None:
        console = setup_logging(1)
        assert isinstance(console, Console)
        assert console.file is sys.stderr
        # The handler logs through the very console returned to the caller.
        handler = wess_logger.handlers[0]
        assert isinstance(handler, RichHandler)
        assert handler.console is console

    def test_level_gates_emission(self, wess_logger: logging.Logger) -> None:
        log = get_logger("gate")
        setup_logging(0)
        assert not log.isEnabledFor(logging.DEBUG)
        setup_logging(2)
        assert log.isEnabledFor(logging.DEBUG)
        # The gate sits on the named "wess" logger itself; children inherit it.
        assert wess_logger.isEnabledFor(logging.DEBUG)


class TestGetLogger:
    def test_names_under_wess(self) -> None:
        assert get_logger("orchestrator").name == "wess.orchestrator"

    def test_child_of_the_configured_logger(self, wess_logger: logging.Logger) -> None:
        setup_logging(1)
        assert get_logger("network").parent is wess_logger
