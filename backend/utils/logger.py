"""Logging utilities for BONEL."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

try:  # rich is part of the MVP requirements, but logging must never hard-fail
    from rich.logging import RichHandler
except ImportError:  # pragma: no cover - exercised only without rich installed
    RichHandler = None  # type: ignore[assignment,misc]

_LOG_FORMAT = "%(asctime)s | %(levelname)s | %(name)s | %(message)s"


def setup_logger(name: str = "bonel", level: int = logging.INFO) -> logging.Logger:
    """Configure and return a project logger.

    Safe to call multiple times. Falls back to a plain stream handler when
    ``rich`` is not installed.
    """
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(level)
    logger.propagate = False

    if RichHandler is not None:
        console_handler: logging.Handler = RichHandler(
            rich_tracebacks=True, show_time=True, show_level=True, show_path=False
        )
        console_handler.setFormatter(logging.Formatter("%(message)s"))
    else:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(logging.Formatter(_LOG_FORMAT))

    logger.addHandler(console_handler)

    # Also log to file under <project>/logs, with rotation to bound disk usage.
    logs_dir = Path(__file__).resolve().parents[2] / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    file_handler = RotatingFileHandler(
        logs_dir / "bonel.log",
        maxBytes=2 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setFormatter(logging.Formatter(_LOG_FORMAT))
    file_handler.setLevel(level)
    logger.addHandler(file_handler)

    return logger
