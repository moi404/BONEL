"""Persistent scan rate limiting.

Prevents accidental scan hammering (a busy loop, a careless script or repeated
API calls) by enforcing a minimum delay between real scans. Dry runs are not
counted: they generate no network traffic.
"""

from __future__ import annotations

import time
from pathlib import Path

from backend.utils.io import atomic_write_text


class RateLimitError(RuntimeError):
    """Raised when a scan is requested too soon after the previous one."""

    def __init__(self, retry_after: float):
        self.retry_after = max(0.0, retry_after)
        super().__init__(
            f"Rate limit: wait {self.retry_after:.1f}s before the next scan."
        )


def check_rate_limit(
    min_interval: float,
    state_file: str | Path,
    *,
    now: float | None = None,
) -> None:
    """Raise ``RateLimitError`` when the previous scan is too recent.

    A missing or unreadable state file is treated as "no previous scan".
    """
    if min_interval <= 0:
        return

    path = Path(state_file)
    try:
        last = float(path.read_text(encoding="utf-8").strip())
    except (FileNotFoundError, ValueError, OSError):
        return

    current = time.time() if now is None else now
    remaining = min_interval - (current - last)
    if remaining > 0:
        raise RateLimitError(remaining)


def record_scan(state_file: str | Path, *, now: float | None = None) -> None:
    """Record the start time of a real scan."""
    current = time.time() if now is None else now
    atomic_write_text(Path(state_file), f"{current:.3f}")
