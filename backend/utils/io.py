"""Atomic filesystem helpers for BONEL.

Scan artifacts must never be left half-written: a crash or Ctrl+C in the
middle of a save should keep the previous file intact.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


def atomic_write_text(path: str | Path, text: str, *, encoding: str = "utf-8") -> Path:
    """Write ``text`` to ``path`` atomically.

    The content is written to a temporary file in the same directory, synced to
    disk, then moved over the destination with ``os.replace``. Readers either
    see the old file or the complete new one, never a partial write.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding=encoding) as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        # Best effort cleanup; the original exception is what matters.
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise
    return path


def atomic_write_json(path: str | Path, data: Any, *, indent: int = 2) -> Path:
    """Serialize ``data`` to JSON and write it atomically."""
    payload = json.dumps(data, indent=indent, ensure_ascii=False)
    return atomic_write_text(path, payload + "\n")
