"""Small terminal formatting helpers with no third-party dependencies."""

from __future__ import annotations

import os
import sys


COLORS = {
    "red": "31",
    "green": "32",
    "yellow": "33",
    "cyan": "36",
}


def colorize(text: str, color: str) -> str:
    """Apply ANSI color when stdout/stderr is attached to a terminal."""
    if not _supports_color() or color not in COLORS:
        return text
    return f"\033[{COLORS[color]}m{text}\033[0m"


def _supports_color() -> bool:
    """Return whether terminal color should be used."""
    if os.getenv("NO_COLOR"):
        return False
    return sys.stdout.isatty() or sys.stderr.isatty()
