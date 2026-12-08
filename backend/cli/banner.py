"""ASCII banner for the BONEL CLI (no third-party dependency)."""

from __future__ import annotations

import sys

# Vert néon "hacker", uniquement quand la sortie est un vrai terminal.
GREEN = "\033[38;5;46m"
RESET = "\033[0m"

_LOGO_LINES = [
    " ____   ___  _   _ _____ _     ",
    "| __ ) / _ \\| \\ | | ____| |    ",
    "|  _ \\| | | |  \\| |  _| | |    ",
    "| |_) | |_| | |\\  | |___| |___ ",
    "|____/ \\___/|_| \\_|_____|_____|",
]
_LOGO_WIDTH = max(len(line) for line in _LOGO_LINES)
ASCII_LOGO = "\n".join(line.ljust(_LOGO_WIDTH) for line in _LOGO_LINES)


def _centered(text: str, width: int) -> str:
    padding = max(0, width - len(text))
    left = padding // 2
    return " " * left + text + " " * (padding - left)


def banner() -> str:
    lines = ASCII_LOGO.splitlines()
    lines += [
        "",
        _centered("BONEL - AI-Powered Network Security Intelligence", _LOGO_WIDTH),
        _centered("Discover. Understand. Secure. | by MOI_404", _LOGO_WIDTH),
        _centered("v0.1.0-mvp", _LOGO_WIDTH),
    ]
    return "\n".join(lines)


def hacker_color(text: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"{GREEN}{text}{RESET}"


def print_banner() -> None:
    print(hacker_color(banner()))
    print()
