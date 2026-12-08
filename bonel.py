#!/usr/bin/env python3
"""BONEL CLI entry point.

Commands:
    python bonel.py scan --target <target>
    python bonel.py history --limit 10

Presentation lives in ``backend.cli``; orchestration in ``backend.core``.
"""

from __future__ import annotations

import argparse
import sys

from backend.cli.banner import print_banner


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bonel",
        description="BONEL - AI-Powered Network Security Intelligence Platform",
    )
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="Run a network scan against an authorized target")
    scan.add_argument("--target", required=True, help="Target IP, hostname, or CIDR range (authorized only)")
    scan.add_argument("--profile", default="standard", choices=["quick", "standard", "deep"], help="Scan profile")
    scan.add_argument("--output", default=None, help="Output base name (without extension)")
    scan.add_argument("--no-ai", action="store_true", help="Skip AI analysis")
    scan.add_argument("--no-report", action="store_true", help="Skip PDF report generation")
    scan.add_argument("--ports", default=None, help="Port spec for the native scanner (e.g. 22,80,443 or 1-1024)")
    scan.add_argument(
        "--i-have-authorization",
        action="store_true",
        help="Confirm you own the target or have explicit written permission (skips the prompt)",
    )
    scan.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the native scan plan without scanning",
    )

    history = subparsers.add_parser("history", help="List recent scans stored in the local database")
    history.add_argument("--limit", type=int, default=10, help="Number of scans to display (default: 10)")

    return parser


def _load_commands():
    try:
        from backend.cli import commands

        return commands
    except ImportError as exc:
        print(
            f"[!] BONEL dependencies are missing: {exc}\n"
            "    Install them with: pip install -r requirements.txt",
            file=sys.stderr,
        )
        return None


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)

    # Show banner when launched with no args (like GyRac style).
    if len(argv) == 0:
        print_banner()
        parser.print_help()
        return 0

    args = parser.parse_args(argv)
    commands = _load_commands()
    if commands is None:
        return 1

    if args.command == "scan":
        return commands.run_scan_command(args)
    if args.command == "history":
        return commands.run_history_command(args)

    print_banner()
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
