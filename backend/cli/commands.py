"""CLI command handlers.

The handlers own orchestration and user-facing output; the entry point only
parses arguments and dispatches.
"""

from __future__ import annotations

import argparse
import shlex
import sys

from rich.prompt import Confirm

from backend.cli.banner import print_banner
from backend.cli.display import (
    new_console,
    print_scan_header,
    render_history,
    render_scan_result,
)
from backend.core.throttle import RateLimitError
from backend.utils.logger import setup_logger

logger = setup_logger()


def _confirm_authorization(console) -> bool:
    """Ask for explicit authorization, refusing non-interactive runs."""
    console.print("[bold red]Authorization confirmation required.[/bold red]")
    if not sys.stdin.isatty():
        console.print(
            "Non-interactive session: rerun with --i-have-authorization if you own "
            "this target or have explicit written permission."
        )
        return False
    return Confirm.ask(
        "Do you own this target or have explicit written permission to scan it?",
        default=False,
    )


def run_scan_command(args: argparse.Namespace) -> int:
    from backend.core.scanner import ScanManager

    console = new_console()
    print_banner()
    print_scan_header(console, args.target, args.profile)

    manager = ScanManager()

    # Dry run: show the exact commands, generate no network traffic.
    if args.dry_run:
        try:
            plan = manager.plan_scan(
                target=args.target,
                profile=args.profile,
                ports=args.ports,
            )
        except Exception as exc:  # noqa: BLE001 - CLI boundary
            console.print(f"[red]Invalid scan plan:[/red] {exc}")
            return 1

        console.print("[bold]Dry run[/bold] - commands that would be executed:")
        for label, cmd in plan:
            console.print(f"  [cyan]{label}[/cyan]: {shlex.join(cmd)}")
        console.print("[dim]No network traffic was generated.[/dim]")
        return 0

    # Real scan: authorization gate.
    if not args.i_have_authorization and not _confirm_authorization(console):
        console.print("[yellow]Scan aborted.[/yellow]")
        return 2

    try:
        result = manager.run_scan(
            target=args.target,
            profile=args.profile,
            ports=args.ports,
            output_name=args.output,
            run_ai=not args.no_ai,
            generate_report=not args.no_report,
        )
    except RateLimitError as exc:
        console.print(f"[yellow]{exc}[/yellow]")
        return 1
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        logger.exception("Scan failed")
        console.print(f"[red]Scan failed:[/red] {exc}")
        return 1

    render_scan_result(console, result)
    return 0


def run_history_command(args: argparse.Namespace) -> int:
    from backend.database.connection import SessionLocal, init_db
    from backend.database.repositories import list_scans

    console = new_console()
    init_db()
    with SessionLocal() as session:
        scans = list_scans(session, limit=args.limit)

    render_history(console, scans)
    return 0
