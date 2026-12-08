"""Rich-based presentation helpers for the BONEL CLI.

All terminal rendering lives here so the entry point and command handlers stay
free of formatting concerns.
"""

from __future__ import annotations

from collections.abc import Sequence

from rich.console import Console
from rich.table import Table

from backend.models import ScanResult


def new_console() -> Console:
    return Console()


def print_scan_header(console: Console, target: str, profile: str) -> None:
    console.print(f"[bold]Target:[/bold] {target}")
    console.print(f"[bold]Profile:[/bold] {profile}")
    console.print("[yellow]Make sure you are authorized to scan this target.[/yellow]\n")


def _service_rows(result: ScanResult) -> list[tuple[str, str, str, str, str]]:
    rows: list[tuple[str, str, str, str, str]] = []
    for host in result.hosts:
        host_label = f"{host.ip or 'unknown'} ({host.hostname})" if host.hostname else (host.ip or "unknown")
        for port in host.open_ports:
            svc = port.service
            rows.append(
                (
                    host_label,
                    str(port.port),
                    str(port.protocol or "-"),
                    (svc.name if svc and svc.name else "-"),
                    (svc.label() if svc else "-"),
                )
            )
    return rows


def render_scan_result(console: Console, result: ScanResult) -> None:
    console.print("\n[green]Scan completed.[/green]")
    if result.scan_id is not None:
        console.print(f"Scan ID:          {result.scan_id}")
    console.print(f"Hosts discovered: {result.summary.hosts_up}")
    console.print(f"Open services:    {result.summary.open_services}")

    rows = _service_rows(result)
    if rows:
        table = Table(title="Open Services Found", show_lines=False)
        table.add_column("Host", style="cyan", no_wrap=True)
        table.add_column("Port", style="bold")
        table.add_column("Proto")
        table.add_column("Service", style="green")
        table.add_column("Product / Version")
        for row in rows:
            table.add_row(*row)
        console.print(table)
    else:
        console.print("[yellow]No open services detected (for the scanned ports/profile).[/yellow]")
        console.print("[dim]Tip: try --profile deep or specify --ports for non-standard ports.[/dim]")

    if result.ai_analysis is not None and result.ai_analysis.status == "error":
        console.print(f"[yellow]AI:     unavailable - {result.ai_analysis.error}[/yellow]")

    if result.artifacts.json_path:
        console.print(f"JSON:   {result.artifacts.json_path}")
    if result.artifacts.report_path:
        console.print(f"Report: {result.artifacts.report_path}")
    elif result.artifacts.report_error:
        console.print(f"[yellow]Report: not generated - {result.artifacts.report_error}[/yellow]")


def render_history(console: Console, scans: Sequence) -> None:
    if not scans:
        console.print("[yellow]No scans in the local database yet.[/yellow]")
        console.print("[dim]Run `python bonel.py scan --target <authorized-target>` first.[/dim]")
        return

    table = Table(title="Scan History", show_lines=False)
    table.add_column("ID", style="bold", justify="right")
    table.add_column("Date (UTC)")
    table.add_column("Target", style="cyan")
    table.add_column("Profile")
    table.add_column("Hosts", justify="right")
    table.add_column("Services", justify="right")
    table.add_column("AI")
    for scan in scans:
        created = scan.created_at.strftime("%Y-%m-%d %H:%M") if scan.created_at else "-"
        table.add_row(
            str(scan.id),
            created,
            scan.target,
            scan.profile,
            str(scan.hosts_up),
            str(scan.open_services),
            scan.ai_status or "-",
        )
    console.print(table)
