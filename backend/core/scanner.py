"""Scan orchestration for BONEL.

This module is the BONEL Core MVP:
- runs discovery (for CIDR targets)
- runs nmap scan
- delegates XML parsing to ``backend.core.nmap_parser``
- optionally calls AI analysis
- optionally generates a PDF report
- optionally persists results (SQLite by default)
"""

from __future__ import annotations

import shutil
import subprocess
from datetime import datetime, timezone

from backend.config import settings
from backend.core.discovery import build_discovery_command, discover_hosts
from backend.core.nmap_parser import parse_nmap_xml
from backend.core.throttle import check_rate_limit, record_scan
from backend.models import AiAnalysis, DiscoveryResult, ScanResult
from backend.utils.io import atomic_write_json, atomic_write_text
from backend.utils.logger import setup_logger
from backend.utils.validators import is_ip_or_network, validate_port_spec, validate_target

logger = setup_logger()


PROFILE_ARGS: dict[str, list[str]] = {
    "quick": ["-T4", "-F"],
    "standard": ["-T4", "-sV", "--top-ports", "1000"],
    "deep": ["-T4", "-sV", "-sC", "-p-"],
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_name(value: str) -> str:
    keep = []
    for ch in value:
        if ch.isalnum() or ch in ("-", "_", "."):
            keep.append(ch)
        else:
            keep.append("_")
    return "".join(keep).strip("_") or "scan"


def build_nmap_command(
    target: str,
    profile: str = "standard",
    ports: str | None = None,
    nmap_path: str = "nmap",
) -> list[str]:
    """Build the nmap scan command (no execution)."""
    if profile not in PROFILE_ARGS:
        raise ValueError(
            f"Unknown scan profile '{profile}'. "
            f"Choose one of: {', '.join(sorted(PROFILE_ARGS))}."
        )
    cmd = [nmap_path, *PROFILE_ARGS[profile]]
    if ports:
        cmd += ["-p", ports]
    cmd += ["-oX", "-", target]
    return cmd


def _run_nmap_scan(
    target: str,
    profile: str = "standard",
    ports: str | None = None,
    nmap_path: str = "nmap",
    timeout: int = 300,
) -> str:
    cmd = build_nmap_command(target, profile=profile, ports=ports, nmap_path=nmap_path)

    logger.info("Running nmap scan: %s", " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode not in (0, 1):
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"nmap scan failed: {err}")
    return proc.stdout


def _persist(result: ScanResult) -> None:
    """Store the scan in the local database (best effort)."""
    try:
        from backend.database.connection import SessionLocal
        from backend.database.repositories import save_scan

        with SessionLocal() as session:
            record = save_scan(session, result)
            result.scan_id = record.id
        logger.info("Scan persisted to database (id=%s)", result.scan_id)
    except ImportError as exc:
        logger.warning("Persistence unavailable (missing dependency): %s", exc)
    except Exception as exc:  # noqa: BLE001 - persistence must never break a scan
        logger.warning("Persistence failed: %s", exc)


class ScanManager:
    """Orchestrates a BONEL scan."""

    def __init__(self, nmap_path: str | None = None):
        self.nmap_path = nmap_path or settings.nmap_path

    def plan_scan(
        self,
        target: str,
        profile: str = "standard",
        ports: str | None = None,
    ) -> list[tuple[str, list[str]]]:
        """Return the commands a real scan would execute (dry-run)."""
        safe_target = validate_target(target)
        safe_ports = validate_port_spec(ports)
        return [
            ("discovery", build_discovery_command(safe_target, self.nmap_path)),
            (
                "scan",
                build_nmap_command(
                    safe_target,
                    profile=profile,
                    ports=safe_ports,
                    nmap_path=self.nmap_path,
                ),
            ),
        ]

    def run_scan(
        self,
        target: str,
        profile: str = "standard",
        ports: str | None = None,
        output_name: str | None = None,
        run_ai: bool = True,
        generate_report: bool = True,
        persist: bool = True,
        respect_rate_limit: bool = True,
    ) -> ScanResult:
        safe_target = validate_target(target)
        safe_ports = validate_port_spec(ports)

        if profile not in PROFILE_ARGS:
            raise ValueError(
                f"Unknown scan profile '{profile}'. "
                f"Choose one of: {', '.join(sorted(PROFILE_ARGS))}."
            )

        if not is_ip_or_network(safe_target):
            logger.warning(
                "Target '%s' is a hostname; nmap will resolve it and may scan "
                "several IP addresses. Prefer an explicit IP/CIDR to control scope.",
                safe_target,
            )

        if shutil.which(self.nmap_path) is None:
            raise RuntimeError(
                f"nmap not found ('{self.nmap_path}'). Install nmap and ensure it is in PATH."
            )

        if respect_rate_limit:
            check_rate_limit(settings.min_scan_interval, settings.throttle_path)
            record_scan(settings.throttle_path)

        started_at = _utc_now()
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = _safe_name(output_name or f"scan_{safe_target}_{timestamp}")

        # 1) Discovery (best effort; useful for CIDR)
        discovery: DiscoveryResult
        try:
            discovery = discover_hosts(safe_target, nmap_path=self.nmap_path, timeout=120)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Discovery step failed (continuing with scan): %s", exc)
            discovery = DiscoveryResult(target=safe_target, error=str(exc))

        # 2) Nmap scan + typed parsing
        xml_text = _run_nmap_scan(
            safe_target,
            profile=profile,
            ports=safe_ports,
            nmap_path=self.nmap_path,
            timeout=settings.scan_timeout,
        )
        parsed = parse_nmap_xml(xml_text)

        # 3) Assemble the typed result
        result = ScanResult(
            target=safe_target,
            profile=profile,
            ports=safe_ports,
            started_at=started_at,
            finished_at=_utc_now(),
            discovery=discovery,
            scan_info=parsed.scan_info,
            summary=parsed.summary,
            hosts=parsed.hosts,
        )

        # 4) Save XML + first JSON snapshot atomically
        scans_dir = settings.scans_path
        json_path = scans_dir / f"{base_name}.json"
        xml_path = scans_dir / f"{base_name}.xml"
        atomic_write_text(xml_path, xml_text)
        result.artifacts.json_path = str(json_path)
        result.artifacts.xml_path = str(xml_path)
        atomic_write_json(json_path, result.model_dump())
        logger.info("Scan JSON saved to %s", json_path)

        # 5) AI analysis (optional)
        if run_ai:
            try:
                from backend.ai.analyzer import analyze_scan

                result.ai_analysis = analyze_scan(result)
            except ImportError as exc:
                logger.warning("AI analysis unavailable (missing dependency): %s", exc)
                result.ai_analysis = AiAnalysis(
                    status="error",
                    error=f"Missing dependency for AI analysis: {exc}",
                    model=settings.ollama_model,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("AI analysis failed: %s", exc)
                result.ai_analysis = AiAnalysis(
                    status="error",
                    error=str(exc),
                    model=settings.ollama_model,
                )
            atomic_write_json(json_path, result.model_dump())

        # 6) Report (optional; skipped cleanly when reportlab is missing)
        if generate_report:
            try:
                from backend.core.report_engine import generate_pdf_report

                report_path = generate_pdf_report(result, output_name=base_name)
                result.artifacts.report_path = str(report_path)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Report generation failed: %s", exc)
                result.artifacts.report_error = str(exc)

        # 7) Persistence (best effort)
        if persist:
            _persist(result)

        # Final snapshot with AI/report/database metadata
        atomic_write_json(json_path, result.model_dump())

        return result
