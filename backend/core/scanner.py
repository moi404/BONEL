"""Scan orchestration for BONEL.

This module is the BONEL Core MVP:
- resolves and discovers targets with the native TCP engine
- scans TCP ports with asyncio (no nmap, no subprocess)
- fingerprints services from protocol banners
- optionally calls AI analysis
- optionally generates a PDF report
- optionally persists results (SQLite by default)
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from datetime import datetime, timezone

from backend.config import settings
from backend.core.discovery import DISCOVERY_PORTS, discover_resolved
from backend.core.engine import scan_hosts
from backend.core.ports import ports_for_profile
from backend.core.targets import is_network, resolve_targets
from backend.core.throttle import check_rate_limit, record_scan
from backend.models import (
    APP_VERSION,
    AiAnalysis,
    DiscoveryHost,
    DiscoveryResult,
    HostInfo,
    ScanInfo,
    ScanResult,
    ScanSummary,
)
from backend.utils.io import atomic_write_json
from backend.utils.logger import setup_logger
from backend.utils.validators import is_ip_or_network, validate_port_spec, validate_target

logger = setup_logger()


@dataclass(frozen=True)
class ScanPlan:
    """What a real scan would do, without generating any traffic."""

    target: str
    profile: str
    ports: tuple[int, ...]
    ports_source: str
    resolved_hosts: tuple[str, ...] | None
    connect_timeout: float
    banner_timeout: float
    concurrency: int
    service_detection: bool
    discovery_ports: tuple[int, ...] = DISCOVERY_PORTS

    @property
    def port_count(self) -> int:
        return len(self.ports)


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


def _persist(result: ScanResult) -> None:
    """Store the scan in the local database (best effort)."""
    try:
        from backend.database.connection import SessionLocal, init_db
        from backend.database.repositories import save_scan

        init_db()
        with SessionLocal() as session:
            record = save_scan(session, result)
            result.scan_id = record.id
        logger.info("Scan persisted to database (id=%s)", result.scan_id)
    except ImportError as exc:
        logger.warning("Persistence unavailable (missing dependency): %s", exc)
    except Exception as exc:  # noqa: BLE001 - persistence must never break a scan
        logger.warning("Persistence failed: %s", exc)


def build_scan_plan(
    target: str,
    profile: str = "standard",
    ports: str | None = None,
    *,
    resolve_hostnames: bool = False,
) -> ScanPlan:
    """Validate a scan and describe it without touching the network."""
    safe_target = validate_target(target)
    safe_ports = validate_port_spec(ports)
    port_list = ports_for_profile(profile, safe_ports)

    resolved: tuple[str, ...] | None = None
    if is_ip_or_network(safe_target):
        resolved = tuple(resolve_targets(safe_target))
    elif resolve_hostnames:
        resolved = tuple(resolve_targets(safe_target))

    source = f"custom ports ({safe_ports})" if safe_ports else f"{profile} profile"
    return ScanPlan(
        target=safe_target,
        profile=profile,
        ports=tuple(port_list),
        ports_source=source,
        resolved_hosts=resolved,
        connect_timeout=settings.connect_timeout,
        banner_timeout=settings.banner_timeout,
        concurrency=settings.max_concurrency,
        service_detection=settings.service_detection,
    )


class ScanManager:
    """Orchestrates a native BONEL scan."""

    def plan_scan(
        self,
        target: str,
        profile: str = "standard",
        ports: str | None = None,
    ) -> ScanPlan:
        """Return the native scan plan (dry-run; no network traffic)."""
        return build_scan_plan(target, profile, ports)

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
        port_list = ports_for_profile(profile, safe_ports)
        resolved = resolve_targets(safe_target)

        if not is_ip_or_network(safe_target) and len(resolved) > 1:
            logger.warning(
                "Hostname '%s' resolved to %d addresses; all of them will be scanned. "
                "Use an explicit IP/CIDR to control scope.",
                safe_target,
                len(resolved),
            )

        if respect_rate_limit:
            check_rate_limit(settings.min_scan_interval, settings.throttle_path)
            record_scan(settings.throttle_path)

        started_at = _utc_now()
        start_epoch = time.time()
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = _safe_name(output_name or f"scan_{safe_target}_{timestamp}")
        cidr_mode = is_network(safe_target)

        logger.info(
            "Native scan: %d host(s), %d TCP port(s), concurrency=%d",
            len(resolved),
            len(port_list),
            settings.max_concurrency,
        )

        async def orchestrate() -> tuple[DiscoveryResult, list[HostInfo]]:
            try:
                discovery = await discover_resolved(
                    safe_target,
                    resolved,
                    timeout=settings.discovery_timeout,
                    concurrency=settings.discovery_concurrency,
                )
            except Exception as exc:  # noqa: BLE001 - discovery is best effort
                logger.warning("Discovery step failed: %s", exc)
                discovery = DiscoveryResult(target=safe_target, error=str(exc))

            if cidr_mode:
                scan_ips = [host.ip for host in discovery.hosts]
            else:
                scan_ips = resolved

            if not scan_ips:
                return discovery, []

            up_ips = {host.ip for host in discovery.hosts}
            hostnames = {host.ip: host.hostname for host in discovery.hosts}
            hosts = await scan_hosts(
                scan_ips,
                port_list,
                connect_timeout=settings.connect_timeout,
                banner_timeout=settings.banner_timeout,
                concurrency=settings.max_concurrency,
                service_detection=settings.service_detection,
                up_ips=up_ips,
                hostnames=hostnames,
                host_concurrency=settings.host_concurrency,
            )
            return discovery, hosts

        try:
            discovery, hosts = asyncio.run(
                asyncio.wait_for(orchestrate(), timeout=settings.scan_timeout)
            )
        except asyncio.TimeoutError as exc:
            raise RuntimeError(
                f"Scan timed out after {settings.scan_timeout}s. "
                "Reduce the port range or raise BONEL_SCAN_TIMEOUT."
            ) from exc

        # A host can be proven up by the scan even when discovery missed it
        # (for example when only a non-standard port is reachable).
        known_ips = {host.ip for host in discovery.hosts}
        for host in hosts:
            if host.status == "up" and host.ip and host.ip not in known_ips:
                discovery.hosts.append(
                    DiscoveryHost(
                        ip=host.ip,
                        hostname=host.hostname,
                        mac=host.mac,
                        vendor=host.vendor,
                        status="up",
                    )
                )
                known_ips.add(host.ip)
        discovery.hosts_up = len(discovery.hosts)
        discovery.hosts.sort(key=lambda item: item.ip)

        hosts_up = sum(1 for host in hosts if host.status == "up")
        open_services = sum(len(host.open_ports) for host in hosts)
        summary = ScanSummary(
            hosts_up=hosts_up,
            hosts_down=max(0, len(resolved) - hosts_up),
            hosts_total=len(resolved),
            open_services=open_services,
        )
        scan_args = f"bonel scan --target {safe_target} --profile {profile}"
        if safe_ports:
            scan_args += f" --ports {safe_ports}"

        result = ScanResult(
            scan_id=None,
            target=safe_target,
            profile=profile,
            ports=safe_ports,
            started_at=started_at,
            finished_at=_utc_now(),
            discovery=discovery,
            scan_info=ScanInfo(
                scanner="bonel-native",
                version=APP_VERSION,
                args=scan_args,
                start=str(int(start_epoch)),
                startstr=started_at,
            ),
            summary=summary,
            hosts=hosts,
        )

        logger.info(
            "Scan finished: %d host(s) up, %d open service(s)",
            summary.hosts_up,
            summary.open_services,
        )

        # Save the first JSON snapshot before optional AI/report steps.
        scans_dir = settings.scans_path
        json_path = scans_dir / f"{base_name}.json"
        result.artifacts.json_path = str(json_path)
        atomic_write_json(json_path, result.model_dump())
        logger.info("Scan JSON saved to %s", json_path)

        # AI analysis (optional)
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

        # Report (optional; skipped cleanly when reportlab is missing)
        if generate_report:
            try:
                from backend.core.report_engine import generate_pdf_report

                report_path = generate_pdf_report(result, output_name=base_name)
                result.artifacts.report_path = str(report_path)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Report generation failed: %s", exc)
                result.artifacts.report_error = str(exc)

        # Persistence (best effort)
        if persist:
            _persist(result)

        # Final snapshot with AI/report/database metadata
        atomic_write_json(json_path, result.model_dump())

        return result
