"""Data access functions for BONEL persistence."""

from __future__ import annotations

import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.database.models import Host, Scan, Service
from backend.models import ScanResult


def save_scan(session: Session, result: ScanResult) -> Scan:
    """Persist a typed scan result and return the stored scan row."""
    scan = Scan(
        target=result.target,
        profile=result.profile,
        ports=result.ports,
        started_at=result.started_at,
        finished_at=result.finished_at,
        hosts_up=result.summary.hosts_up,
        hosts_down=result.summary.hosts_down,
        hosts_total=result.summary.hosts_total,
        open_services=result.summary.open_services,
        ai_status=result.ai_analysis.status if result.ai_analysis else None,
        json_path=result.artifacts.json_path,
        xml_path=result.artifacts.xml_path,
        report_path=result.artifacts.report_path,
    )

    for host in result.hosts:
        db_host = Host(
            ip=host.ip,
            hostname=host.hostname,
            mac=host.mac,
            vendor=host.vendor,
            status=host.status,
            os_name=host.os.name if host.os else None,
            os_accuracy=host.os.accuracy if host.os else None,
        )
        for port in host.ports:
            svc = port.service
            db_host.services.append(
                Service(
                    port=port.port,
                    protocol=port.protocol,
                    state=port.state,
                    reason=port.reason,
                    name=svc.name if svc else None,
                    product=svc.product if svc else None,
                    version=svc.version if svc else None,
                    extrainfo=svc.extrainfo if svc else None,
                    cpes=json.dumps(svc.cpes) if svc and svc.cpes else None,
                )
            )
        scan.hosts.append(db_host)

    session.add(scan)
    session.commit()
    session.refresh(scan)
    return scan


def list_scans(session: Session, limit: int = 20, offset: int = 0) -> list[Scan]:
    """Return scans, newest first."""
    stmt = select(Scan).order_by(Scan.id.desc()).limit(limit).offset(offset)
    return list(session.scalars(stmt))


def get_scan(session: Session, scan_id: int) -> Scan | None:
    """Return a scan by id, or None."""
    return session.get(Scan, scan_id)
