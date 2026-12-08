"""Scan endpoints for the BONEL API.

Scans run synchronously for now (the request blocks until nmap finishes).
A job queue can replace this later without changing the URL shape.
"""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.api.deps import require_api_key
from backend.api.schemas import ScanListItem, ScanRequest
from backend.core.throttle import RateLimitError
from backend.database.connection import get_db
from backend.database.repositories import get_scan, list_scans
from backend.models import ScanResult

router = APIRouter(
    prefix="/scans",
    tags=["scans"],
    dependencies=[Depends(require_api_key)],
)


@router.post(
    "",
    response_model=ScanResult,
    status_code=201,
    summary="Run a scan against an authorized target",
)
def create_scan(request: ScanRequest) -> ScanResult:
    from backend.core.scanner import ScanManager

    manager = ScanManager()
    try:
        return manager.run_scan(
            target=request.target,
            profile=request.profile,
            ports=request.ports,
            run_ai=request.run_ai,
            generate_report=request.generate_report,
        )
    except RateLimitError as exc:
        raise HTTPException(
            status_code=429,
            detail=str(exc),
            headers={"Retry-After": str(int(exc.retry_after) + 1)},
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get(
    "",
    response_model=list[ScanListItem],
    summary="List stored scans (newest first)",
)
def get_scans(
    limit: int = Query(20, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
) -> list[ScanListItem]:
    scans = list_scans(db, limit=limit, offset=offset)
    return [
        ScanListItem(
            id=scan.id,
            target=scan.target,
            profile=scan.profile,
            created_at=scan.created_at,
            hosts_up=scan.hosts_up,
            open_services=scan.open_services,
            ai_status=scan.ai_status,
            report_path=scan.report_path,
        )
        for scan in scans
    ]


@router.get("/{scan_id}", summary="Get a stored scan by id")
def get_scan_detail(scan_id: int, db: Session = Depends(get_db)) -> dict:
    scan = get_scan(db, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")

    # Prefer the full JSON artifact when it still exists.
    if scan.json_path:
        path = Path(scan.json_path)
        if path.is_file():
            payload = json.loads(path.read_text(encoding="utf-8"))
            payload["scan_id"] = scan.id
            return payload

    return {
        "scan_id": scan.id,
        "target": scan.target,
        "profile": scan.profile,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "summary": {
            "hosts_up": scan.hosts_up,
            "hosts_down": scan.hosts_down,
            "hosts_total": scan.hosts_total,
            "open_services": scan.open_services,
        },
        "ai_status": scan.ai_status,
        "artifacts": {
            "json": scan.json_path,
            "xml": scan.xml_path,
            "report": scan.report_path,
        },
        "hosts": [
            {
                "ip": host.ip,
                "hostname": host.hostname,
                "status": host.status,
                "os": {"name": host.os_name, "accuracy": host.os_accuracy}
                if host.os_name
                else None,
                "ports": [
                    {
                        "port": svc.port,
                        "protocol": svc.protocol,
                        "state": svc.state,
                        "service": {
                            "name": svc.name,
                            "product": svc.product,
                            "version": svc.version,
                        },
                    }
                    for svc in host.services
                ],
            }
            for host in scan.hosts
        ],
    }
