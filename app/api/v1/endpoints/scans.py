"""Scan management endpoints."""
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dependencies import verify_api_key
from app.core.database import get_db
from app.core.exceptions import not_found_exception, bad_request_exception, conflict_exception
from app.models import Project, Scan, ScanStatus
from app.schemas.scan import ScanCreate, ScanListItem, ScanResponse, ScanStatusResponse
from app.workers.task_manager import get_task_manager

router = APIRouter(prefix="/scans", tags=["Scans"], dependencies=[Depends(verify_api_key)])

TERMINAL_STATUSES = {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}


def _enrich_scan(scan: Scan) -> dict:
    d = {c.key: getattr(scan, c.key) for c in scan.__table__.columns}
    if scan.started_at and scan.completed_at:
        d["duration_seconds"] = (scan.completed_at - scan.started_at).total_seconds()
    else:
        d["duration_seconds"] = None
    if scan.started_at and scan.discovery_completed_at:
        d["discovery_duration_seconds"] = (scan.discovery_completed_at - scan.started_at).total_seconds()
    else:
        d["discovery_duration_seconds"] = None
    return d


@router.post("/", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def create_scan(payload: ScanCreate, db: AsyncSession = Depends(get_db)):
    # Validate project exists
    project = (await db.execute(select(Project).where(Project.id == payload.project_id, Project.is_active == True))).scalar_one_or_none()
    if not project:
        raise HTTPException(status_code=404, detail=f"Active project {payload.project_id} not found")

    scan = Scan(
        project_id=payload.project_id,
        task_id=str(uuid.uuid4()),
        scan_type=payload.scan_type,
        status=ScanStatus.PENDING,
        targets_input=payload.targets,
        gogo_flags_override=payload.gogo_flags_override,
        nuclei_tags=payload.nuclei_tags,
        nuclei_severity=payload.nuclei_severity,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    # Enqueue
    task_manager = get_task_manager()
    await task_manager.enqueue_scan(scan.id)

    return ScanResponse(**_enrich_scan(scan))


@router.get("/", response_model=List[ScanListItem])
async def list_scans(
    project_id: Optional[int] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    scan_type: Optional[str] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Scan)
    if project_id is not None:
        stmt = stmt.where(Scan.project_id == project_id)
    if status_filter:
        stmt = stmt.where(Scan.status == status_filter)
    if scan_type:
        stmt = stmt.where(Scan.scan_type == scan_type)
    stmt = stmt.order_by(Scan.id.desc()).offset(skip).limit(limit)
    scans = (await db.execute(stmt)).scalars().all()
    return [ScanListItem(**{c.key: getattr(s, c.key) for c in s.__table__.columns}) for s in scans]


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: int, db: AsyncSession = Depends(get_db)):
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise not_found_exception("Scan", scan_id)
    return ScanResponse(**_enrich_scan(scan))


@router.get("/{scan_id}/status", response_model=ScanStatusResponse)
async def get_scan_status(scan_id: int, db: AsyncSession = Depends(get_db)):
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise not_found_exception("Scan", scan_id)
    return ScanStatusResponse(**{c.key: getattr(scan, c.key) for c in scan.__table__.columns})


@router.post("/{scan_id}/cancel", status_code=status.HTTP_202_ACCEPTED)
async def cancel_scan(scan_id: int, db: AsyncSession = Depends(get_db)):
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise not_found_exception("Scan", scan_id)
    if scan.status in TERMINAL_STATUSES:
        raise conflict_exception(f"Scan {scan_id} is already in terminal status '{scan.status}'")

    task_manager = get_task_manager()
    task_manager.cancel_scan(scan_id)

    # Update status optimistically
    scan.status = ScanStatus.CANCELLED
    await db.commit()
    return {"message": f"Cancellation requested for scan {scan_id}"}


@router.get("/{scan_id}/logs", response_class=PlainTextResponse)
async def get_scan_logs(
    scan_id: int,
    tail: Optional[int] = Query(None, ge=1, le=10000),
    db: AsyncSession = Depends(get_db),
):
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise not_found_exception("Scan", scan_id)

    if not scan.log_path:
        return "No log file available yet."

    from pathlib import Path
    log_path = Path(scan.log_path)
    if not log_path.exists():
        return "Log file not found."

    content = log_path.read_text(errors="replace")
    if tail:
        lines = content.splitlines()
        content = "\n".join(lines[-tail:])
    return content


@router.post("/{scan_id}/rerun", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def rerun_scan(scan_id: int, db: AsyncSession = Depends(get_db)):
    original = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not original:
        raise not_found_exception("Scan", scan_id)

    new_scan = Scan(
        project_id=original.project_id,
        task_id=str(uuid.uuid4()),
        scan_type=original.scan_type,
        status=ScanStatus.PENDING,
        targets_input=original.targets_input,
        gogo_flags_override=original.gogo_flags_override,
        nuclei_tags=original.nuclei_tags,
        nuclei_severity=original.nuclei_severity,
    )
    db.add(new_scan)
    await db.commit()
    await db.refresh(new_scan)

    task_manager = get_task_manager()
    await task_manager.enqueue_scan(new_scan.id)
    return ScanResponse(**_enrich_scan(new_scan))


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scan(scan_id: int, db: AsyncSession = Depends(get_db)):
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise not_found_exception("Scan", scan_id)
    if scan.status not in TERMINAL_STATUSES:
        raise bad_request_exception(f"Cannot delete scan in status '{scan.status}'. Cancel it first.")
    await db.delete(scan)
    await db.commit()
