"""Web findings API endpoints."""
from collections import Counter
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dependencies import verify_api_key
from app.core.database import get_db
from app.core.exceptions import bad_request_exception, not_found_exception
from app.models import WebFinding, WebFindingType
from app.schemas.web_finding import (
    WebFindingListResponse,
    WebFindingResponse,
    WebFindingSummary,
    WebFindingStatusUpdate,
)

router = APIRouter(prefix="/web-findings", tags=["web-findings"], dependencies=[Depends(verify_api_key)])

_VALID_STATUSES = {"open", "reviewed", "false_positive"}


@router.get("/", response_model=WebFindingListResponse)
async def list_web_findings(
    project_id: Optional[int] = Query(None),
    scan_id: Optional[int] = Query(None),
    finding_type: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    file_type: Optional[str] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(WebFinding)
    if project_id is not None:
        stmt = stmt.where(WebFinding.project_id == project_id)
    if scan_id is not None:
        stmt = stmt.where(WebFinding.scan_id == scan_id)
    if finding_type:
        stmt = stmt.where(WebFinding.finding_type == finding_type)
    if severity:
        stmt = stmt.where(WebFinding.severity == severity)
    if status:
        stmt = stmt.where(WebFinding.status == status)
    if file_type:
        stmt = stmt.where(WebFinding.file_type == file_type)

    count_stmt = select(func.count()).select_from(stmt.subquery())
    total = (await db.execute(count_stmt)).scalar_one()

    stmt = stmt.order_by(WebFinding.id.desc()).offset(skip).limit(limit)
    items = (await db.execute(stmt)).scalars().all()
    return WebFindingListResponse(items=list(items), total=total)


@router.get("/summary", response_model=WebFindingSummary)
async def web_findings_summary(
    project_id: Optional[int] = Query(None),
    scan_id: Optional[int] = Query(None),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(WebFinding)
    if project_id is not None:
        stmt = stmt.where(WebFinding.project_id == project_id)
    if scan_id is not None:
        stmt = stmt.where(WebFinding.scan_id == scan_id)

    findings = (await db.execute(stmt)).scalars().all()

    by_sev: Counter = Counter()
    by_file_type: Counter = Counter()
    by_pii_type: Counter = Counter()
    file_count = 0
    pii_count = 0

    for f in findings:
        by_sev[f.severity] += 1
        if f.finding_type == WebFindingType.FILE_EXPOSURE:
            file_count += 1
            if f.file_type:
                by_file_type[f.file_type] += 1
        elif f.finding_type == WebFindingType.PII_LEAK:
            pii_count += 1
            for ptype in (f.pii_types or []):
                by_pii_type[ptype] += 1

    return WebFindingSummary(
        total=len(findings),
        file_count=file_count,
        pii_count=pii_count,
        by_severity=dict(by_sev),
        by_file_type=dict(by_file_type),
        by_pii_type=dict(by_pii_type),
    )


@router.get("/{finding_id}", response_model=WebFindingResponse)
async def get_web_finding(finding_id: int, db: AsyncSession = Depends(get_db)):
    f = (await db.execute(select(WebFinding).where(WebFinding.id == finding_id))).scalar_one_or_none()
    if not f:
        raise not_found_exception("WebFinding", finding_id)
    return f


@router.put("/{finding_id}/status", response_model=WebFindingResponse)
async def update_web_finding_status(
    finding_id: int,
    payload: WebFindingStatusUpdate,
    db: AsyncSession = Depends(get_db),
):
    if payload.status not in _VALID_STATUSES:
        raise bad_request_exception(f"Invalid status '{payload.status}'. Allowed: {_VALID_STATUSES}")
    f = (await db.execute(select(WebFinding).where(WebFinding.id == finding_id))).scalar_one_or_none()
    if not f:
        raise not_found_exception("WebFinding", finding_id)
    f.status = payload.status
    await db.commit()
    await db.refresh(f)
    return f
