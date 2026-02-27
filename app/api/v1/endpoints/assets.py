"""Asset query and export endpoints."""
import csv
import io
import json
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dependencies import verify_api_key
from app.core.database import get_db
from app.core.exceptions import not_found_exception
from app.models import Asset, Port, Service, Vulnerability
from app.schemas.asset import AssetDetail, AssetList, AssetResponse, PortResponse, ServiceResponse
from app.schemas.vulnerability import VulnerabilityResponse

router = APIRouter(prefix="/assets", tags=["Assets"], dependencies=[Depends(verify_api_key)])


@router.get("/export")
async def export_assets(
    project_id: Optional[int] = Query(None),
    format: str = Query("json", pattern="^(json|csv)$"),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Asset).options(selectinload(Asset.ports).selectinload(Port.service))
    if project_id is not None:
        stmt = stmt.where(Asset.project_id == project_id)
    stmt = stmt.order_by(Asset.id)
    assets = (await db.execute(stmt)).scalars().all()

    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["id", "ip", "hostname", "os_guess", "asset_type", "is_alive", "ports", "project_id"])
        for a in assets:
            ports_str = ",".join(f"{p.port_number}/{p.protocol}" for p in a.ports)
            writer.writerow([a.id, a.ip, a.hostname, a.os_guess, a.asset_type, a.is_alive, ports_str, a.project_id])
        return Response(content=output.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": "attachment; filename=assets.csv"})

    # JSON export
    data = []
    for a in assets:
        asset_dict = {
            "id": a.id,
            "project_id": a.project_id,
            "ip": a.ip,
            "hostname": a.hostname,
            "os_guess": a.os_guess,
            "asset_type": a.asset_type,
            "is_alive": a.is_alive,
            "first_seen_at": a.first_seen_at.isoformat() if a.first_seen_at else None,
            "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
            "ports": [
                {
                    "port": p.port_number,
                    "protocol": p.protocol,
                    "service": p.service_name,
                    "title": p.service.http_title if p.service else None,
                }
                for p in a.ports
            ],
        }
        data.append(asset_dict)

    return Response(
        content=json.dumps(data, indent=2, ensure_ascii=False),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=assets.json"},
    )


@router.get("/", response_model=AssetList)
async def list_assets(
    project_id: Optional[int] = Query(None),
    ip: Optional[str] = Query(None),
    port: Optional[int] = Query(None),
    service_name: Optional[str] = Query(None),
    has_vulnerabilities: Optional[bool] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Asset)
    if project_id is not None:
        stmt = stmt.where(Asset.project_id == project_id)
    if ip:
        stmt = stmt.where(Asset.ip.contains(ip))
    if port is not None:
        stmt = stmt.join(Asset.ports).where(Port.port_number == port)
    if service_name:
        stmt = stmt.join(Asset.ports).where(Port.service_name.ilike(f"%{service_name}%"))
    if has_vulnerabilities is not None:
        if has_vulnerabilities:
            stmt = stmt.where(Asset.vulnerabilities.any())
        else:
            stmt = stmt.where(~Asset.vulnerabilities.any())

    count_stmt = select(func.count()).select_from(stmt.subquery())
    total = (await db.execute(count_stmt)).scalar_one()

    stmt = stmt.offset(skip).limit(limit).order_by(Asset.id)
    assets = (await db.execute(stmt)).scalars().all()

    return AssetList(items=list(assets), total=total)


@router.get("/{asset_id}", response_model=AssetDetail)
async def get_asset(asset_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Asset)
        .options(
            selectinload(Asset.ports).selectinload(Port.service),
        )
        .where(Asset.id == asset_id)
    )
    asset = result.scalar_one_or_none()
    if not asset:
        raise not_found_exception("Asset", asset_id)

    # Vulnerability summary
    vuln_rows = (await db.execute(
        select(Vulnerability.severity, func.count(Vulnerability.id))
        .where(Vulnerability.asset_id == asset_id)
        .group_by(Vulnerability.severity)
    )).all()
    vuln_by_severity = {r[0]: r[1] for r in vuln_rows}
    vuln_count = sum(vuln_by_severity.values())

    ports_out = []
    for p in asset.ports:
        svc = None
        if p.service:
            svc = ServiceResponse.model_validate(p.service)
        ports_out.append(PortResponse(
            id=p.id,
            port_number=p.port_number,
            protocol=p.protocol,
            state=p.state,
            service_name=p.service_name,
            service_version=p.service_version,
            banner=p.banner,
            service=svc,
        ))

    return AssetDetail(
        id=asset.id,
        project_id=asset.project_id,
        scan_id=asset.scan_id,
        ip=asset.ip,
        hostname=asset.hostname,
        os_guess=asset.os_guess,
        asset_type=asset.asset_type,
        is_alive=asset.is_alive,
        first_seen_at=asset.first_seen_at,
        last_seen_at=asset.last_seen_at,
        created_at=asset.created_at,
        ports=ports_out,
        vuln_count=vuln_count,
        vuln_severities=vuln_by_severity,
    )


@router.get("/{asset_id}/vulnerabilities", response_model=List[VulnerabilityResponse])
async def get_asset_vulnerabilities(
    asset_id: int,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
):
    asset = (await db.execute(select(Asset).where(Asset.id == asset_id))).scalar_one_or_none()
    if not asset:
        raise not_found_exception("Asset", asset_id)

    vulns = (await db.execute(
        select(Vulnerability)
        .where(Vulnerability.asset_id == asset_id)
        .offset(skip).limit(limit)
    )).scalars().all()
    return list(vulns)
