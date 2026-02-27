"""Vulnerability endpoints: query, triage, export."""
import csv
import io
import json
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dependencies import verify_api_key
from app.core.database import get_db
from app.core.exceptions import not_found_exception
from app.models import Vulnerability, VulnStatus
from app.schemas.vulnerability import (
    VulnerabilityDetail,
    VulnerabilityList,
    VulnerabilityResponse,
    VulnerabilitySummary,
    VulnerabilityStatusUpdate,
)

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities"], dependencies=[Depends(verify_api_key)])


def _vuln_stmt(
    project_id: Optional[int] = None,
    severity: Optional[List[str]] = None,
    vuln_status: Optional[str] = None,
    template_id: Optional[str] = None,
    cve_id: Optional[str] = None,
    tags: Optional[List[str]] = None,
):
    stmt = select(Vulnerability)
    if project_id is not None:
        stmt = stmt.where(Vulnerability.project_id == project_id)
    if severity:
        stmt = stmt.where(Vulnerability.severity.in_(severity))
    if vuln_status:
        stmt = stmt.where(Vulnerability.status == vuln_status)
    if template_id:
        stmt = stmt.where(Vulnerability.template_id == template_id)
    if cve_id:
        stmt = stmt.where(Vulnerability.cve_id == cve_id)
    return stmt


@router.get("/summary", response_model=VulnerabilitySummary)
async def get_summary(
    project_id: Optional[int] = Query(None),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Vulnerability)
    if project_id is not None:
        stmt = stmt.where(Vulnerability.project_id == project_id)

    total = (await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()

    severity_rows = (await db.execute(
        select(Vulnerability.severity, func.count(Vulnerability.id))
        .where(*(Vulnerability.project_id == project_id,) if project_id else ())
        .group_by(Vulnerability.severity)
    )).all()
    by_severity = {r[0]: r[1] for r in severity_rows}

    status_rows = (await db.execute(
        select(Vulnerability.status, func.count(Vulnerability.id))
        .where(*(Vulnerability.project_id == project_id,) if project_id else ())
        .group_by(Vulnerability.status)
    )).all()
    by_status = {r[0]: r[1] for r in status_rows}

    return VulnerabilitySummary(
        total=total,
        by_severity=by_severity,
        by_status=by_status,
        open_count=by_status.get("open", 0),
        critical_count=by_severity.get("critical", 0),
        high_count=by_severity.get("high", 0),
    )


@router.get("/export")
async def export_vulnerabilities(
    project_id: Optional[int] = Query(None),
    severity: Optional[List[str]] = Query(None),
    vuln_status: Optional[str] = Query(None, alias="status"),
    format: str = Query("json", pattern="^(json|csv|sarif)$"),
    db: AsyncSession = Depends(get_db),
):
    stmt = _vuln_stmt(project_id=project_id, severity=severity, vuln_status=vuln_status)
    vulns = (await db.execute(stmt.order_by(Vulnerability.severity))).scalars().all()

    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["id", "template_id", "severity", "cve_id", "matched_at", "status", "cvss_score"])
        for v in vulns:
            writer.writerow([v.id, v.template_id, v.severity, v.cve_id, v.matched_at, v.status, v.cvss_score])
        return Response(content=output.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": "attachment; filename=vulnerabilities.csv"})

    if format == "sarif":
        # SARIF 2.1.0 format
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "Hunt3r/Nuclei", "version": "1.0.0", "rules": []}},
                "results": []
            }]
        }
        rules_seen = set()
        for v in vulns:
            if v.template_id not in rules_seen:
                sarif["runs"][0]["tool"]["driver"]["rules"].append({
                    "id": v.template_id,
                    "name": v.template_name or v.template_id,
                    "shortDescription": {"text": v.template_name or v.template_id},
                    "defaultConfiguration": {"level": _sarif_level(v.severity)},
                })
                rules_seen.add(v.template_id)
            sarif["runs"][0]["results"].append({
                "ruleId": v.template_id,
                "level": _sarif_level(v.severity),
                "message": {"text": f"{v.template_name or v.template_id} found at {v.matched_at}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": v.matched_at}}}],
            })
        return Response(
            content=json.dumps(sarif, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=vulnerabilities.sarif.json"},
        )

    # JSON
    data = [
        {k: v for k, v in vars(vuln).items() if not k.startswith("_")}
        for vuln in vulns
    ]
    # Convert non-serializable types
    for item in data:
        for k, v in item.items():
            if hasattr(v, "isoformat"):
                item[k] = v.isoformat()
    return Response(
        content=json.dumps(data, indent=2, default=str),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=vulnerabilities.json"},
    )


def _sarif_level(severity: str) -> str:
    return {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "none"}.get(severity, "none")


@router.get("/cve/{cve_id}", response_model=VulnerabilityList)
async def get_by_cve(
    cve_id: str,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Vulnerability).where(Vulnerability.cve_id == cve_id).offset(skip).limit(limit)
    items = (await db.execute(stmt)).scalars().all()
    total = (await db.execute(select(func.count(Vulnerability.id)).where(Vulnerability.cve_id == cve_id))).scalar_one()
    return VulnerabilityList(items=list(items), total=total)


@router.get("/", response_model=VulnerabilityList)
async def list_vulnerabilities(
    project_id: Optional[int] = Query(None),
    severity: Optional[List[str]] = Query(None),
    vuln_status: Optional[str] = Query(None, alias="status"),
    template_id: Optional[str] = Query(None),
    cve_id: Optional[str] = Query(None),
    tags: Optional[List[str]] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
):
    stmt = _vuln_stmt(project_id, severity, vuln_status, template_id, cve_id, tags)
    count_stmt = select(func.count()).select_from(stmt.subquery())
    total = (await db.execute(count_stmt)).scalar_one()
    stmt = stmt.offset(skip).limit(limit).order_by(Vulnerability.id.desc())
    items = (await db.execute(stmt)).scalars().all()
    return VulnerabilityList(items=list(items), total=total)


@router.get("/{vuln_id}", response_model=VulnerabilityDetail)
async def get_vulnerability(vuln_id: int, db: AsyncSession = Depends(get_db)):
    vuln = (await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))).scalar_one_or_none()
    if not vuln:
        raise not_found_exception("Vulnerability", vuln_id)
    return vuln


@router.put("/{vuln_id}/status", response_model=VulnerabilityResponse)
async def update_vulnerability_status(
    vuln_id: int,
    payload: VulnerabilityStatusUpdate,
    db: AsyncSession = Depends(get_db),
):
    vuln = (await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))).scalar_one_or_none()
    if not vuln:
        raise not_found_exception("Vulnerability", vuln_id)

    vuln.status = payload.status
    await db.commit()
    await db.refresh(vuln)
    return vuln


@router.post("/{vuln_id}/ai-analysis")
async def generate_ai_analysis(vuln_id: int, db: AsyncSession = Depends(get_db)):
    """Invoke Claude AI to analyze a vulnerability and persist the result."""
    from app.services.ai_service import analyze_vuln

    vuln = (await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))).scalar_one_or_none()
    if not vuln:
        raise not_found_exception("Vulnerability", vuln_id)

    try:
        result = await analyze_vuln(vuln, db)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"AI 分析失败: {str(e)}")

    vuln.ai_analysis = result
    await db.commit()
    await db.refresh(vuln)
    return result
