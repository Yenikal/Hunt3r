"""Nuclei template browsing and management endpoints."""
from pathlib import Path
from typing import List, Optional

import aiofiles
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dependencies import verify_api_key
from app.core.config import get_settings
from app.core.database import get_db
from app.core.exceptions import not_found_exception
from app.models import NucleiTemplate
from app.schemas.template import TemplateList, TemplateResponse

router = APIRouter(prefix="/templates", tags=["Templates"], dependencies=[Depends(verify_api_key)])
settings = get_settings()


@router.get("/", response_model=TemplateList)
async def list_templates(
    severity: Optional[str] = Query(None),
    source: Optional[str] = Query(None, pattern="^(community|custom)$"),
    search: Optional[str] = Query(None),
    tags: Optional[List[str]] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(NucleiTemplate)
    if severity:
        stmt = stmt.where(NucleiTemplate.severity == severity.lower())
    if source:
        stmt = stmt.where(NucleiTemplate.source == source)
    if search:
        stmt = stmt.where(
            NucleiTemplate.name.ilike(f"%{search}%") |
            NucleiTemplate.template_id.ilike(f"%{search}%") |
            NucleiTemplate.description.ilike(f"%{search}%")
        )

    count_stmt = select(func.count()).select_from(stmt.subquery())
    total = (await db.execute(count_stmt)).scalar_one()
    stmt = stmt.offset(skip).limit(limit).order_by(NucleiTemplate.template_id)
    items = (await db.execute(stmt)).scalars().all()
    return TemplateList(items=list(items), total=total)


@router.get("/{template_db_id}", response_model=TemplateResponse)
async def get_template(template_db_id: int, db: AsyncSession = Depends(get_db)):
    tmpl = (await db.execute(select(NucleiTemplate).where(NucleiTemplate.id == template_db_id))).scalar_one_or_none()
    if not tmpl:
        raise not_found_exception("NucleiTemplate", template_db_id)
    return tmpl


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_template(
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
):
    """Upload a custom nuclei YAML template."""
    if not file.filename or not file.filename.endswith(".yaml"):
        raise HTTPException(status_code=400, detail="Only .yaml files are accepted")

    # Security: ensure safe filename (no path traversal)
    safe_name = Path(file.filename).name
    if ".." in safe_name or "/" in safe_name:
        raise HTTPException(status_code=400, detail="Invalid filename")

    dest = settings.CUSTOM_TEMPLATES_DIR / safe_name
    dest.parent.mkdir(parents=True, exist_ok=True)

    content = await file.read()
    async with aiofiles.open(dest, "wb") as f:
        await f.write(content)

    # Try to index it
    try:
        import yaml
        data = yaml.safe_load(content)
        if isinstance(data, dict):
            info = data.get("info", {}) or {}
            template_id = data.get("id", safe_name.replace(".yaml", ""))
            tags_raw = info.get("tags", [])
            tags = [t.strip() for t in tags_raw.split(",")] if isinstance(tags_raw, str) else list(tags_raw or [])

            existing = (await db.execute(select(NucleiTemplate).where(NucleiTemplate.template_id == template_id))).scalar_one_or_none()
            if existing is None:
                tmpl = NucleiTemplate(
                    template_id=template_id,
                    name=info.get("name", template_id),
                    severity=info.get("severity", "unknown").lower(),
                    tags=tags,
                    description=info.get("description"),
                    file_path=str(dest),
                    source="custom",
                )
                db.add(tmpl)
            else:
                existing.file_path = str(dest)
                existing.source = "custom"
            await db.commit()
    except Exception as e:
        pass  # Indexing failure is non-fatal

    return {"message": f"Template '{safe_name}' uploaded successfully", "path": str(dest)}


@router.post("/reindex", status_code=status.HTTP_202_ACCEPTED)
async def reindex_templates():
    """Reindex all nuclei templates from disk."""
    from app.core.events import _reindex_templates
    await _reindex_templates()
    return {"message": "Template reindexing started"}
