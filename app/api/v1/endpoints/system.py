"""System endpoints: health, metrics, binary management."""
from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dependencies import verify_api_key
from app.core.config import get_settings
from app.core.database import get_db
from app.models import Asset, Project, Scan, ScanStatus, Vulnerability, NucleiTemplate
from app.models.system_setting import SystemSetting
from app.models.webhook import WebhookConfig
from app.schemas.system import BinaryStatus, HealthResponse, MetricsResponse
from app.services.binary_manager import get_binary_manager
from app.services.webhook_service import send_test_webhook
from app.workers.task_manager import get_task_manager

router = APIRouter(prefix="/system", tags=["System"])
settings = get_settings()


@router.get("/health", response_model=HealthResponse)
async def health_check(db: AsyncSession = Depends(get_db)):
    """Health check — no API key required."""
    binary_manager = get_binary_manager()
    status_data = await binary_manager.get_status()

    # Test DB
    db_status = "connected"
    try:
        await db.execute(select(func.now()))
    except Exception:
        db_status = "error"

    all_ok = db_status == "connected" and all(v["available"] for v in status_data.values())

    return HealthResponse(
        status="healthy" if all_ok else "degraded",
        version=settings.APP_VERSION,
        binaries={
            name: BinaryStatus(
                name=name,
                available=info["available"],
                path=info.get("path"),
                version=info.get("version"),
            )
            for name, info in status_data.items()
        },
        database=db_status,
    )


@router.get("/metrics", response_model=MetricsResponse, dependencies=[Depends(verify_api_key)])
async def get_metrics(db: AsyncSession = Depends(get_db)):
    """System-wide statistics."""
    projects_count = (await db.execute(select(func.count(Project.id)).where(Project.is_active == True))).scalar_one()
    scans_total = (await db.execute(select(func.count(Scan.id)))).scalar_one()
    scans_running = (await db.execute(select(func.count(Scan.id)).where(Scan.status == ScanStatus.RUNNING))).scalar_one()
    scans_pending = (await db.execute(select(func.count(Scan.id)).where(Scan.status == ScanStatus.PENDING))).scalar_one()
    assets_total = (await db.execute(select(func.count(Asset.id)))).scalar_one()
    vulns_total = (await db.execute(select(func.count(Vulnerability.id)))).scalar_one()
    vulns_open = (await db.execute(select(func.count(Vulnerability.id)).where(Vulnerability.status == "open"))).scalar_one()
    templates_indexed = (await db.execute(select(func.count(NucleiTemplate.id)))).scalar_one()

    # By severity
    severity_rows = (await db.execute(
        select(Vulnerability.severity, func.count(Vulnerability.id))
        .group_by(Vulnerability.severity)
    )).all()
    by_severity = {row[0]: row[1] for row in severity_rows}

    return MetricsResponse(
        projects=projects_count,
        scans_total=scans_total,
        scans_running=scans_running,
        scans_pending=scans_pending,
        assets_total=assets_total,
        vulnerabilities_total=vulns_total,
        vulnerabilities_open=vulns_open,
        vulnerabilities_by_severity=by_severity,
        templates_indexed=templates_indexed,
    )


@router.post("/binaries/update", dependencies=[Depends(verify_api_key)])
async def update_binaries():
    """Force re-download of gogo and nuclei binaries."""
    binary_manager = get_binary_manager()
    result = await binary_manager.update_binaries()
    return {"success": all(result.values()), "results": result}


@router.post("/templates/update", dependencies=[Depends(verify_api_key)])
async def update_templates():
    """Update nuclei community templates and reindex."""
    binary_manager = get_binary_manager()
    success = await binary_manager.update_nuclei_templates()
    if success:
        from app.core.events import _reindex_templates
        await _reindex_templates()
    return {"success": success}


class PasswordPayload(BaseModel):
    new_password: str


@router.put("/settings/password", dependencies=[Depends(verify_api_key)])
async def change_password(payload: PasswordPayload, db: AsyncSession = Depends(get_db)):
    """修改登录密码（存入 system_settings.api_key_override）"""
    if not payload.new_password.strip():
        raise HTTPException(status_code=400, detail="密码不能为空")
    row = await db.get(SystemSetting, "api_key_override")
    if row:
        row.value = payload.new_password
        row.updated_at = datetime.utcnow()
    else:
        row = SystemSetting(key="api_key_override", value=payload.new_password)
        db.add(row)
    await db.commit()
    return {"success": True}


class ClaudeKeyPayload(BaseModel):
    api_key: str


@router.get("/settings/claude", dependencies=[Depends(verify_api_key)])
async def get_claude_settings(db: AsyncSession = Depends(get_db)):
    """Return Claude API key configuration status (never exposes the raw key)."""
    row = await db.get(SystemSetting, "claude_api_key")
    if not row or not row.value:
        return {"configured": False, "key_preview": ""}
    key = row.value
    preview = key[:8] + "****" + key[-4:] if len(key) > 12 else "****"
    return {"configured": True, "key_preview": preview}


@router.put("/settings/claude", dependencies=[Depends(verify_api_key)])
async def save_claude_settings(payload: ClaudeKeyPayload, db: AsyncSession = Depends(get_db)):
    """Save (upsert) the Claude API key into system_settings."""
    row = await db.get(SystemSetting, "claude_api_key")
    if row:
        row.value = payload.api_key
        row.updated_at = datetime.utcnow()
    else:
        row = SystemSetting(key="claude_api_key", value=payload.api_key)
        db.add(row)
    await db.commit()
    return {"success": True}


# ─── Webhook CRUD ────────────────────────────────────────────────────────────

class WebhookPayload(BaseModel):
    name: str
    url: str
    enabled: bool = True
    events: List[str] = []


class WebhookUpdatePayload(BaseModel):
    name: Optional[str] = None
    url: Optional[str] = None
    enabled: Optional[bool] = None
    events: Optional[List[str]] = None


@router.get("/webhooks", dependencies=[Depends(verify_api_key)])
async def list_webhooks(db: AsyncSession = Depends(get_db)):
    """List all webhook configurations."""
    result = await db.execute(select(WebhookConfig).order_by(WebhookConfig.id))
    configs = result.scalars().all()
    return [
        {
            "id": c.id,
            "name": c.name,
            "url": c.url,
            "enabled": c.enabled,
            "events": c.events,
            "created_at": c.created_at,
            "updated_at": c.updated_at,
        }
        for c in configs
    ]


@router.post("/webhooks", dependencies=[Depends(verify_api_key)], status_code=201)
async def create_webhook(payload: WebhookPayload, db: AsyncSession = Depends(get_db)):
    """Create a new webhook configuration."""
    cfg = WebhookConfig(
        name=payload.name,
        url=payload.url,
        enabled=payload.enabled,
        events=payload.events,
    )
    db.add(cfg)
    await db.commit()
    await db.refresh(cfg)
    return {"id": cfg.id, "name": cfg.name, "url": cfg.url, "enabled": cfg.enabled, "events": cfg.events}


@router.put("/webhooks/{webhook_id}", dependencies=[Depends(verify_api_key)])
async def update_webhook(
    webhook_id: int,
    payload: WebhookUpdatePayload,
    db: AsyncSession = Depends(get_db),
):
    """Update an existing webhook configuration."""
    cfg = await db.get(WebhookConfig, webhook_id)
    if not cfg:
        raise HTTPException(status_code=404, detail="Webhook not found")
    if payload.name is not None:
        cfg.name = payload.name
    if payload.url is not None:
        cfg.url = payload.url
    if payload.enabled is not None:
        cfg.enabled = payload.enabled
    if payload.events is not None:
        cfg.events = payload.events
    await db.commit()
    await db.refresh(cfg)
    return {"id": cfg.id, "name": cfg.name, "url": cfg.url, "enabled": cfg.enabled, "events": cfg.events}


@router.delete("/webhooks/{webhook_id}", dependencies=[Depends(verify_api_key)])
async def delete_webhook(webhook_id: int, db: AsyncSession = Depends(get_db)):
    """Delete a webhook configuration."""
    cfg = await db.get(WebhookConfig, webhook_id)
    if not cfg:
        raise HTTPException(status_code=404, detail="Webhook not found")
    await db.delete(cfg)
    await db.commit()
    return {"success": True}


@router.post("/webhooks/{webhook_id}/test", dependencies=[Depends(verify_api_key)])
async def test_webhook(webhook_id: int, db: AsyncSession = Depends(get_db)):
    """Send a test message to the webhook URL."""
    cfg = await db.get(WebhookConfig, webhook_id)
    if not cfg:
        raise HTTPException(status_code=404, detail="Webhook not found")
    ok = await send_test_webhook(cfg.url)
    if not ok:
        raise HTTPException(status_code=502, detail="Webhook endpoint returned an error")
    return {"success": True}
