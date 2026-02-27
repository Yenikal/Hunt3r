"""Outbound webhook notification service for Slack/Rocket.Chat compatible platforms."""
import asyncio
from typing import Any

import httpx
from sqlalchemy import select

from app.core.database import get_db_session
from app.core.logging import get_logger
from app.models.webhook import WebhookConfig

logger = get_logger(__name__)

EVENT_LABELS: dict[str, tuple[str, str]] = {
    "scan_completed": ("✅ 扫描完成", "#36a64f"),
    "scan_failed":    ("❌ 扫描失败", "#e74c3c"),
    "vuln_critical":  ("⚠️ 发现高危漏洞", "#e67e22"),
}


def _build_payload(event: str, data: dict[str, Any]) -> dict:
    """Build Slack/Rocket.Chat compatible payload."""
    title, color = EVENT_LABELS[event]
    fields = [
        {"title": k, "value": str(v), "short": True}
        for k, v in data.items()
    ]
    return {
        "text": f"{title}: {data.get('scan_name', '')}",
        "attachments": [
            {
                "color": color,
                "fields": fields,
                "footer": "hunt3r",
            }
        ],
    }


async def _post_webhook(url: str, payload: dict) -> None:
    """POST payload to a single webhook URL."""
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(url, json=payload)
            if resp.status_code >= 400:
                logger.warning("Webhook POST failed", url=url, status=resp.status_code)
    except Exception as exc:
        logger.warning("Webhook POST error", url=url, error=str(exc))


async def notify(event: str, data: dict[str, Any]) -> None:
    """Load enabled webhooks matching event, fire-and-forget POST."""
    if event not in EVENT_LABELS:
        return
    try:
        async with get_db_session() as session:
            result = await session.execute(
                select(WebhookConfig).where(WebhookConfig.enabled == True)
            )
            configs = result.scalars().all()

        payload = _build_payload(event, data)
        tasks = []
        for cfg in configs:
            if event in (cfg.events or []):
                tasks.append(_post_webhook(cfg.url, payload))

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
    except Exception as exc:
        logger.warning("notify() error", event=event, error=str(exc))


async def send_test_webhook(url: str) -> bool:
    """Send a test payload to the given URL; return True if HTTP < 400."""
    payload = {
        "text": "🔔 hunt3r Webhook 测试消息",
        "attachments": [
            {
                "color": "#0099ff",
                "fields": [{"title": "状态", "value": "连接正常", "short": True}],
                "footer": "hunt3r",
            }
        ],
    }
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(url, json=payload)
            return resp.status_code < 400
    except Exception as exc:
        logger.warning("Test webhook error", url=url, error=str(exc))
        return False
