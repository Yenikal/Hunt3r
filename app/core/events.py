"""Application lifespan events: startup and shutdown hooks."""
import asyncio
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI

from app.core.config import get_settings
from app.core.database import close_db, init_db
from app.core.logging import get_logger, setup_logging
from app.services.binary_manager import get_binary_manager
from app.workers.task_manager import get_task_manager

logger = get_logger(__name__)
settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """FastAPI lifespan context manager for startup/shutdown."""
    # === STARTUP ===
    setup_logging(settings.LOG_LEVEL)
    logger.info("Starting Hunt3r", version=settings.APP_VERSION)

    # Initialize database
    await init_db()
    logger.info("Database initialized")

    # Ensure binaries
    binary_manager = get_binary_manager()
    binary_status = await binary_manager.ensure_binaries()
    for name, ok in binary_status.items():
        if ok:
            logger.info(f"Binary ready: {name}")
        else:
            logger.warning(f"Binary not available: {name}")

    # Update nuclei templates (fire-and-forget background task to avoid blocking startup)
    if settings.AUTO_UPDATE_TEMPLATES_ON_STARTUP:
        async def _update_and_index():
            try:
                updated = await binary_manager.update_nuclei_templates()
                if updated:
                    logger.info("Nuclei templates updated, starting background reindex")
                    await _reindex_templates()
                else:
                    logger.warning("Nuclei template update failed (continuing)")
            except Exception as e:
                logger.warning("Template update/index error (non-fatal)", error=str(e))

        asyncio.create_task(_update_and_index(), name="nuclei-template-update")

    # Start task manager
    task_manager = get_task_manager()
    await task_manager.start()
    logger.info("Task manager started")

    yield

    # === SHUTDOWN ===
    logger.info("Shutting down Hunt3r")
    await task_manager.stop()
    await close_db()
    logger.info("Hunt3r shutdown complete")


async def _reindex_templates() -> None:
    """Index nuclei templates into the database."""
    from app.core.database import get_db_session
    from app.models import NucleiTemplate
    from sqlalchemy import select
    import yaml
    from pathlib import Path

    templates_dir = settings.TEMPLATES_DIR

    async with get_db_session() as session:
        count = 0
        for yaml_file in templates_dir.rglob("*.yaml"):
            try:
                with open(yaml_file, "r", encoding="utf-8", errors="replace") as f:
                    data = yaml.safe_load(f)

                if not isinstance(data, dict):
                    continue

                info = data.get("info", {}) or {}
                template_id = data.get("id", "")
                if not template_id:
                    continue

                source = "custom" if str(settings.CUSTOM_TEMPLATES_DIR) in str(yaml_file) else "community"

                # Check for existing
                result = await session.execute(
                    select(NucleiTemplate).where(NucleiTemplate.template_id == template_id)
                )
                existing = result.scalar_one_or_none()

                tags_raw = info.get("tags", [])
                if isinstance(tags_raw, str):
                    tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
                else:
                    tags = list(tags_raw) if tags_raw else []

                cve_ids = (info.get("classification", {}) or {}).get("cve-id", [])
                if isinstance(cve_ids, str):
                    cve_ids = [cve_ids]
                cve_id = cve_ids[0] if cve_ids else None

                if existing is None:
                    tmpl = NucleiTemplate(
                        template_id=template_id,
                        name=info.get("name", template_id),
                        severity=info.get("severity", "unknown").lower(),
                        tags=tags,
                        cve_id=cve_id,
                        description=info.get("description"),
                        file_path=str(yaml_file),
                        source=source,
                    )
                    session.add(tmpl)
                else:
                    existing.name = info.get("name", template_id)
                    existing.severity = info.get("severity", "unknown").lower()
                    existing.tags = tags
                    existing.cve_id = cve_id
                    existing.description = info.get("description")
                    existing.file_path = str(yaml_file)
                    existing.source = source

                count += 1
                if count % 500 == 0:
                    await session.commit()

            except Exception as e:
                logger.debug("Failed to index template", file=str(yaml_file), error=str(e))

        await session.commit()
        logger.info("Template indexing complete", indexed=count)
