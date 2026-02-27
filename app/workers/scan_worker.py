"""Scan worker coroutine: executes a single scan via the orchestrator."""
import asyncio

from app.core.logging import get_logger
from app.services.scan_orchestrator import ScanOrchestrator

logger = get_logger(__name__)


async def run_scan(scan_id: int, cancel_event: asyncio.Event) -> None:
    """Entry point for executing a scan in the task manager."""
    logger.info("Scan worker starting", scan_id=scan_id)
    try:
        orchestrator = ScanOrchestrator(scan_id=scan_id, cancel_event=cancel_event)
        await orchestrator.run()
        logger.info("Scan worker finished", scan_id=scan_id)
    except asyncio.CancelledError:
        logger.info("Scan worker cancelled", scan_id=scan_id)
        raise
    except Exception as e:
        logger.exception("Scan worker error", scan_id=scan_id, error=str(e))
        raise
