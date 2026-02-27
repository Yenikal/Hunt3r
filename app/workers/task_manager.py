"""In-process asyncio task manager for scan queuing and execution."""
import asyncio
from typing import Dict, Optional

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)
settings = get_settings()


class TaskManager:
    """
    Manages scan tasks using an asyncio Queue and Semaphore.
    Single-process only; not safe for multi-worker deployments.
    """

    def __init__(self):
        self._queue: asyncio.Queue[int] = asyncio.Queue()
        self._semaphore: Optional[asyncio.Semaphore] = None
        self._cancel_events: Dict[int, asyncio.Event] = {}
        self._running_tasks: Dict[int, asyncio.Task] = {}
        self._dispatcher_task: Optional[asyncio.Task] = None
        self._shutdown_event: asyncio.Event = asyncio.Event()

    async def start(self) -> None:
        """Start the dispatcher and recover from crash."""
        self._semaphore = asyncio.Semaphore(settings.MAX_CONCURRENT_SCANS)
        await self._recover_on_startup()
        self._dispatcher_task = asyncio.create_task(
            self._dispatcher(), name="scan-dispatcher"
        )
        logger.info("TaskManager started", max_concurrent=settings.MAX_CONCURRENT_SCANS)

    async def stop(self) -> None:
        """Gracefully shut down: cancel running scans, wait 30s."""
        logger.info("TaskManager stopping...")
        self._shutdown_event.set()

        # Signal all running scans to cancel
        for scan_id, event in list(self._cancel_events.items()):
            event.set()
            logger.info("Cancelling scan on shutdown", scan_id=scan_id)

        # Wait up to 30s for running tasks
        if self._running_tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*self._running_tasks.values(), return_exceptions=True),
                    timeout=30.0,
                )
            except asyncio.TimeoutError:
                logger.warning("Timeout waiting for scans to stop; forcing cancellation")
                for task in self._running_tasks.values():
                    task.cancel()

        if self._dispatcher_task:
            self._dispatcher_task.cancel()
            try:
                await self._dispatcher_task
            except asyncio.CancelledError:
                pass

        logger.info("TaskManager stopped")

    async def enqueue_scan(self, scan_id: int) -> None:
        """Add a scan to the queue."""
        cancel_event = asyncio.Event()
        self._cancel_events[scan_id] = cancel_event
        await self._queue.put(scan_id)
        logger.info("Scan enqueued", scan_id=scan_id, queue_size=self._queue.qsize())

    def cancel_scan(self, scan_id: int) -> bool:
        """Signal a scan to cancel. Returns True if the scan was known."""
        event = self._cancel_events.get(scan_id)
        if event:
            event.set()
            logger.info("Cancel requested", scan_id=scan_id)
            return True
        return False

    def get_cancel_event(self, scan_id: int) -> Optional[asyncio.Event]:
        return self._cancel_events.get(scan_id)

    def is_running(self, scan_id: int) -> bool:
        return scan_id in self._running_tasks

    def queue_size(self) -> int:
        return self._queue.qsize()

    async def _dispatcher(self) -> None:
        """Continuously pull scan IDs from the queue and execute them."""
        while not self._shutdown_event.is_set():
            try:
                scan_id = await asyncio.wait_for(self._queue.get(), timeout=1.0)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break

            cancel_event = self._cancel_events.get(scan_id, asyncio.Event())

            async def _run_with_semaphore(sid: int, ce: asyncio.Event) -> None:
                assert self._semaphore is not None
                async with self._semaphore:
                    from app.workers.scan_worker import run_scan
                    try:
                        await run_scan(sid, ce)
                    except Exception:
                        logger.exception("Unhandled error in scan worker", scan_id=sid)
                    finally:
                        self._running_tasks.pop(sid, None)
                        self._cancel_events.pop(sid, None)

            task = asyncio.create_task(
                _run_with_semaphore(scan_id, cancel_event),
                name=f"scan-{scan_id}",
            )
            self._running_tasks[scan_id] = task
            self._queue.task_done()

    async def _recover_on_startup(self) -> None:
        """Mark running scans as failed and re-enqueue pending scans."""
        from sqlalchemy import select, update
        from app.core.database import get_db_session
        from app.models import Scan, ScanStatus
        from datetime import datetime, timezone

        async with get_db_session() as session:
            # Mark running scans as failed
            await session.execute(
                update(Scan)
                .where(Scan.status.in_([ScanStatus.RUNNING, ScanStatus.VULN_SCANNING]))
                .values(
                    status=ScanStatus.FAILED,
                    error_message="Server restarted while scan was running",
                    completed_at=datetime.now(timezone.utc),
                )
            )
            await session.commit()

            # Re-enqueue pending scans
            result = await session.execute(
                select(Scan).where(Scan.status == ScanStatus.PENDING)
            )
            pending = result.scalars().all()
            for scan in pending:
                await self._queue.put(scan.id)
                self._cancel_events[scan.id] = asyncio.Event()
                logger.info("Re-enqueued pending scan", scan_id=scan.id)


# Module-level singleton
_task_manager: Optional[TaskManager] = None


def get_task_manager() -> TaskManager:
    global _task_manager
    if _task_manager is None:
        _task_manager = TaskManager()
    return _task_manager
