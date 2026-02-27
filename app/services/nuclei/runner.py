"""Run nuclei as an async subprocess."""
import asyncio
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class NucleiRunner:
    def __init__(self):
        self.settings = get_settings()

    def _build_args(
        self,
        targets_file: Path,
        output_file: Path,
        tags: Optional[List[str]] = None,
        severity: Optional[List[str]] = None,
        templates_path: Optional[Path] = None,
    ) -> List[str]:
        args = [
            str(self.settings.nuclei_binary),
            "-list", str(targets_file),
            "-jsonl",
            "-output", str(output_file),
            "-no-interactsh",
            "-no-color",
            "-retries", "1",
        ]

        if tags:
            args.extend(["-tags", ",".join(tags)])
        if severity:
            args.extend(["-severity", ",".join(severity)])

        # Templates: nuclei v3 uses -t for template dirs/files.
        # IMPORTANT: passing -t REPLACES nuclei's default templates, so we must always
        # include the community templates dir when adding custom templates.
        custom_dir = self.settings.CUSTOM_TEMPLATES_DIR
        has_custom = custom_dir.exists() and bool(list(custom_dir.glob("*.yaml")))

        if templates_path and templates_path.exists():
            # Explicit override: use only the specified path
            args.extend(["-t", str(templates_path)])
        elif has_custom:
            # Custom templates: must also include community templates so they aren't excluded
            community = self.settings.TEMPLATES_DIR
            if community.exists():
                args.extend(["-t", str(community)])
            args.extend(["-t", str(custom_dir)])
        # else: no -t flag → nuclei uses its built-in default (~/nuclei-templates/)

        return args

    async def run(
        self,
        targets: List[str],
        output_file: Path,
        log_file: Path,
        cancel_event: asyncio.Event,
        tags: Optional[List[str]] = None,
        severity: Optional[List[str]] = None,
        templates_path: Optional[Path] = None,
        timeout: Optional[int] = None,
    ) -> bool:
        """Run nuclei against a list of targets. Returns True on success."""
        effective_timeout = timeout or self.settings.NUCLEI_TIMEOUT_SECONDS
        output_file.parent.mkdir(parents=True, exist_ok=True)
        log_file.parent.mkdir(parents=True, exist_ok=True)

        # Write targets to temp file
        targets_file = output_file.parent / f"{output_file.stem}_targets.txt"
        targets_file.write_text("\n".join(targets))

        args = self._build_args(targets_file, output_file, tags, severity, templates_path)
        logger.info("Starting nuclei", targets_count=len(targets), args=args[:8])

        proc: Optional[asyncio.subprocess.Process] = None
        try:
            with open(log_file, "ab") as log_fh:
                proc = await asyncio.create_subprocess_exec(
                    *args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=log_fh,
                )

            async def _wait():
                stdout, _ = await proc.communicate()
                return stdout

            cancel_task = asyncio.create_task(cancel_event.wait())
            run_task = asyncio.create_task(_wait())

            done, pending = await asyncio.wait(
                [cancel_task, run_task],
                timeout=effective_timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )

            for t in pending:
                t.cancel()

            if cancel_event.is_set():
                logger.info("nuclei scan cancelled")
                await _terminate_proc(proc)
                return False

            if not done:
                logger.warning("nuclei scan timed out", timeout=effective_timeout)
                await _terminate_proc(proc)
                return False

            rc = proc.returncode
            logger.info("nuclei finished", returncode=rc)
            # rc=0: success with results, rc=2: no results found (not an error)
            return rc in (0, 2) or rc is None

        except Exception as e:
            logger.error("nuclei runner error", error=str(e))
            if proc and proc.returncode is None:
                await _terminate_proc(proc)
            return False
        finally:
            # Clean up targets file
            try:
                targets_file.unlink(missing_ok=True)
            except Exception:
                pass


async def _terminate_proc(proc: asyncio.subprocess.Process) -> None:
    try:
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=5)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
    except ProcessLookupError:
        pass
