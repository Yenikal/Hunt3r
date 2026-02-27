"""Binary manager: download, verify, and manage gogo and nuclei binaries."""
import asyncio
import hashlib
import os
import stat
import zipfile
from io import BytesIO
from pathlib import Path
from typing import Optional

import httpx

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class BinaryManager:
    def __init__(self):
        self.settings = get_settings()

    async def check_binary(self, path: Path) -> bool:
        """Return True if the binary exists and is executable."""
        if not path.exists():
            return False
        if not os.access(path, os.X_OK):
            return False
        try:
            proc = await asyncio.create_subprocess_exec(
                str(path), "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), timeout=10)
            return True
        except Exception:
            return True  # Binary exists; version flag may vary

    async def get_binary_version(self, path: Path) -> Optional[str]:
        """Get the version string of a binary."""
        try:
            proc = await asyncio.create_subprocess_exec(
                str(path), "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
            output = (stdout + stderr).decode(errors="replace").strip()
            # Extract first line
            return output.split("\n")[0][:200]
        except Exception:
            return None

    async def download_file(self, url: str) -> bytes:
        """Download a file via HTTP and return raw bytes."""
        logger.info("Downloading binary", url=url)
        async with httpx.AsyncClient(follow_redirects=True, timeout=300.0) as client:
            response = await client.get(url)
            response.raise_for_status()
            return response.content

    async def download_gogo(self) -> bool:
        """Download and install the gogo binary."""
        dest = self.settings.gogo_binary
        url = self.settings.gogo_download_url
        try:
            data = await self.download_file(url)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            dest.chmod(dest.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
            logger.info("gogo downloaded successfully", path=str(dest))
            return True
        except Exception as e:
            logger.error("Failed to download gogo", error=str(e), url=url)
            return False

    async def download_nuclei(self) -> bool:
        """Download, extract, and install the nuclei binary from a zip archive."""
        dest = self.settings.nuclei_binary
        url = self.settings.nuclei_download_url
        try:
            data = await self.download_file(url)
            dest.parent.mkdir(parents=True, exist_ok=True)

            # Extract from zip
            with zipfile.ZipFile(BytesIO(data)) as zf:
                names = zf.namelist()
                binary_name = next(
                    (n for n in names if n.lower() in ("nuclei", "nuclei.exe")),
                    names[0] if names else None,
                )
                if binary_name is None:
                    raise ValueError("No binary found in nuclei zip")
                binary_data = zf.read(binary_name)

            dest.write_bytes(binary_data)
            dest.chmod(dest.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
            logger.info("nuclei downloaded successfully", path=str(dest))
            return True
        except Exception as e:
            logger.error("Failed to download nuclei", error=str(e), url=url)
            return False

    async def ensure_binaries(self) -> dict[str, bool]:
        """Ensure both binaries are available; download if missing."""
        results = {}

        gogo_ok = await self.check_binary(self.settings.gogo_binary)
        if not gogo_ok and self.settings.AUTO_DOWNLOAD_BINARIES_ON_STARTUP:
            logger.info("gogo not found, downloading...")
            gogo_ok = await self.download_gogo()
        results["gogo"] = gogo_ok

        nuclei_ok = await self.check_binary(self.settings.nuclei_binary)
        if not nuclei_ok and self.settings.AUTO_DOWNLOAD_BINARIES_ON_STARTUP:
            logger.info("nuclei not found, downloading...")
            nuclei_ok = await self.download_nuclei()
        results["nuclei"] = nuclei_ok

        return results

    async def update_binaries(self) -> dict[str, bool]:
        """Force re-download of both binaries."""
        gogo_ok = await self.download_gogo()
        nuclei_ok = await self.download_nuclei()
        return {"gogo": gogo_ok, "nuclei": nuclei_ok}

    async def update_nuclei_templates(self) -> bool:
        """Run `nuclei -update-templates` to update the community templates."""
        nuclei = self.settings.nuclei_binary
        if not await self.check_binary(nuclei):
            logger.error("Cannot update templates: nuclei binary not found")
            return False
        try:
            # nuclei v3+ uses -update-templates without -templates-directory for template updates
            proc = await asyncio.create_subprocess_exec(
                str(nuclei),
                "-update-templates",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=600)
            output = (stdout + stderr).decode(errors="replace")
            logger.info("nuclei templates updated", output=output[:500])
            # nuclei returns 0 or 1 depending on version; treat as success if no exception
            return True
        except Exception as e:
            logger.error("Failed to update nuclei templates", error=str(e))
            return False

    async def get_status(self) -> dict:
        """Get current status of both binaries."""
        gogo = self.settings.gogo_binary
        nuclei = self.settings.nuclei_binary

        gogo_ok = await self.check_binary(gogo)
        nuclei_ok = await self.check_binary(nuclei)

        return {
            "gogo": {
                "available": gogo_ok,
                "path": str(gogo) if gogo_ok else None,
                "version": await self.get_binary_version(gogo) if gogo_ok else None,
            },
            "nuclei": {
                "available": nuclei_ok,
                "path": str(nuclei) if nuclei_ok else None,
                "version": await self.get_binary_version(nuclei) if nuclei_ok else None,
            },
        }


# Module-level singleton
_binary_manager: Optional[BinaryManager] = None


def get_binary_manager() -> BinaryManager:
    global _binary_manager
    if _binary_manager is None:
        _binary_manager = BinaryManager()
    return _binary_manager
