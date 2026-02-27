"""Application configuration via pydantic-settings."""
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Optional

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    APP_NAME: str = "Hunt3r - Enterprise Attack Surface Risk Management"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"

    # API Security
    API_KEY: str = secrets.token_urlsafe(32)

    # Database
    DATABASE_URL: str = "sqlite+aiosqlite:////app/data/hunt3r.db"

    # Binary paths
    BINARIES_DIR: Path = Path("/app/binaries")
    GOGO_VERSION: str = "v0.0.0-nightly.20260122"
    NUCLEI_VERSION: str = "v3.3.5"
    AUTO_DOWNLOAD_BINARIES_ON_STARTUP: bool = True

    # Templates
    TEMPLATES_DIR: Path = Path("/app/templates")
    CUSTOM_TEMPLATES_DIR: Path = Path("/app/templates/custom")
    AUTO_UPDATE_TEMPLATES_ON_STARTUP: bool = True

    # Scan limits
    MAX_CONCURRENT_SCANS: int = 3
    GOGO_TIMEOUT_SECONDS: int = 7200
    NUCLEI_TIMEOUT_SECONDS: int = 14400

    # Output
    LOGS_DIR: Path = Path("/app/logs")
    DATA_DIR: Path = Path("/app/data")

    # Nuclei response truncation
    MAX_RESPONSE_SIZE_BYTES: int = 4096

    @field_validator("BINARIES_DIR", "TEMPLATES_DIR", "CUSTOM_TEMPLATES_DIR", "LOGS_DIR", "DATA_DIR", mode="before")
    @classmethod
    def ensure_path(cls, v: str) -> Path:
        p = Path(v)
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def gogo_binary(self) -> Path:
        return self.BINARIES_DIR / "gogo"

    @property
    def nuclei_binary(self) -> Path:
        return self.BINARIES_DIR / "nuclei"

    @property
    def gogo_download_url(self) -> str:
        import platform
        arch = platform.machine().lower()
        if arch in ("x86_64", "amd64"):
            arch = "amd64"
        elif arch in ("aarch64", "arm64"):
            arch = "arm64"
        # Release binary format: gogo_linux_amd64
        return (
            f"https://github.com/chainreactors/gogo/releases/download/"
            f"{self.GOGO_VERSION}/gogo_linux_{arch}"
        )

    @property
    def nuclei_download_url(self) -> str:
        import platform
        arch = platform.machine().lower()
        if arch in ("x86_64", "amd64"):
            arch = "amd64"
        elif arch in ("aarch64", "arm64"):
            arch = "arm64"
        return (
            f"https://github.com/projectdiscovery/nuclei/releases/download/"
            f"{self.NUCLEI_VERSION}/nuclei_{self.NUCLEI_VERSION[1:]}_linux_{arch}.zip"
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
