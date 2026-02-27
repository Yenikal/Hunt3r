"""System health and metrics schemas."""
from typing import Dict, Optional

from pydantic import BaseModel


class BinaryStatus(BaseModel):
    name: str
    available: bool
    path: Optional[str]
    version: Optional[str]


class HealthResponse(BaseModel):
    status: str  # healthy | degraded
    version: str
    binaries: Dict[str, BinaryStatus]
    database: str  # connected | error


class MetricsResponse(BaseModel):
    projects: int
    scans_total: int
    scans_running: int
    scans_pending: int
    assets_total: int
    vulnerabilities_total: int
    vulnerabilities_open: int
    vulnerabilities_by_severity: Dict[str, int]
    templates_indexed: int
