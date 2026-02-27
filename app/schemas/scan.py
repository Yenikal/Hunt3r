"""Scan Pydantic schemas."""
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, field_validator

from app.models.scan import ScanType, ScanStatus


class ScanCreate(BaseModel):
    project_id: int
    scan_type: ScanType = ScanType.FULL
    targets: List[str]
    gogo_flags_override: Optional[Dict[str, Any]] = None
    nuclei_tags: Optional[List[str]] = None
    nuclei_severity: Optional[List[str]] = None

    @field_validator("targets")
    @classmethod
    def validate_targets(cls, v: List[str]) -> List[str]:
        import ipaddress
        validated = []
        for target in v:
            target = target.strip()
            if not target:
                continue
            # Accept HTTP/HTTPS URLs (for web_crawl type)
            if target.startswith("http://") or target.startswith("https://"):
                validated.append(target)
                continue
            try:
                ipaddress.ip_network(target, strict=False)
                validated.append(target)
                continue
            except ValueError:
                pass
            # Accept hostname/domain or ip:port too
            validated.append(target)
        if not validated:
            raise ValueError("At least one valid target is required")
        return validated

    @field_validator("nuclei_severity")
    @classmethod
    def validate_severity(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        if v is None:
            return v
        allowed = {"info", "low", "medium", "high", "critical"}
        for s in v:
            if s.lower() not in allowed:
                raise ValueError(f"Invalid severity '{s}'. Allowed: {allowed}")
        return [s.lower() for s in v]


class ScanResponse(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    project_id: int
    task_id: Optional[str]
    scan_type: str
    status: str
    targets_input: List[str]
    gogo_flags_override: Optional[Dict[str, Any]]
    nuclei_tags: Optional[List[str]]
    nuclei_severity: Optional[List[str]]
    assets_discovered: int
    vulns_found: int
    error_message: Optional[str]
    started_at: Optional[datetime]
    discovery_completed_at: Optional[datetime]
    vuln_scan_started_at: Optional[datetime]
    completed_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime

    # Computed
    duration_seconds: Optional[float] = None
    discovery_duration_seconds: Optional[float] = None


class ScanListItem(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    project_id: int
    task_id: Optional[str]
    scan_type: str
    status: str
    assets_discovered: int
    vulns_found: int
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    created_at: datetime


class ScanStatusResponse(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    status: str
    assets_discovered: int
    vulns_found: int
    error_message: Optional[str]
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
