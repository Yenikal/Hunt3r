"""Asset Pydantic schemas."""
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel


class ServiceResponse(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    name: Optional[str]
    version: Optional[str]
    cpe: Optional[str]
    category: Optional[str]
    http_title: Optional[str]
    http_status_code: Optional[int]


class PortResponse(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    port_number: int
    protocol: str
    state: str
    service_name: Optional[str]
    service_version: Optional[str]
    banner: Optional[str]
    service: Optional[ServiceResponse] = None


class AssetResponse(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    project_id: int
    scan_id: Optional[int]
    ip: str
    hostname: Optional[str]
    os_guess: Optional[str]
    asset_type: Optional[str]
    is_alive: bool
    first_seen_at: Optional[datetime]
    last_seen_at: Optional[datetime]
    created_at: datetime


class AssetDetail(AssetResponse):
    ports: List[PortResponse] = []
    vuln_count: int = 0
    vuln_severities: Dict[str, int] = {}


class AssetList(BaseModel):
    items: List[AssetResponse]
    total: int
