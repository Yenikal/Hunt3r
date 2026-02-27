"""WebFinding Pydantic schemas."""
from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel


class WebFindingListItem(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    scan_id: int
    project_id: int
    asset_id: Optional[int]
    finding_type: str
    severity: str
    status: str
    url: str
    page_url: Optional[str]
    file_type: Optional[str]
    file_name: Optional[str]
    pii_types: Optional[List[str]]
    created_at: datetime


class WebFindingResponse(WebFindingListItem):
    pii_samples: Optional[Dict[str, List[str]]]
    updated_at: datetime


class WebFindingListResponse(BaseModel):
    items: List[WebFindingListItem]
    total: int


class WebFindingSummary(BaseModel):
    total: int
    file_count: int
    pii_count: int
    by_severity: Dict[str, int]
    by_file_type: Dict[str, int]   # only for file_exposure findings
    by_pii_type: Dict[str, int]    # only for pii_leak findings


class WebFindingStatusUpdate(BaseModel):
    status: str
