"""NucleiTemplate Pydantic schemas."""
from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel


class TemplateResponse(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    template_id: str
    name: Optional[str]
    severity: Optional[str]
    tags: Optional[List[str]]
    cve_id: Optional[str]
    description: Optional[str]
    file_path: str
    source: str
    created_at: datetime


class TemplateList(BaseModel):
    items: List[TemplateResponse]
    total: int
