"""Project Pydantic schemas."""
from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, field_validator


class ProjectCreate(BaseModel):
    name: str
    description: Optional[str] = None
    scope_cidrs: List[str] = []
    scope_domains: List[str] = []

    @field_validator("scope_cidrs")
    @classmethod
    def validate_cidrs(cls, v: List[str]) -> List[str]:
        import ipaddress
        for cidr in v:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as e:
                raise ValueError(f"Invalid CIDR '{cidr}': {e}") from e
        return v


class ProjectUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    scope_cidrs: Optional[List[str]] = None
    scope_domains: Optional[List[str]] = None
    is_active: Optional[bool] = None

    @field_validator("scope_cidrs")
    @classmethod
    def validate_cidrs(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        if v is None:
            return v
        import ipaddress
        for cidr in v:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as e:
                raise ValueError(f"Invalid CIDR '{cidr}': {e}") from e
        return v


class ProjectResponse(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    name: str
    description: Optional[str]
    scope_cidrs: Optional[List[str]]
    scope_domains: Optional[List[str]]
    is_active: bool
    created_at: datetime
    updated_at: datetime


class ProjectList(BaseModel):
    items: List[ProjectResponse]
    total: int
