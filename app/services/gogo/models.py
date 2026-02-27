"""Dataclasses for parsed gogo output."""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class GogoResult:
    ip: str
    port: int
    protocol: str = "tcp"
    host: Optional[str] = None
    title: Optional[str] = None
    middleware: Optional[str] = None
    frameworks: List[str] = field(default_factory=list)
    os: Optional[str] = None
    banner: Optional[str] = None
    status_code: Optional[int] = None
    service: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)
