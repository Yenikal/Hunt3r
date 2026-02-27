"""Scan ORM model."""
from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base, TimestampMixin

if TYPE_CHECKING:
    from .project import Project
    from .asset import Asset
    from .vulnerability import Vulnerability


class ScanType(str, Enum):
    DISCOVERY = "discovery"
    VULN_SCAN = "vuln_scan"
    FULL = "full"
    WEB_CRAWL = "web_crawl"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    DISCOVERY_COMPLETE = "discovery_complete"
    VULN_SCANNING = "vuln_scanning"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Scan(Base, TimestampMixin):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False, index=True)
    task_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, unique=True)
    scan_type: Mapped[str] = mapped_column(String(32), nullable=False, default=ScanType.FULL)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default=ScanStatus.PENDING)

    # Inputs
    targets_input: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    gogo_flags_override: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    nuclei_tags: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    nuclei_severity: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)

    # Output paths
    gogo_output_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    nuclei_output_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    log_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    # Statistics
    assets_discovered: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    vulns_found: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # Error
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Timestamps
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    discovery_completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    vuln_scan_started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Relationships
    project: Mapped["Project"] = relationship("Project", back_populates="scans")
    assets: Mapped[List["Asset"]] = relationship("Asset", back_populates="scan", lazy="select")
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship("Vulnerability", back_populates="scan", lazy="select")
