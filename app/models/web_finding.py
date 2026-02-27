"""WebFinding ORM model — results from web crawler."""
from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base, TimestampMixin

if TYPE_CHECKING:
    from .project import Project
    from .scan import Scan
    from .asset import Asset


class WebFindingType(str, Enum):
    FILE_EXPOSURE = "file_exposure"   # linked resource (pdf/doc/zip/sql/…)
    PII_LEAK = "pii_leak"             # personal info detected in page text


class WebFindingStatus(str, Enum):
    OPEN = "open"
    REVIEWED = "reviewed"
    FALSE_POSITIVE = "false_positive"


# Severity rules (applied in crawler):
#   critical/high  — sensitive config/key/sql/bak/env  OR  ID-card/bank-card PII
#   medium         — office docs / archives  OR  phone/email PII
#   low            — generic documents (txt/csv/xml…)
#   info           — links only, no sensitive extension

class WebFinding(Base, TimestampMixin):
    __tablename__ = "web_findings"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )

    finding_type: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default=WebFindingStatus.OPEN)

    # The primary URL (file URL for file_exposure; page URL for pii_leak)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    # Page where the file link was discovered (file_exposure only)
    page_url: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)

    # file_exposure fields
    file_type: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)   # pdf, doc, sql, …
    file_name: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)  # basename

    # pii_leak fields
    # e.g. ["phone", "email", "id_card"]
    pii_types: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    # e.g. {"phone": ["138****1234", "159****5678"], "email": ["t***@e.com"]}
    pii_samples: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    # Relationships
    project: Mapped["Project"] = relationship("Project", lazy="select")
    scan: Mapped["Scan"] = relationship("Scan", lazy="select")
    asset: Mapped[Optional["Asset"]] = relationship("Asset", lazy="select")
