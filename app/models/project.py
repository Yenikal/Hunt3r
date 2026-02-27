"""Project ORM model."""
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import JSON, Boolean, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base, TimestampMixin

if TYPE_CHECKING:
    from .scan import Scan
    from .asset import Asset
    from .vulnerability import Vulnerability


class Project(Base, TimestampMixin):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    scope_cidrs: Mapped[Optional[list]] = mapped_column(JSON, nullable=True, default=list)
    scope_domains: Mapped[Optional[list]] = mapped_column(JSON, nullable=True, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Relationships
    scans: Mapped[List["Scan"]] = relationship("Scan", back_populates="project", lazy="select")
    assets: Mapped[List["Asset"]] = relationship("Asset", back_populates="project", lazy="select")
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship("Vulnerability", back_populates="project", lazy="select")
