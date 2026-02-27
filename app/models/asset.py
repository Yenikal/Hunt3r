"""Asset, Port, and Service ORM models."""
from datetime import datetime
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base, TimestampMixin

if TYPE_CHECKING:
    from .project import Project
    from .scan import Scan
    from .vulnerability import Vulnerability


class Asset(Base, TimestampMixin):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("project_id", "ip", name="uq_asset_project_ip"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False, index=True)
    scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True, index=True)

    ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    os_guess: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    asset_type: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    is_alive: Mapped[bool] = mapped_column(default=True, nullable=False)

    first_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Relationships
    project: Mapped["Project"] = relationship("Project", back_populates="assets")
    scan: Mapped[Optional["Scan"]] = relationship("Scan", back_populates="assets")
    ports: Mapped[List["Port"]] = relationship("Port", back_populates="asset", cascade="all, delete-orphan")
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship("Vulnerability", back_populates="asset", lazy="select")


class Port(Base, TimestampMixin):
    __tablename__ = "ports"
    __table_args__ = (
        UniqueConstraint("asset_id", "port_number", "protocol", name="uq_port_asset_port_proto"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), nullable=False, index=True)
    scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True)

    port_number: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(8), nullable=False, default="tcp")
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    service_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    service_version: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    banner: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Relationships
    asset: Mapped["Asset"] = relationship("Asset", back_populates="ports")
    service: Mapped[Optional["Service"]] = relationship("Service", back_populates="port", uselist=False, cascade="all, delete-orphan")
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship("Vulnerability", back_populates="port", lazy="select")


class Service(Base, TimestampMixin):
    __tablename__ = "services"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    port_id: Mapped[int] = mapped_column(ForeignKey("ports.id"), nullable=False, unique=True)
    scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True)

    name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    version: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    cpe: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    category: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    http_title: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    http_status_code: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    raw_fingerprint: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    # Relationships
    port: Mapped["Port"] = relationship("Port", back_populates="service")
