"""SQLAlchemy ORM models for BONEL persistence.

Tables:
- ``scans``    : one row per BONEL scan
- ``hosts``    : discovered hosts, linked to a scan
- ``services`` : port/service observations, linked to a host
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    target: Mapped[str] = mapped_column(String(255), index=True)
    profile: Mapped[str] = mapped_column(String(32))
    ports: Mapped[str | None] = mapped_column(String(255), nullable=True)
    started_at: Mapped[str] = mapped_column(String(64))
    finished_at: Mapped[str] = mapped_column(String(64))

    hosts_up: Mapped[int] = mapped_column(default=0)
    hosts_down: Mapped[int] = mapped_column(default=0)
    hosts_total: Mapped[int] = mapped_column(default=0)
    open_services: Mapped[int] = mapped_column(default=0)
    ai_status: Mapped[str | None] = mapped_column(String(32), nullable=True)

    json_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    xml_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    report_path: Mapped[str | None] = mapped_column(String(512), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    hosts: Mapped[list["Host"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        order_by="Host.id",
    )


class Host(Base):
    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mac: Mapped[str | None] = mapped_column(String(32), nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="unknown")
    os_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    os_accuracy: Mapped[str | None] = mapped_column(String(16), nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="hosts")
    services: Mapped[list["Service"]] = relationship(
        back_populates="host",
        cascade="all, delete-orphan",
        order_by="Service.port",
    )


class Service(Base):
    __tablename__ = "services"

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), index=True
    )
    port: Mapped[int]
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    state: Mapped[str] = mapped_column(String(32), default="unknown")
    reason: Mapped[str | None] = mapped_column(String(64), nullable=True)

    name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    product: Mapped[str | None] = mapped_column(String(255), nullable=True)
    version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    extrainfo: Mapped[str | None] = mapped_column(String(255), nullable=True)
    cpes: Mapped[str | None] = mapped_column(Text, nullable=True)

    host: Mapped[Host] = relationship(back_populates="services")
