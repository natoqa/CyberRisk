from datetime import date, datetime
from decimal import Decimal
from uuid import UUID

from sqlalchemy import (Boolean, CheckConstraint, Date, DateTime, ForeignKey, Index, Numeric,
                        String, Text, UniqueConstraint, text)
from sqlalchemy.orm import Mapped, mapped_column

from ..core.db import Entity, json_data


class Asset(Entity):
    __tablename__ = "assets"
    __table_args__ = (CheckConstraint("criticality BETWEEN 1 AND 5", name="asset_criticality_range"),)
    identifier: Mapped[str] = mapped_column(String(80), unique=True)
    name: Mapped[str] = mapped_column(String(160), index=True)
    kind: Mapped[str] = mapped_column(String(60))
    operating_system: Mapped[str] = mapped_column(String(160), default="")
    owner: Mapped[str] = mapped_column(String(120), default="")
    department: Mapped[str] = mapped_column(String(120), default="")
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE")
    description: Mapped[str] = mapped_column(Text, default="")
    criticality: Mapped[int]
    archived: Mapped[bool] = mapped_column(Boolean, default=False)


class AssetSoftware(Entity):
    __tablename__ = "asset_software"
    __table_args__ = (UniqueConstraint("asset_id", "product", "version"),)
    asset_id: Mapped[UUID] = mapped_column(ForeignKey("assets.id"), index=True)
    product: Mapped[str] = mapped_column(String(200))
    version: Mapped[str] = mapped_column(String(100), default="")


class Vulnerability(Entity):
    __tablename__ = "vulnerabilities"
    cve_id: Mapped[str] = mapped_column(String(24), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    products: Mapped[list] = mapped_column(json_data, default=list)
    references: Mapped[list] = mapped_column(json_data, default=list)
    synthetic: Mapped[bool] = mapped_column(Boolean, default=False)


class AssetVulnerability(Entity):
    __tablename__ = "asset_vulnerabilities"
    __table_args__ = (UniqueConstraint("asset_id", "vulnerability_id"),)
    asset_id: Mapped[UUID] = mapped_column(ForeignKey("assets.id"), index=True)
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"), index=True)
    evidence: Mapped[str] = mapped_column(Text)
    analyst_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"))


class Source(Entity):
    __tablename__ = "data_sources"
    name: Mapped[str] = mapped_column(String(20), unique=True)
    label: Mapped[str] = mapped_column(String(160))
    last_success: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cursor: Mapped[str | None] = mapped_column(String(120))
    synchronized_mode: Mapped[str | None] = mapped_column(String(16))


class SyncRun(Entity):
    __tablename__ = "synchronization_runs"
    source_id: Mapped[UUID] = mapped_column(ForeignKey("data_sources.id"), index=True)
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    status: Mapped[str] = mapped_column(String(20))
    mode: Mapped[str] = mapped_column(String(16))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    count: Mapped[int] = mapped_column(default=0)
    error: Mapped[str | None] = mapped_column(String(160))


class SourceCache(Entity):
    __tablename__ = "source_cache"
    key: Mapped[str] = mapped_column(String(255), unique=True)
    data: Mapped[dict] = mapped_column(json_data)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Signal(Entity):
    __tablename__ = "vulnerability_signals"
    __table_args__ = (
        Index("ix_signal_lookup", "vulnerability_id", "kind", "created_at"),
        CheckConstraint("kind IN ('CVSS', 'EPSS', 'KEV')", name="signal_kind"),
        CheckConstraint(
            "(kind = 'KEV' AND value IN (0, 1)) OR (kind = 'EPSS' AND value BETWEEN 0 AND 1) "
            "OR (kind = 'CVSS' AND value BETWEEN 0 AND 10)", name="signal_range"),
    )
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"))
    sync_id: Mapped[UUID | None] = mapped_column(ForeignKey("synchronization_runs.id"))
    kind: Mapped[str] = mapped_column(String(8))
    source: Mapped[str] = mapped_column(String(32))
    value: Mapped[Decimal] = mapped_column(Numeric(22, 18))
    observed_at: Mapped[date | None] = mapped_column(Date)
    metadata_json: Mapped[dict] = mapped_column(json_data, default=dict)


class AlertRow(Entity):
    __tablename__ = "alerts"
    __table_args__ = (UniqueConstraint("association_id", "policy_version_id", "kind"),)
    association_id: Mapped[UUID] = mapped_column(ForeignKey("asset_vulnerabilities.id"), index=True)
    policy_version_id: Mapped[UUID] = mapped_column(ForeignKey("policy_versions.id"))
    assessment_id: Mapped[UUID] = mapped_column(ForeignKey("risk_assessments.id"), unique=True)
    kind: Mapped[str] = mapped_column(String(16))
    reasons: Mapped[list] = mapped_column(json_data, default=list)
    status: Mapped[str] = mapped_column(String(22), default="PENDING", index=True)


class Ticket(Entity):
    __tablename__ = "remediation_tickets"
    __table_args__ = (
        Index("uq_ticket_association_open", "association_id", unique=True,
              postgresql_where=text("status <> 'RESOLVED'"),
              sqlite_where=text("status <> 'RESOLVED'")),
    )
    alert_id: Mapped[UUID | None] = mapped_column(ForeignKey("alerts.id"), unique=True)
    association_id: Mapped[UUID] = mapped_column(ForeignKey("asset_vulnerabilities.id"), index=True)
    title: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text, default="")
    assignee: Mapped[str] = mapped_column(String(120), default="")
    priority: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(22), default="PENDING", index=True)
    due_date: Mapped[date | None] = mapped_column(Date)
    evidence: Mapped[str] = mapped_column(Text, default="")


class TicketComment(Entity):
    __tablename__ = "ticket_comments"
    ticket_id: Mapped[UUID] = mapped_column(ForeignKey("remediation_tickets.id"), index=True)
    author_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    body: Mapped[str] = mapped_column(Text)


class TicketHistory(Entity):
    __tablename__ = "ticket_history"
    ticket_id: Mapped[UUID] = mapped_column(ForeignKey("remediation_tickets.id"), index=True)
    author_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    changes: Mapped[dict] = mapped_column(json_data)
