from datetime import datetime
from uuid import UUID

from sqlalchemy import (CheckConstraint, DateTime, ForeignKey, Index, Integer, String,
                        Text, UniqueConstraint, text)
from sqlalchemy.orm import Mapped, mapped_column

from ..core.db import Entity, json_data


class RiskPolicy(Entity):
    __tablename__ = "risk_policies"
    name: Mapped[str] = mapped_column(String(120), unique=True)
    created_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"))


class PolicyVersion(Entity):
    __tablename__ = "policy_versions"
    __table_args__ = (
        UniqueConstraint("policy_id", "number"),
        CheckConstraint("state IN ('DRAFT','IN_REVIEW','APPROVED','ACTIVE','ARCHIVED')",
                        name="policy_state"),
        Index("uq_only_one_active_policy", "state", unique=True,
              postgresql_where=text("state = 'ACTIVE'"), sqlite_where=text("state = 'ACTIVE'")),
    )
    policy_id: Mapped[UUID] = mapped_column(ForeignKey("risk_policies.id"), index=True)
    number: Mapped[int]
    state: Mapped[str] = mapped_column(String(16), default="DRAFT")
    config: Mapped[dict] = mapped_column(json_data)
    created_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"))
    approved_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"))
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Assessment(Entity):
    __tablename__ = "risk_assessments"
    association_id: Mapped[UUID] = mapped_column(ForeignKey("asset_vulnerabilities.id"), index=True)
    policy_version_id: Mapped[UUID] = mapped_column(ForeignKey("policy_versions.id"), index=True)
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    inputs: Mapped[dict] = mapped_column(json_data)
    result: Mapped[dict] = mapped_column(json_data)
    priority: Mapped[str | None] = mapped_column(String(16), index=True)
    alert: Mapped[str] = mapped_column(String(18))


class PolicyAudit(Entity):
    __tablename__ = "policy_audit_results"
    policy_version_id: Mapped[UUID] = mapped_column(ForeignKey("policy_versions.id"), index=True)
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    result: Mapped[dict] = mapped_column(json_data)


class Counterexample(Entity):
    __tablename__ = "policy_counterexamples"
    audit_id: Mapped[UUID] = mapped_column(ForeignKey("policy_audit_results.id"), index=True)
    witness: Mapped[dict] = mapped_column(json_data)


class RobustRun(Entity):
    __tablename__ = "robust_synthesis_runs"
    policy_version_id: Mapped[UUID | None] = mapped_column(ForeignKey("policy_versions.id"))
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"), index=True)
    parameters: Mapped[dict] = mapped_column(json_data)
    result: Mapped[dict] = mapped_column(json_data)


class Experiment(Entity):
    __tablename__ = "experiments"
    slug: Mapped[str] = mapped_column(String(40), unique=True)


class ExperimentRun(Entity):
    __tablename__ = "experiment_runs"
    experiment_id: Mapped[UUID] = mapped_column(ForeignKey("experiments.id"), index=True)
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"), index=True)
    result: Mapped[dict | list] = mapped_column(json_data)
    duration_ms: Mapped[int]
    engine_version: Mapped[str] = mapped_column(String(32))


class Dataset(Entity):
    __tablename__ = "datasets"
    slug: Mapped[str] = mapped_column(String(80), unique=True)
    provenance: Mapped[str] = mapped_column(String(120))


class DatasetVersion(Entity):
    __tablename__ = "dataset_versions"
    __table_args__ = (UniqueConstraint("dataset_id", "version"),)
    dataset_id: Mapped[UUID] = mapped_column(ForeignKey("datasets.id"), index=True)
    version: Mapped[str] = mapped_column(String(36))
    manifest: Mapped[dict] = mapped_column(json_data)


class Conversation(Entity):
    __tablename__ = "chatbot_conversations"
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"), index=True)
    title: Mapped[str] = mapped_column(String(140))


class Message(Entity):
    __tablename__ = "chatbot_messages"
    __table_args__ = (UniqueConstraint("conversation_id", "position"),)
    conversation_id: Mapped[UUID] = mapped_column(ForeignKey("chatbot_conversations.id"), index=True)
    position: Mapped[int] = mapped_column(Integer)
    role: Mapped[str] = mapped_column(String(12))
    body: Mapped[str] = mapped_column(Text)
