from datetime import date
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select

from cyberrisk_engine.policy import Alert, Policy, Priority, exact, rational
from cyberrisk_engine.uncertainty import uncertainty

from .inventory import latest_signals
from ..models.operations import AlertRow, Asset, AssetVulnerability, Source, Ticket, TicketComment, TicketHistory
from ..models.policy import Assessment, PolicyAudit, PolicyVersion, RiskPolicy
from ..security.auth import DB, Actor, permit
from ..services.overview import exposure_by_asset, signal_distributions
from ..services.records import event, page, record, required

router = APIRouter(tags=["risk and operations"])
Read = Annotated[Actor, permit("operations:read")]
Write = Annotated[Actor, permit("operations:write")]
RiskWrite = Annotated[Actor, permit("risk:write")]
TicketStatus = Literal["PENDING", "ANALYSIS", "REMEDIATION", "VERIFICATION", "RESOLVED", "REOPENED"]
AlertStatus = Literal["PENDING", "ACKNOWLEDGED", "CLOSED"]


class AssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    association_id: UUID


def _link(db, association_id):
    link = required(db, AssetVulnerability, association_id, lock=True)
    asset = required(db, Asset, link.asset_id, lock=True)
    if asset.archived:
        raise HTTPException(409, "ASSET_ARCHIVED")
    return link, asset


def _active(db):
    return db.scalar(select(PolicyVersion).where(PolicyVersion.state == "ACTIVE"))


def _open_ticket(db, association_id):
    return db.scalar(select(Ticket).where(Ticket.association_id == association_id,
                                         Ticket.status != "RESOLVED"))


def _emit_alert(db, request, actor, row, result):
    if row.alert == Alert.RULED_OUT and not result["requires_review"]:
        return
    kind = "CONFIRMED" if row.alert == Alert.CERTAIN else "REVIEW"
    alert = db.scalar(select(AlertRow).where(
        AlertRow.association_id == row.association_id,
        AlertRow.policy_version_id == row.policy_version_id, AlertRow.kind == kind))
    if alert:
        return
    reasons = list(result["review_actions"])
    if kind == "CONFIRMED":
        reasons.insert(0, "KEV_CONFIRMED" if row.inputs["k"] == 1 else "EPSS_THRESHOLD")
    alert = AlertRow(association_id=row.association_id, policy_version_id=row.policy_version_id,
                     assessment_id=row.id, kind=kind, reasons=reasons)
    db.add(alert)
    db.flush()
    event(db, request, actor.id, "ALERT_GENERATED", "operations", alert, details={"kind": kind})
    if kind == "CONFIRMED" and not _open_ticket(db, row.association_id):
        ticket = Ticket(alert_id=alert.id, association_id=row.association_id,
                        title="Review confirmed threat signal", priority=row.priority or "UNKNOWN")
        db.add(ticket)
        db.flush()
        db.add(TicketHistory(ticket_id=ticket.id, author_id=actor.id, changes={"status": "PENDING"}))
        event(db, request, actor.id, "TICKET_GENERATED", "operations", ticket)


@router.post("/risk/evaluate", status_code=201)
def evaluate_risk(data: AssessmentRequest, request: Request, db: DB, actor: RiskWrite):
    link, asset = _link(db, data.association_id)
    version = _active(db)
    if version is None:
        raise HTTPException(409, "NO_ACTIVE_POLICY")
    policy = Policy.from_mapping(version.config)
    signals = latest_signals(db, link.vulnerability_id)
    kev = signals.get("KEV", {}).get("value")
    epss = signals.get("EPSS", {}).get("value")
    cvss = signals.get("CVSS", {}).get("value")
    k = int(kev) if kev is not None else None
    c = asset.criticality if asset.criticality in policy.levels else None
    if cvss is not None and rational(cvss) > policy.vmax:
        raise HTTPException(422, "CVSS_OUTSIDE_ACTIVE_POLICY_DOMAIN")
    result = exact(uncertainty(k, epss, cvss, c, policy))
    log = {"k": k, "e": epss, "v": cvss, "c": c, "inventory_criticality": asset.criticality,
           "signals": signals}
    item = Assessment(association_id=link.id, policy_version_id=version.id, actor_id=actor.id,
                      inputs=log, result=result, priority=result["conclusive_priority"],
                      alert=result["alert"])
    db.add(item)
    db.flush()
    _emit_alert(db, request, actor, item, result)
    event(db, request, actor.id, "RISK_EVALUATED", "risk", item,
          details={"association": str(link.id), "policy": str(version.id)})
    db.commit()
    return record(item)


@router.get("/risk/assessments")
def assessments(db: DB, actor: Read, association_id: UUID | None = None,
                offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100)):
    query = select(Assessment)
    if association_id:
        query = query.where(Assessment.association_id == association_id)
    return page(db, query.order_by(Assessment.created_at.desc(), Assessment.id), offset, limit)


@router.get("/risk/assessments/{item_id}")
def assessment(item_id: UUID, db: DB, actor: Read):
    return record(required(db, Assessment, item_id))


@router.get("/alerts")
def alerts(db: DB, actor: Read, kind: Literal["CONFIRMED", "REVIEW"] | None = None,
           offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100)):
    query = select(AlertRow)
    if kind:
        query = query.where(AlertRow.kind == kind)
    return page(db, query.order_by(AlertRow.created_at.desc(), AlertRow.id), offset, limit)


class AlertUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: AlertStatus


@router.patch("/alerts/{alert_id}")
def update_alert(alert_id: UUID, data: AlertUpdate, request: Request, db: DB, actor: Write):
    row = required(db, AlertRow, alert_id, lock=True)
    before = row.status
    row.status = data.status
    event(db, request, actor.id, "ALERT_UPDATED", "operations", row,
          previous={"status": before}, current={"status": row.status})
    db.commit()
    return record(row)


class TicketData(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    association_id: UUID
    title: str = Field(min_length=1, max_length=160)
    description: str = Field("", max_length=6000)
    assignee: str = Field("", max_length=120)
    priority: Priority | Literal["UNKNOWN"]
    due_date: date | None = None
    evidence: str = Field("", max_length=6000)


class TicketUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    title: str | None = Field(None, min_length=1, max_length=160)
    description: str | None = Field(None, max_length=6000)
    assignee: str | None = Field(None, max_length=120)
    priority: Priority | Literal["UNKNOWN"] | None = None
    due_date: date | None = None
    evidence: str | None = Field(None, max_length=6000)
    status: TicketStatus | None = None


@router.get("/tickets")
def tickets(db: DB, actor: Read, status: TicketStatus | None = None,
            offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100)):
    query = select(Ticket)
    if status:
        query = query.where(Ticket.status == status)
    return page(db, query.order_by(Ticket.created_at.desc(), Ticket.id), offset, limit)


@router.get("/tickets/{ticket_id}")
def ticket(ticket_id: UUID, db: DB, actor: Read):
    item = required(db, Ticket, ticket_id)
    comments = db.scalars(select(TicketComment).where(TicketComment.ticket_id == item.id)
                          .order_by(TicketComment.created_at))
    history = db.scalars(select(TicketHistory).where(TicketHistory.ticket_id == item.id)
                         .order_by(TicketHistory.created_at))
    return {**record(item), "comments": [record(row) for row in comments],
            "history": [record(row) for row in history]}


@router.post("/tickets", status_code=201)
def create_ticket(data: TicketData, request: Request, db: DB, actor: Write):
    link, _ = _link(db, data.association_id)
    if _open_ticket(db, link.id):
        raise HTTPException(409, "OPEN_TICKET_EXISTS")
    item = Ticket(**data.model_dump())
    db.add(item)
    db.flush()
    db.add(TicketHistory(ticket_id=item.id, author_id=actor.id, changes={"status": "PENDING"}))
    event(db, request, actor.id, "TICKET_CREATED", "operations", item)
    db.commit()
    return record(item)


@router.patch("/tickets/{ticket_id}")
def update_ticket(ticket_id: UUID, data: TicketUpdate, request: Request, db: DB, actor: Write):
    ticket = required(db, Ticket, ticket_id)
    _link(db, ticket.association_id)
    db.refresh(ticket, with_for_update=True)
    if data.status and ticket.status == "RESOLVED" and data.status not in ("RESOLVED", "REOPENED"):
        raise HTTPException(409, "RESOLVED_TICKET_MUST_BE_REOPENED")
    previous = record(ticket)
    values = data.model_dump(exclude_unset=True)
    for key, value in values.items():
        if value is not None or key == "due_date":
            setattr(ticket, key, value)
    current = record(ticket)
    changes = {key: {"from": previous[key], "to": current[key]}
               for key in values if previous[key] != current[key]}
    if changes:
        db.add(TicketHistory(ticket_id=ticket.id, author_id=actor.id, changes=changes))
        event(db, request, actor.id, "TICKET_UPDATED", "operations", ticket, details=changes)
        db.commit()
    return current


class CommentData(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    body: str = Field(min_length=1, max_length=4000)


@router.post("/tickets/{ticket_id}/comments", status_code=201)
def add_comment(ticket_id: UUID, data: CommentData, request: Request, db: DB, actor: Write):
    required(db, Ticket, ticket_id)
    item = TicketComment(ticket_id=ticket_id, author_id=actor.id, body=data.body)
    db.add(item)
    db.flush()
    event(db, request, actor.id, "TICKET_COMMENTED", "operations", item)
    db.commit()
    return record(item)


@router.get("/overview")
def overview(db: DB, actor: Read):
    links = select(AssetVulnerability.id, AssetVulnerability.vulnerability_id, AssetVulnerability.asset_id).join(
        Asset, Asset.id == AssetVulnerability.asset_id).where(Asset.archived.is_(False)).subquery()
    latest = select(Assessment, func.row_number().over(partition_by=Assessment.association_id,
                    order_by=(Assessment.created_at.desc(), Assessment.id.desc())).label("position")
                    ).join(links, links.c.id == Assessment.association_id).subquery()
    counts = {priority: 0 for priority in Priority}
    counts["UNKNOWN"] = 0
    incomplete = 0
    known_exploited = 0
    observed_inputs = []
    for priority, result, inputs in db.execute(
            select(latest.c.priority, latest.c.result, latest.c.inputs).where(latest.c.position == 1)):
        observed_inputs.append(inputs)
        counts[priority or "UNKNOWN"] += 1
        incomplete += bool(result["missing"])
        known_exploited += inputs["k"] == 1
    audit_latest = select(PolicyAudit.result, func.row_number().over(
        partition_by=PolicyAudit.policy_version_id,
        order_by=(PolicyAudit.created_at.desc(), PolicyAudit.id.desc())).label("position")).subquery()
    defects = sum(bool(result["activation_objections"]) for result in db.scalars(
        select(audit_latest.c.result).where(audit_latest.c.position == 1)))
    version = _active(db)
    policy = db.get(RiskPolicy, version.policy_id) if version else None
    timeline = [{"date": day, "count": count} for day, count in db.execute(
        select(func.date(Assessment.created_at), func.count()).group_by(func.date(Assessment.created_at))
        .order_by(func.date(Assessment.created_at).desc()).limit(30))][::-1]
    return {
        "assets": db.scalar(select(func.count(Asset.id)).where(Asset.archived.is_(False))),
        "associations": db.scalar(select(func.count()).select_from(links)),
        "linked_unique_cves": db.scalar(select(func.count(func.distinct(links.c.vulnerability_id)))),
        "priorities": counts, "incomplete": incomplete, "known_exploited": known_exploited,
        "pending_alerts": db.scalar(select(func.count(AlertRow.id)).where(AlertRow.status == "PENDING",
                                                                         AlertRow.kind == "CONFIRMED")),
        "pending_reviews": db.scalar(select(func.count(AlertRow.id)).where(AlertRow.status == "PENDING",
                                                                           AlertRow.kind == "REVIEW")),
        "open_tickets": db.scalar(select(func.count(Ticket.id)).where(Ticket.status != "RESOLVED")),
        "versions_with_audit_defects": defects, "assessment_timeline": timeline,
        "exposure_by_asset": exposure_by_asset(db, links),
        "signal_distributions": signal_distributions(observed_inputs),
        "sources": [record(row) for row in db.scalars(select(Source).order_by(Source.name))],
        "active_policy": {**record(version), "name": policy.name} if version and policy else None,
    }
