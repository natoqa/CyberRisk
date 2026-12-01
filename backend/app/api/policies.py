from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StringConstraints
from sqlalchemy import func, select, text

from cyberrisk_engine.audit import audit
from cyberrisk_engine.policy import PRESETS, Policy, exact
from cyberrisk_engine.robust import synthesize
from cyberrisk_engine.scoring import evaluate
from cyberrisk_engine.uncertainty import uncertainty

from ..core.db import utcnow
from ..models.policy import Counterexample, PolicyAudit, PolicyVersion, RiskPolicy, RobustRun
from ..security.auth import DB, Actor, permit
from ..services.impact import impact
from ..services.records import event, page, record, required

router = APIRouter(tags=["policies"])
Read = Annotated[Actor, permit("policies:read")]
Write = Annotated[Actor, permit("policies:write")]
Approve = Annotated[Actor, permit("policies:approve")]
Number = StrictInt | Annotated[str, StringConstraints(min_length=1, max_length=80)]
Signal = Number | tuple[Number, Number]
Preset = Literal["original", "nominal", "robust"]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kev: Number = "50"
    epss: Number = "25"
    cvss: Number = "1.5"
    criticality: Number = "2"
    medium: Number = "30"
    high: Number = "55"
    critical: Number = "80"
    alert: Number = "0.5"
    cap: Number = "100"
    vmax: Number = "10"
    levels: list[StrictInt] = Field(default_factory=lambda: [1, 2, 3, 4, 5], min_length=1, max_length=5)
    rho: Number = "0"

    def policy(self):
        return Policy.from_mapping(self.model_dump())


class Simulation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    k: StrictInt | None = Field(None, ge=0, le=1)
    e: Signal | None = None
    v: Signal | None = None
    c: StrictInt | None = None
    preset: Preset = "nominal"
    config: Contract | None = None


class NewPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=120)
    config: Contract


class Proposal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    preset: Preset = "nominal"
    config: Contract | None = None
    rho: Number | None = None


class Comparison(BaseModel):
    model_config = ConfigDict(extra="forbid")
    versions: list[UUID] = Field(default_factory=list, max_length=8)
    include_asset_impact: bool = False
    presets: list[Preset] = Field(default_factory=lambda: list(PRESETS), max_length=3)


@router.get("/public/presets")
def presets():
    return exact(PRESETS)


@router.post("/public/simulate")
def simulate(data: Simulation):
    policy = data.config.policy() if data.config else PRESETS[data.preset]
    result = uncertainty(data.k, data.e, data.v, data.c, policy)
    fields = (data.k, data.e, data.v, data.c)
    point = all(value is not None and not isinstance(value, tuple) for value in fields)
    return exact({"decision": evaluate(*fields, policy) if point else None, "evaluation": result,
                  "policy": policy, "audit": audit(policy)})


@router.get("/policies")
def policies(db: DB, actor: Read, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100)):
    result = page(db, select(RiskPolicy).order_by(RiskPolicy.name), offset, limit)
    for item in result["items"]:
        versions = db.scalars(select(PolicyVersion).where(PolicyVersion.policy_id == UUID(item["id"]))
                              .order_by(PolicyVersion.number.desc()).limit(100))
        item["versions"] = [record(version) for version in versions]
    return result


@router.post("/policies", status_code=201)
def create_policy(data: NewPolicy, request: Request, db: DB, actor: Write):
    config = exact(data.config.policy())
    item = RiskPolicy(name=data.name, created_by=actor.id)
    db.add(item)
    db.flush()
    version = PolicyVersion(policy_id=item.id, number=1, config=config, created_by=actor.id)
    db.add(version)
    db.flush()
    event(db, request, actor.id, "POLICY_CREATED", "policies", version, current=record(version))
    db.commit()
    return {**record(item), "versions": [record(version)]}


@router.post("/policies/{policy_id}/versions", status_code=201)
def create_version(policy_id: UUID, data: Contract, request: Request, db: DB, actor: Write):
    item = required(db, RiskPolicy, policy_id, lock=True)
    config = exact(data.policy())
    number = db.scalar(select(func.max(PolicyVersion.number)).where(PolicyVersion.policy_id == item.id))
    version = PolicyVersion(policy_id=item.id, number=(number or 0) + 1, config=config,
                            created_by=actor.id)
    db.add(version)
    db.flush()
    event(db, request, actor.id, "POLICY_VERSION_CREATED", "policies", version, current=record(version))
    db.commit()
    return record(version)


@router.post("/policies/compare")
def compare(data: Comparison, db: DB, actor: Read):
    configs = {p: PRESETS[p] for p in data.presets}
    configs.update({str(key): Policy.from_mapping(required(db, PolicyVersion, key).config)
                    for key in data.versions})
    if len(configs) < 2:
        raise HTTPException(422, "SELECT_AT_LEAST_TWO_POLICIES")
    result = {key: {"config": policy, "audit": audit(policy)} for key, policy in configs.items()}
    if data.include_asset_impact:
        result["impact"] = impact(db, configs)
    return exact(result)


@router.post("/policies/synthesize")
def synthesis(data: Proposal, request: Request, db: DB, actor: Write):
    policy = data.config.policy() if data.config else PRESETS[data.preset]
    result = exact(synthesize(policy, data.rho))
    row = RobustRun(actor_id=actor.id, parameters=exact(policy), result=result)
    db.add(row)
    db.flush()
    event(db, request, actor.id, "ROBUST_SYNTHESIS", "policies", row)
    db.commit()
    return result


def _version(db, policy_id, version, *, lock=False):
    query = select(PolicyVersion).where(PolicyVersion.policy_id == policy_id)
    if version is not None:
        query = query.where(PolicyVersion.number == version)
    query = query.order_by(PolicyVersion.number.desc()).limit(1)
    item = db.scalar(query.with_for_update() if lock else query)
    if item is None:
        raise HTTPException(404, "POLICY_VERSION_NOT_FOUND")
    return item


@router.post("/policies/{policy_id}/audit")
def audit_version(policy_id: UUID, request: Request, db: DB, actor: Read,
                  version: int | None = Query(None, ge=1), store: bool = False):
    item = _version(db, policy_id, version)
    result = exact(audit(Policy.from_mapping(item.config)))
    if store:
        if "policies:write" not in actor.permissions:
            raise HTTPException(403, "PERMISSION_DENIED")
        check = PolicyAudit(policy_version_id=item.id, actor_id=actor.id, result=result)
        db.add(check)
        db.flush()
        witness = result["consistency"]["counterexample"]
        if witness:
            db.add(Counterexample(audit_id=check.id, witness=witness))
    event(db, request, actor.id, "POLICY_AUDITED", "policies", item,
          details={"objections": result["activation_objections"]})
    db.commit()
    return result


@router.post("/policies/{policy_id}/review")
def submit_review(policy_id: UUID, request: Request, db: DB, actor: Write,
                  version: int | None = Query(None, ge=1)):
    item = _version(db, policy_id, version, lock=True)
    if item.state != "DRAFT":
        raise HTTPException(409, "EXPECTED_DRAFT")
    item.state = "IN_REVIEW"
    event(db, request, actor.id, "POLICY_SUBMITTED", "policies", item)
    db.commit()
    return record(item)


@router.post("/policies/{policy_id}/approve")
def approve(policy_id: UUID, request: Request, db: DB, actor: Approve,
            version: int | None = Query(None, ge=1)):
    item = _version(db, policy_id, version, lock=True)
    if item.state != "IN_REVIEW":
        raise HTTPException(409, "EXPECTED_IN_REVIEW")
    item.state, item.approved_by = "APPROVED", actor.id
    event(db, request, actor.id, "POLICY_APPROVED", "policies", item)
    db.commit()
    return record(item)


@router.post("/policies/{policy_id}/activate")
def activate(policy_id: UUID, request: Request, db: DB, actor: Approve,
             version: int | None = Query(None, ge=1)):
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(6254102)"))
    item = _version(db, policy_id, version, lock=True)
    if item.state != "APPROVED" or item.approved_by is None:
        raise HTTPException(409, "EXPECTED_APPROVED")
    result = exact(audit(Policy.from_mapping(item.config)))
    check = PolicyAudit(policy_version_id=item.id, actor_id=actor.id, result=result)
    db.add(check)
    db.flush()
    witness = result["consistency"]["counterexample"]
    if witness:
        db.add(Counterexample(audit_id=check.id, witness=witness))
    if result["activation_objections"]:
        event(db, request, actor.id, "POLICY_ACTIVATION_REJECTED", "policies", item,
              outcome="REJECTED", details={"objections": result["activation_objections"]})
        db.commit()
        raise HTTPException(409, detail={"code": "INVALID_POLICY", "audit": result})
    old = db.scalar(select(PolicyVersion).where(PolicyVersion.state == "ACTIVE").with_for_update())
    if old:
        old.state = "ARCHIVED"
        event(db, request, actor.id, "POLICY_ARCHIVED", "policies", old)
        db.flush()
    item.state, item.activated_at = "ACTIVE", utcnow()
    event(db, request, actor.id, "POLICY_ACTIVATED", "policies", item)
    db.commit()
    return record(item)
