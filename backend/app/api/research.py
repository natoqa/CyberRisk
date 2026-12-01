import time
from functools import lru_cache
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import select

from cyberrisk_engine import __version__
from cyberrisk_engine.experiments import EXPERIMENTS
from cyberrisk_engine.policy import exact

from ..models.identity import AuditLog
from ..models.policy import Experiment, ExperimentRun
from ..security.auth import DB, Actor, permit
from ..services.records import csv_download, event, page, record, required

router = APIRouter(tags=["research and audit"])
Research = Annotated[Actor, permit("research:run")]
Auditor = Annotated[Actor, permit("audit:read")]


@lru_cache(maxsize=len(EXPERIMENTS))
def compute(slug):
    start = time.perf_counter_ns()
    data = exact(EXPERIMENTS[slug]())
    return {"slug": slug, "engine_version": __version__, "parameters": {"origin": "article-v7"},
            "duration_ms": (time.perf_counter_ns() - start) // 1_000_000, "result": data}


@router.get("/public/experiments")
def public_experiments():
    return {"items": list(EXPERIMENTS), "engine_version": __version__}


@router.get("/public/experiments/{slug}")
def public_experiment(slug: str):
    if slug not in EXPERIMENTS:
        raise HTTPException(404, "EXPERIMENT_NOT_FOUND")
    return compute(slug)


@router.get("/experiments")
def experiments(db: DB, actor: Research):
    return {"items": [record(row) for row in db.scalars(select(Experiment).order_by(Experiment.slug))]}


@router.post("/experiments/{slug}/run", status_code=201)
def run_experiment(slug: str, request: Request, db: DB, actor: Research):
    experiment = db.scalar(select(Experiment).where(Experiment.slug == slug))
    if slug not in EXPERIMENTS or not experiment:
        raise HTTPException(404, "EXPERIMENT_NOT_FOUND")
    data = compute(slug)
    item = ExperimentRun(experiment_id=experiment.id, result=data["result"], actor_id=actor.id,
                         duration_ms=data["duration_ms"], engine_version=__version__)
    db.add(item)
    db.flush()
    event(db, request, actor.id, "EXPERIMENT_EXECUTED", "research", item, details={"slug": slug})
    db.commit()
    return {**record(item), "slug": slug, "parameters": data["parameters"]}


def _experiment_row(run_id, db, actor):
    item = required(db, ExperimentRun, run_id)
    if item.actor_id != actor.id and "audit:read" not in actor.permissions:
        raise HTTPException(404, "RESOURCE_NOT_FOUND")
    return item


@router.get("/experiment-runs/{run_id}")
def experiment_run(run_id: UUID, db: DB, actor: Research):
    item = _experiment_row(run_id, db, actor)
    return {**record(item), "slug": db.get(Experiment, item.experiment_id).slug}


@router.get("/experiment-runs/{run_id}/export")
def experiment_export(run_id: UUID, request: Request, db: DB, actor: Research):
    item = _experiment_row(run_id, db, actor)
    event(db, request, actor.id, "EXPERIMENT_EXPORTED", "research", item)
    db.commit()
    return csv_download([record(item)], f"experiment-{item.id}.csv")


def _query(module, action, q):
    query = select(AuditLog)
    if module:
        query = query.where(AuditLog.module == module)
    if action:
        query = query.where(AuditLog.action == action)
    if q:
        query = query.where(AuditLog.action.icontains(q, autoescape=True))
    return query.order_by(AuditLog.created_at.desc(), AuditLog.id)


@router.get("/audit-logs")
def audit_logs(db: DB, actor: Auditor,
               module: str = Query("", max_length=40), action: str = Query("", max_length=80),
               q: str = Query("", max_length=80), offset: int = Query(0, ge=0),
               limit: int = Query(50, ge=1, le=100)):
    return page(db, _query(module, action, q), offset, limit)


@router.get("/audit-logs/export")
def audit_export(request: Request, db: DB, actor: Auditor, module: str = Query("", max_length=40),
                 action: str = Query("", max_length=80), q: str = Query("", max_length=80)):
    rows = [record(row) for row in db.scalars(_query(module, action, q).limit(10000))]
    event(db, request, actor.id, "AUDIT_EXPORTED", "audit", details={"exported": len(rows)})
    db.commit()
    return csv_download(rows, "audit-logs.csv")


@router.get("/audit-logs/{entry_id}")
def audit_detail(entry_id: UUID, db: DB, actor: Auditor):
    return record(required(db, AuditLog, entry_id))
