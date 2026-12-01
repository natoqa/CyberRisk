from datetime import timedelta
from decimal import Decimal
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import select

from ..core.config import settings
from ..core.db import utcnow
from ..integrations.public_feeds import (SourceError, cpe_products, cvss_metric, epss_scores,
                                         feed_reference, kev_catalog, nvd_records)
from ..models.operations import Signal, Source, SyncRun, Vulnerability
from ..security.auth import DB, Actor, permit
from ..services.records import as_utc, event, page, record

router = APIRouter(tags=["intelligence sources"])
Read = Annotated[Actor, permit("inventory:read")]
Sync = Annotated[Actor, permit("sources:sync")]
SourceName = Literal["nvd", "epss", "kev"]
DEMO = {
    "CVE-2099-0101": {"description": "Synthetic web gateway case", "CVSS": "9.8", "EPSS": "0.83", "KEV": "1"},
    "CVE-2099-0102": {"description": "Synthetic desktop service case", "CVSS": "5.3", "EPSS": "0.12", "KEV": "0"},
    "CVE-2099-0103": {"description": "Synthetic incomplete signal case", "CVSS": "10", "EPSS": None, "KEV": "0"},
}
KINDS = {"nvd": "CVSS", "epss": "EPSS", "kev": "KEV"}


def _signal(db, row, run, value, observed, meta):
    kind = KINDS[run["name"]]
    latest = db.scalar(select(Signal).where(Signal.vulnerability_id == row.id,
                       Signal.kind == kind, Signal.source == run["source"])
                       .order_by(Signal.created_at.desc(), Signal.id.desc()).limit(1))
    if latest and latest.observed_at and observed and latest.observed_at > observed:
        return
    if latest and latest.value == value and latest.observed_at == observed and latest.metadata_json == meta:
        return
    db.add(Signal(vulnerability_id=row.id, sync_id=run["id"], kind=kind, source=run["source"],
                  value=value, observed_at=observed, metadata_json=meta))


def _offline(db, run):
    count = 0
    for cve, data in DEMO.items():
        item = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve))
        if item is None:
            item = Vulnerability(cve_id=cve, description=data["description"], synthetic=True)
            db.add(item)
            db.flush()
        if not item.synthetic:
            continue
        value = data[KINDS[run["name"]]]
        if value is not None:
            _signal(db, item, run, Decimal(value), None, {"synthetic": True})
            count += 1
    return count, None


def _reference(item, name):
    ref = feed_reference(name, item.cve_id)
    if ref not in item.references:
        item.references = [*item.references, ref]


def _live(db, source, run):
    if source.name == "kev":
        catalog, observed, version, _ = kev_catalog(db)
        rows = list(db.scalars(select(Vulnerability).where(Vulnerability.synthetic.is_(False))))
        known = {row.cve_id for row in rows}
        for cve, entry in catalog.items():
            if cve not in known:
                row = Vulnerability(cve_id=cve, description=entry.vulnerabilityName, synthetic=False)
                db.add(row)
                rows.append(row)
        db.flush()
        for row in rows:
            entry = catalog.get(row.cve_id)
            if entry:
                _reference(row, "kev")
            _signal(db, row, run, Decimal(int(entry is not None)), observed,
                    {"catalog_version": version, "date_added": entry.dateAdded.isoformat() if entry else None})
        return len(rows), None

    limit = 70 if source.name == "epss" else 75
    base = select(Vulnerability).where(Vulnerability.synthetic.is_(False)).order_by(Vulnerability.cve_id)
    query = base.where(Vulnerability.cve_id > source.cursor) if source.cursor else base
    rows = list(db.scalars(query.limit(limit)))
    if not rows and source.cursor:
        rows = list(db.scalars(base.limit(limit)))
    by_cve = {row.cve_id: row for row in rows}
    next_cursor = rows[-1].cve_id if len(rows) == limit else None
    if source.name == "epss":
        records, _ = epss_scores(db, list(by_cve))
        for entry in records:
            row = by_cve[entry.cve]
            _reference(row, "epss")
            _signal(db, row, run, entry.epss, entry.date, {"percentile": str(entry.percentile)})
        return len(records), next_cursor

    records, _ = nvd_records(db, list(by_cve))
    for entry in records:
        row = by_cve[entry.id]
        _reference(row, "nvd")
        if row.modified_at and as_utc(row.modified_at) > as_utc(entry.lastModified):
            continue
        english = next((d.get("value") for d in entry.descriptions if d.get("lang") == "en"), None)
        if english:
            row.description = english[:6000]
        row.published_at, row.modified_at = as_utc(entry.published), as_utc(entry.lastModified)
        products = cpe_products(entry)
        if products:
            row.products = products
        metric = cvss_metric(entry)
        if metric:
            value, meta = metric
            _signal(db, row, run, value, entry.lastModified.date(), meta)
    return len(records), next_cursor


@router.get("/sources")
def sources(db: DB, actor: Read):
    return {"mode": settings.source_mode,
            "items": [record(row) for row in db.scalars(select(Source).order_by(Source.name))]}


@router.get("/sync-runs")
def runs(db: DB, actor: Read, offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=100)):
    return page(db, select(SyncRun).order_by(SyncRun.created_at.desc(), SyncRun.id), offset, limit)


@router.post("/sources/{source_name}/sync", status_code=201)
def sync(source_name: SourceName, request: Request, db: DB, actor: Sync):
    mode = settings.source_mode
    if mode not in ("live", "offline"):
        raise HTTPException(503, "SOURCE_MODE_INVALID")
    source = db.scalar(select(Source).where(Source.name == source_name).with_for_update())
    if source is None:
        raise HTTPException(404, "SOURCE_NOT_INITIALIZED")
    recent = db.scalar(select(SyncRun).where(SyncRun.source_id == source.id)
                       .order_by(SyncRun.created_at.desc()).limit(1))
    if recent and as_utc(recent.created_at) > utcnow() - timedelta(seconds=30):
        raise HTTPException(429, "SYNC_RATE_LIMITED")
    item = SyncRun(source_id=source.id, actor_id=actor.id, status="RUNNING", mode=mode)
    db.add(item)
    db.flush()
    run = {"id": item.id, "name": source_name, "source": ("SYNTHETIC_" if mode == "offline" else "") + source_name}
    try:
        with db.begin_nested():
            if mode == "live":
                count, cursor = _live(db, source, run)
            else:
                count, cursor = _offline(db, run)
            source.last_success = utcnow()
            source.synchronized_mode = mode
            if mode == "live":
                source.cursor = cursor
            item.count = count
            item.status = "SUCCESS"
    except (SourceError, TypeError, ValueError, AttributeError) as error:
        item.error = str(error)[:160] if isinstance(error, SourceError) else "FEED_SCHEMA_INVALID"
        item.status = "FAILED"
    item.completed_at = utcnow()
    event(db, request, actor.id, "SOURCE_SYNC", "sources", item, outcome=item.status,
          details={"source": source_name, "mode": mode, "count": item.count, "error": item.error})
    db.commit()
    if item.status == "FAILED":
        raise HTTPException(502, detail={"code": item.error, "run_id": str(item.id)})
    return record(item)
