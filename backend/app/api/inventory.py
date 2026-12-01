import csv
import io
import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import or_, select

from ..models.operations import Asset, AssetSoftware, AssetVulnerability, Signal, Source, Vulnerability
from ..models.policy import Assessment
from ..security.auth import DB, Actor, permit
from ..services.records import as_utc, csv_download, event, page, record, required

router = APIRouter(tags=["inventory"])
Read = Annotated[Actor, permit("inventory:read")]
Write = Annotated[Actor, permit("inventory:write")]
CVE = Annotated[str, StringConstraints(strip_whitespace=True, to_upper=True,
                                      max_length=24, pattern=r"(?i)^CVE-[0-9]{4}-[0-9]{4,14}$")]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,14}\Z")
CSV_LIMIT = 512 * 1024


class Product(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    product: str = Field(min_length=1, max_length=200)
    version: str = Field("", max_length=100)


class AssetData(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    identifier: str = Field(min_length=1, max_length=80)
    name: Name
    kind: str = Field(min_length=1, max_length=60)
    operating_system: str = Field("", max_length=160)
    owner: str = Field("", max_length=120)
    department: str = Field("", max_length=120)
    description: str = Field("", max_length=6000)
    criticality: int = Field(ge=1, le=5, strict=True)
    status: Literal["ACTIVE", "MAINTENANCE", "RETIRED"] = "ACTIVE"
    software: list[Product] = Field(default_factory=list, max_length=100)


class AssetPatch(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    identifier: str | None = Field(None, min_length=1, max_length=80)
    name: Name | None = None
    kind: str | None = Field(None, min_length=1, max_length=60)
    operating_system: str | None = Field(None, max_length=160)
    owner: str | None = Field(None, max_length=120)
    department: str | None = Field(None, max_length=120)
    description: str | None = Field(None, max_length=6000)
    criticality: int | None = Field(None, ge=1, le=5, strict=True)
    status: Literal["ACTIVE", "MAINTENANCE", "RETIRED"] | None = None
    software: list[Product] | None = Field(None, max_length=100)


class AssociationData(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    cve_id: CVE
    evidence: str = Field(min_length=1, max_length=3000)


class VulnerabilityData(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    cve_id: CVE
    description: str = Field("", max_length=6000)


def latest_signals(db, vulnerability_id):
    rows = db.scalars(select(Signal).where(Signal.vulnerability_id == vulnerability_id).order_by(
        Signal.created_at.desc(), Signal.id.desc()))
    result = {}
    for row in rows:
        if row.kind not in result:
            result[row.kind] = {**record(row), "value": format(row.value.normalize(), "f")}
        if len(result) == 3:
            break
    kev = result.get("KEV")
    kev_source = db.scalar(select(Source).where(Source.name == "kev")) if kev else None
    if (kev and kev["value"] == "0"
            and (not kev_source or not kev_source.last_success
                 or kev_source.synchronized_mode != ("offline" if kev["source"].startswith("SYNTHETIC_") else "live")
                 or (datetime.now(UTC) - as_utc(kev_source.last_success)) > timedelta(days=2))):
        result.pop("KEV")
    return result


def _software(db, asset, products):
    if len({(p["product"], p["version"]) for p in products}) != len(products):
        raise HTTPException(422, "DUPLICATE_SOFTWARE")
    old = {(p.product, p.version): p for p in db.scalars(
        select(AssetSoftware).where(AssetSoftware.asset_id == asset.id))}
    new = {(p["product"], p["version"]) for p in products}
    for key, row in old.items():
        if key not in new:
            db.delete(row)
    for product, version in new - old.keys():
        db.add(AssetSoftware(asset_id=asset.id, product=product, version=version))


def _asset_record(db, asset):
    software = db.scalars(select(AssetSoftware).where(AssetSoftware.asset_id == asset.id)
                          .order_by(AssetSoftware.product, AssetSoftware.version))
    return {**record(asset), "software": [record(p) for p in software]}


@router.get("/assets")
def assets(db: DB, actor: Read, q: str = Query("", max_length=120),
           offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100),
           criticality: int | None = Query(None, ge=1, le=5)):
    query = select(Asset).where(Asset.archived.is_(False))
    if q:
        query = query.where(or_(Asset.name.icontains(q, autoescape=True),
                                Asset.identifier.icontains(q, autoescape=True)))
    if criticality is not None:
        query = query.where(Asset.criticality == criticality)
    return page(db, query.order_by(Asset.name, Asset.id), offset, limit)


@router.post("/assets", status_code=201)
def create_asset(data: AssetData, request: Request, actor: Write, db: DB):
    values = data.model_dump()
    products = values.pop("software")
    asset = Asset(**values)
    db.add(asset)
    db.flush()
    _software(db, asset, products)
    result = _asset_record(db, asset)
    event(db, request, actor.id, "ASSET_CREATED", "inventory", asset, current=result)
    db.commit()
    return result


@router.get("/assets/{asset_id}")
def asset_detail(asset_id: UUID, db: DB, actor: Read):
    asset = required(db, Asset, asset_id)
    links = db.execute(select(AssetVulnerability, Vulnerability.cve_id)
                       .join(Vulnerability, Vulnerability.id == AssetVulnerability.vulnerability_id)
                       .where(AssetVulnerability.asset_id == asset.id))
    return {**_asset_record(db, asset),
            "vulnerabilities": [{**record(link), "cve_id": cve} for link, cve in links]}


@router.patch("/assets/{asset_id}")
def modify_asset(asset_id: UUID, data: AssetPatch, request: Request, db: DB, actor: Write):
    asset = required(db, Asset, asset_id, lock=True)
    if asset.archived:
        raise HTTPException(409, "ASSET_ARCHIVED")
    previous = _asset_record(db, asset)
    values = data.model_dump(exclude_unset=True, exclude_none=True)
    products = values.pop("software", None)
    for key, value in values.items():
        setattr(asset, key, value)
    if products is not None:
        _software(db, asset, products)
    current = _asset_record(db, asset)
    event(db, request, actor.id, "ASSET_UPDATED", "inventory", asset, previous=previous, current=current)
    db.commit()
    return current


@router.delete("/assets/{asset_id}", status_code=204)
def archive_asset(asset_id: UUID, request: Request, db: DB, actor: Write):
    asset = required(db, Asset, asset_id, lock=True)
    if not asset.archived:
        asset.archived = True
        asset.status = "RETIRED"
        event(db, request, actor.id, "ASSET_ARCHIVED", "inventory", asset)
        db.commit()


@router.post("/assets/{asset_id}/vulnerabilities", status_code=201)
def associate(asset_id: UUID, data: AssociationData, request: Request, db: DB, actor: Write):
    asset = required(db, Asset, asset_id, lock=True)
    if asset.archived:
        raise HTTPException(409, "ASSET_ARCHIVED")
    vuln = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == data.cve_id))
    if not vuln:
        raise HTTPException(404, "CVE_NOT_FOUND")
    if vuln.synthetic:
        raise HTTPException(409, "SYNTHETIC_DATA_CANNOT_BE_LINKED_TO_INVENTORY")
    item = db.scalar(select(AssetVulnerability).where(
        AssetVulnerability.asset_id == asset.id, AssetVulnerability.vulnerability_id == vuln.id))
    if not item:
        item = AssetVulnerability(asset_id=asset.id, vulnerability_id=vuln.id, evidence=data.evidence,
                                  analyst_id=actor.id)
        db.add(item)
        db.flush()
        event(db, request, actor.id, "CVE_ASSOCIATED", "inventory", item, current=record(item))
        db.commit()
    return record(item)


def _latest_value(kind):
    return (select(Signal.value).where(Signal.vulnerability_id == Vulnerability.id, Signal.kind == kind)
            .order_by(Signal.created_at.desc(), Signal.id.desc()).limit(1).scalar_subquery())


def _vuln_query(q, synthetic, sort, min_cvss=None, min_epss=None):
    query = select(Vulnerability).where(Vulnerability.synthetic.is_(synthetic))
    if q:
        query = query.where(or_(Vulnerability.cve_id.icontains(q, autoescape=True),
                                Vulnerability.description.icontains(q, autoescape=True)))
    if min_cvss is not None:
        query = query.where(_latest_value("CVSS") >= min_cvss)
    if min_epss is not None:
        query = query.where(_latest_value("EPSS") >= min_epss)
    if sort in ("cvss", "epss"):
        order = _latest_value(sort.upper()).desc().nulls_last()
    else:
        order = Vulnerability.cve_id if sort == "cve" else Vulnerability.published_at.desc().nulls_last()
    return query.order_by(order, Vulnerability.cve_id)


@router.get("/vulnerabilities")
def vulnerabilities(db: DB, actor: Read, q: str = Query("", max_length=120),
                    synthetic: bool = False, sort: Literal["cve", "published", "cvss", "epss"] = "cve",
                    min_cvss: Decimal | None = Query(None, ge=0, le=10),
                    min_epss: Decimal | None = Query(None, ge=0, le=1),
                    offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100)):
    result = page(db, _vuln_query(q, synthetic, sort, min_cvss, min_epss), offset, limit)
    for item in result["items"]:
        item["signals"] = latest_signals(db, UUID(item["id"]))
    return result


@router.get("/vulnerabilities/export")
def export_vulnerabilities(request: Request, db: DB, actor: Read, q: str = Query("", max_length=120),
                           synthetic: bool = False,
                           min_cvss: Decimal | None = Query(None, ge=0, le=10),
                           min_epss: Decimal | None = Query(None, ge=0, le=1)):
    query = _vuln_query(q, synthetic, "cve", min_cvss, min_epss)
    rows = [{**record(row), "signals": latest_signals(db, row.id)}
            for row in db.scalars(query.limit(10000))]
    event(db, request, actor.id, "CVE_EXPORTED", "inventory", details={"rows": len(rows)})
    db.commit()
    return csv_download(rows, "vulnerabilities.csv")


@router.post("/vulnerabilities", status_code=201)
def create_vulnerability(data: VulnerabilityData, request: Request, db: DB, actor: Write):
    row = Vulnerability(**data.model_dump())
    db.add(row)
    db.flush()
    event(db, request, actor.id, "CVE_REGISTERED", "inventory", row)
    db.commit()
    return record(row)


@router.post("/vulnerabilities/import", status_code=201)
async def import_csv(request: Request, db: DB, actor: Write):
    if request.headers.get("content-type", "").split(";")[0] != "text/csv":
        raise HTTPException(415, "CSV_CONTENT_TYPE_REQUIRED")
    chunks = bytearray()
    async for chunk in request.stream():
        chunks.extend(chunk)
        if len(chunks) > CSV_LIMIT:
            raise HTTPException(413, "FILE_TOO_LARGE")
    try:
        reader = csv.DictReader(io.StringIO(chunks.decode("utf-8-sig"), newline=""), strict=True)
        if reader.fieldnames != ["cve_id", "description"]:
            raise ValueError
        rows = {}
        for raw in reader:
            if set(raw) != {"cve_id", "description"} or any(v is None for v in raw.values()):
                raise ValueError
            row = VulnerabilityData.model_validate(raw)
            if len(rows) >= 2000 or row.cve_id in rows:
                raise ValueError
            rows[row.cve_id] = row
        if not rows:
            raise ValueError
    except (UnicodeDecodeError, ValueError, csv.Error) as error:
        raise HTTPException(422, "INVALID_CVE_CSV") from error
    existing = set(db.scalars(select(Vulnerability.cve_id).where(Vulnerability.cve_id.in_(rows))))
    db.add_all([Vulnerability(**row.model_dump()) for key, row in rows.items() if key not in existing])
    result = {"created": len(rows) - len(existing), "existing": len(existing)}
    event(db, request, actor.id, "CVE_IMPORTED", "inventory", details=result)
    db.commit()
    return result


@router.get("/vulnerabilities/{cve_id}")
def vulnerability(cve_id: CVE, db: DB, actor: Read):
    row = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve_id.upper()))
    if not row:
        raise HTTPException(404, "CVE_NOT_FOUND")
    links = db.execute(select(AssetVulnerability, Asset.name)
                       .join(Asset, Asset.id == AssetVulnerability.asset_id)
                       .where(AssetVulnerability.vulnerability_id == row.id))
    associations = []
    for link, name in links:
        latest = db.scalar(select(Assessment).where(Assessment.association_id == link.id)
                           .order_by(Assessment.created_at.desc(), Assessment.id.desc()).limit(1))
        associations.append({**record(link), "asset_name": name,
                             "latest_assessment": record(latest) if latest else None})
    return {**record(row), "signals": latest_signals(db, row.id), "associations": associations}
