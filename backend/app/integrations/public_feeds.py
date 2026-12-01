"""Validated, bounded reads of official defensive intelligence feeds."""

import hashlib
import json
import time
from datetime import date, datetime, timedelta
from decimal import Decimal
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select

from ..core.config import settings
from ..core.db import utcnow
from ..models.operations import SourceCache
from ..services.records import as_utc

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
TRUSTED_URLS = {NVD_URL, KEV_URL, EPSS_URL}


class SourceError(Exception):
    pass


class KevItem(BaseModel):
    cveID: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,14}$")
    dateAdded: date
    vulnerabilityName: str = Field(max_length=250)


class KevCatalog(BaseModel):
    catalogVersion: str
    dateReleased: datetime
    count: int = Field(ge=1)
    vulnerabilities: list[KevItem]


class EpssItem(BaseModel):
    cve: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,14}$")
    epss: Decimal = Field(ge=0, le=1, decimal_places=18)
    percentile: Decimal = Field(ge=0, le=1, decimal_places=18)
    date: date


class EpssEnvelope(BaseModel):
    status: str
    data: list[EpssItem]
    total: int = Field(ge=0)


class NvdCve(BaseModel):
    id: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,14}$")
    published: datetime
    lastModified: datetime
    descriptions: list[dict[str, str]]
    metrics: dict[str, list[dict]] = Field(default_factory=dict)
    configurations: list[dict] = Field(default_factory=list)


class NvdItem(BaseModel):
    cve: NvdCve


class NvdEnvelope(BaseModel):
    totalResults: int = Field(ge=0)
    startIndex: int = Field(ge=0)
    vulnerabilities: list[NvdItem]


def _cache_key(source, params):
    serialized = repr(sorted(params.items())).encode()
    return source + ":" + hashlib.sha256(serialized).hexdigest()


def _fetch(db, source, url, schema, params=None, *, ttl=30, headers=None):
    if url not in TRUSTED_URLS:
        raise SourceError("UNAPPROVED_FEED")
    params = params or {}
    key = _cache_key(source, params)
    cached = db.scalar(select(SourceCache).where(SourceCache.key == key))
    if cached and as_utc(cached.expires_at) > utcnow():
        return schema.model_validate(cached.data), True
    with httpx.Client(timeout=httpx.Timeout(8.0, connect=4.0), follow_redirects=False,
                      trust_env=False) as client:
        for attempt in range(3):
            try:
                with client.stream("GET", url, params=params, headers=headers) as response:
                    response.raise_for_status()
                    data = bytearray()
                    for chunk in response.iter_bytes():
                        data.extend(chunk)
                        if len(data) > 10 * 1024 * 1024:
                            raise SourceError("FEED_SIZE_LIMIT")
                result = schema.model_validate(json.loads(data, parse_float=Decimal))
            except httpx.HTTPStatusError as error:
                status = error.response.status_code
                if status not in (429, 500, 502, 503, 504) or attempt == 2:
                    raise SourceError(f"FEED_HTTP_{status}") from error
                delay = error.response.headers.get("Retry-After", "")
                time.sleep(min(3, max(2 ** attempt, int(delay) if delay.isdecimal() and len(delay) < 8 else 0)))
            except httpx.RequestError as error:
                if attempt == 2:
                    raise SourceError("FEED_TIMEOUT_OR_CONNECTION") from error
                time.sleep(2 ** attempt)
            except ValidationError as error:
                raise SourceError("FEED_SCHEMA_INVALID") from error
            else:
                serialized = result.model_dump(mode="json")
                expiry = utcnow() + timedelta(minutes=ttl)
                if cached:
                    cached.data, cached.expires_at = serialized, expiry
                else:
                    db.add(SourceCache(key=key, data=serialized, expires_at=expiry))
                return result, False
    raise SourceError("FEED_RETRY_EXHAUSTED")


def kev_catalog(db):
    catalog, cached = _fetch(db, "kev", KEV_URL, KevCatalog, ttl=45)
    by_cve = {item.cveID: item for item in catalog.vulnerabilities}
    if len(by_cve) != catalog.count or len(catalog.vulnerabilities) != catalog.count:
        raise SourceError("KEV_CATALOG_INCOMPLETE")
    retrieved_on = min(catalog.dateReleased.date(), utcnow().date())
    return by_cve, retrieved_on, catalog.catalogVersion, cached


def epss_scores(db, ids):
    if not ids:
        return [], False
    envelope, cached = _fetch(db, "epss", EPSS_URL, EpssEnvelope,
                              {"cve": ",".join(ids), "limit": len(ids)})
    if (envelope.status not in ("OK", "ok") or envelope.total != len(envelope.data)
            or any(item.cve not in ids for item in envelope.data)
            or len({item.cve for item in envelope.data}) != len(envelope.data)):
        raise SourceError("EPSS_RESPONSE_INCOMPLETE")
    return envelope.data, cached


def nvd_records(db, ids):
    if not ids:
        return [], False
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    result, cached = _fetch(db, "nvd", NVD_URL, NvdEnvelope,
                            {"cveIds": ",".join(ids), "resultsPerPage": len(ids)}, headers=headers)
    rows = [item.cve for item in result.vulnerabilities]
    if (result.startIndex != 0 or result.totalResults != len(rows)
            or any(item.id not in ids for item in rows) or len({item.id for item in rows}) != len(rows)):
        raise SourceError("NVD_RESPONSE_INCOMPLETE")
    return rows, cached


def cvss_metric(cve):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        ordered = sorted(cve.metrics.get(key, []), key=lambda item: item.get("type") != "Primary")
        for item in ordered:
            data = item.get("cvssData", {})
            if not isinstance(data, dict) or "baseScore" not in data:
                continue
            try:
                value = Decimal(str(data["baseScore"]))
                if value.is_finite() and 0 <= value <= 10 and value.as_tuple().exponent >= -18:
                    return value, {"version": str(data.get("version", ""))[:16],
                                   "vector": str(data.get("vectorString", ""))[:200],
                                   "provider": str(item.get("source", ""))[:150]}
            except ArithmeticError:
                continue
    return None


def cpe_products(cve):
    products = set()
    for configuration in cve.configurations:
        for node in configuration.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable") is True and isinstance(match.get("criteria"), str):
                    products.add(match["criteria"][:400])
    return sorted(products)[:500]


def feed_reference(source, cve):
    url = {"nvd": "https://nvd.nist.gov/vuln/detail/" + cve,
           "epss": EPSS_URL + "?cve=" + cve, "kev": "https://github.com/cisagov/kev-data"}[source]
    return {"url": urlparse(url).geturl(), "name": source.upper()}
