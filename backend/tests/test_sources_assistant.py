from datetime import timedelta
from decimal import Decimal

import httpx
from sqlalchemy import func, select

from app.core.config import settings
from app.core.db import transaction, utcnow
from app.integrations import public_feeds
from app.models.identity import AuditLog
from app.models.operations import Signal, SourceCache, SyncRun, Vulnerability

from conftest import HEADER, PASSWORD, login

API = "/api/v1"
CVE = "CVE-2021-44228"
OTHER = "CVE-2024-12345"


def test_offline_isolation_and_source_authority(client, monkeypatch):
    monkeypatch.setattr(settings, "source_mode", "offline")
    admin = login(client)
    for name in ("kev", "nvd", "epss"):
        result = client.post(f"{API}/sources/{name}/sync", headers=admin)
        assert result.status_code == 201, result.text
        assert result.json()["mode"] == "offline"
    assert client.get(API + "/sync-runs", headers=admin).json()["total"] == 3
    rows = client.get(API + "/vulnerabilities?synthetic=true", headers=admin).json()["items"]
    assert len(rows) == 3 and rows[0]["signals"]["CVSS"]["source"] == "SYNTHETIC_nvd"
    assert rows[1]["signals"]["KEV"]["value"] == "0"
    assert "EPSS" not in rows[2]["signals"]
    assert client.get(API + "/vulnerabilities", headers=admin).json()["total"] == 0
    assert client.post(API + "/sources/kev/sync", headers=admin).status_code == 429
    analyst = login(client, "analyst")
    assert client.post(API + "/sources/nvd/sync", headers=analyst).status_code == 403


def test_live_feed_conservation_and_cache(client, monkeypatch):
    monkeypatch.setattr(settings, "source_mode", "live")
    admin = login(client)
    for cve in (CVE, OTHER):
        assert client.post(API + "/vulnerabilities", headers=admin,
                           json={"cve_id": cve, "description": "Initial description"}).status_code == 201
    calls = {"kev": 0, "epss": 0, "nvd": 0}
    unavailable = {"epss": False}
    original_client = httpx.Client

    def handler(request):
        if request.url.host.startswith("raw.") and request.url.path.endswith(".json"):
            calls["kev"] += 1
            return httpx.Response(200, json={"catalogVersion": "2026.12.01",
                "dateReleased": "2026-12-01T00:00:00Z", "count": 1,
                "vulnerabilities": [{"cveID": CVE, "dateAdded": "2021-12-10", "vulnerabilityName": "Test KEV"}]})
        if request.url.host.startswith("api."):
            calls["epss"] += 1
            if unavailable["epss"]:
                return httpx.Response(503)
            return httpx.Response(200, json={"status": "OK", "total": 1,
                "data": [{"cve": CVE, "epss": "0.875", "percentile": "0.99", "date": "2026-12-01"}]})
        calls["nvd"] += 1
        return httpx.Response(200, json={"totalResults": 1, "startIndex": 0, "vulnerabilities": [{"cve": {
            "id": CVE, "published": "2021-12-10T00:00:00", "lastModified": "2026-12-01T00:00:00",
            "descriptions": [{"lang": "en", "value": "Defensive CVE record"}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "source": "nvd@nist.gov",
                         "cvssData": {"baseScore": 10, "version": "3.1", "vectorString": "CVSS:3.1"}}]},
            "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:test"}]}]}],
        }}]})

    monkeypatch.setattr(public_feeds.httpx, "Client",
                        lambda **kw: original_client(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setattr(public_feeds.time, "sleep", lambda _: None)
    for name in calls:
        response = client.post(f"{API}/sources/{name}/sync", headers=admin)
        assert response.status_code == 201, response.text
    cve = client.get(API + "/vulnerabilities/" + CVE, headers=admin).json()
    assert (cve["description"], cve["products"]) == ("Defensive CVE record", ["cpe:2.3:a:test"])
    assert cve["signals"]["EPSS"]["value"] == "0.875"
    assert cve["signals"]["KEV"]["metadata_json"]["date_added"] == "2021-12-10"
    assert client.get(API + "/vulnerabilities/" + OTHER, headers=admin).json()["signals"]["KEV"]["value"] == "0"
    with transaction() as db:
        for run in db.scalars(select(SyncRun)):
            run.created_at = utcnow() - timedelta(minutes=2)
    assert client.post(API + "/sources/kev/sync", headers=admin).status_code == 201
    assert calls["kev"] == 1
    with transaction() as db:
        for cache in db.scalars(select(SourceCache).where(SourceCache.key.startswith("epss:"))):
            cache.expires_at = utcnow() - timedelta(minutes=2)
    unavailable["epss"] = True
    response = client.post(API + "/sources/epss/sync", headers=admin)
    assert response.status_code == 502 and calls["epss"] == 4
    preserved = client.get(API + "/vulnerabilities/" + CVE, headers=admin).json()
    assert preserved["signals"]["EPSS"]["id"] == cve["signals"]["EPSS"]["id"]
    assert client.get(API + "/sync-runs", headers=admin).json()["items"][0]["status"] == "FAILED"


def test_assistant_and_conversation_ownership(client):
    admin = login(client)
    client.post(API + "/vulnerabilities", headers=admin, json={"cve_id": CVE})
    with transaction() as db:
        vuln_id = db.scalar(select(Vulnerability.id).where(Vulnerability.cve_id == CVE))
        db.add(Signal(vulnerability_id=vuln_id, kind="CVSS", source="nvd", value=Decimal("10")))
    question = client.post(API + "/assistant/chat", headers=admin, json={"message": "Explica la política robusta"})
    assert question.status_code == 201
    body = question.json()
    assert "43.125" in body["messages"][1]["body"]
    url = API + "/assistant/conversations/" + body["conversation_id"]
    key = body["conversation_id"]
    for message, includes in [
        ("How many assets?", "0 active"), (CVE, "CVSS: 10"), ("CVSS and missing signals", "severity"),
        ("Operations tickets", "0 open"), ("Audit active policy", "no active policy"),
        ("Hola", "registered CVE"),
    ]:
        res = client.post(API + "/assistant/chat", headers=admin,
                          json={"conversation_id": key, "message": message, "language": "en"})
        assert res.status_code == 201 and includes in res.json()["messages"][1]["body"]
    assert client.get(API + "/assistant/conversations", headers=admin).json()["total"] == 1
    assert len(client.get(url, headers=admin).json()["messages"]) == 14
    analyst = login(client, "analyst")
    assert client.get(url, headers=analyst).status_code == 404
    assert client.get(API + "/assistant/conversations", headers=analyst).json()["total"] == 0
    auditor = login(client, "auditor")
    assert client.get(url, headers=auditor).status_code == 403
    with transaction() as db:
        assert db.scalar(select(func.count(AuditLog.id)).where(AuditLog.action == "ASSISTANT_USED")) == 7


def test_catalog_datasets_public_regions_and_comparison(client):
    all_files = client.get(API + "/public/datasets").json()["items"]
    assert len(all_files) == 8
    item = client.get(API + "/public/datasets/weighted_coverage_results.csv")
    assert item.status_code == 200 and "total_mass" in item.text
    assert client.get(API + "/public/datasets/.env").status_code == 404
    plot = client.post(API + "/public/regions", json={"k": 0, "c": 5, "preset": "nominal"}).json()
    assert len(plot["points"]) == 441 and plot["points"][-1] == ["1", "10", "HIGH"]
    assert client.post(API + "/public/regions", json={"k": 0}).status_code == 422
    compares = client.get(API + "/public/compare").json()
    assert compares["nominal"]["transitions_from_original"] == {"MEDIUM→HIGH": 3117}
    assert compares["robust"]["audit"]["robustness"]["policy_threshold_robust"]


def test_admin_users_and_login_limits(client):
    admin = login(client)
    create = client.post(API + "/users", headers=admin, json={
        "name": "Test account", "email": "new@example.test", "password": PASSWORD, "role": "RESEARCHER"})
    assert create.status_code == 201 and "password_hash" not in create.json()
    assert len(client.get(API + "/users", headers=admin).json()) == 6
    user_id = create.json()["id"]
    assert client.patch(API + "/users/" + user_id, headers=admin,
                        json={"enabled": False, "role": "AUDITOR"}).status_code == 200
    for _ in range(8):
        login_bad = client.post(API + "/auth/login", headers=HEADER, json={"email": "unknown@example.test",
                                                                       "password": PASSWORD})
        assert login_bad.status_code == 401
    assert client.post(API + "/auth/login", headers=HEADER, json={
        "email": "unknown@example.test", "password": PASSWORD}).status_code == 429
