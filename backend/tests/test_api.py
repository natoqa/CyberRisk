from decimal import Decimal

from sqlalchemy import select

from app.core.db import transaction
from app.models.operations import Signal, Vulnerability

from conftest import HEADER, login

API = "/api/v1"


def _policy(client, headers, name):
    response = client.get(API + "/policies", headers=headers)
    return next(item for item in response.json()["items"] if item["name"] == "Article · " + name)


def _approve(client, headers, name):
    row = _policy(client, headers, name)
    url = f"{API}/policies/{row['id']}"
    assert client.post(url + "/review", headers=headers).status_code == 200
    assert client.post(url + "/approve", headers=headers).status_code == 200
    return url


def test_health_contract_and_validation(client):
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/ready").json() == {"status": "ready"}
    assert "/api/v1/risk/evaluate" in client.get("/openapi.json").json()["paths"]
    assert client.get(API + "/overview").status_code == 401
    response = client.post(API + "/public/simulate", json={"k": 0, "c": 5, "v": "10"})
    assert response.json()["evaluation"]["score"] == ["25", "50"]
    assert ["HIGH", False] not in response.json()["evaluation"]["joint"]
    invalid = client.post(API + "/public/simulate", json={"k": 0, "c": 5, "e": 0.25})
    assert invalid.status_code == 422
    assert client.post(API + "/public/simulate", json={"config": {"high": "invalid"}}).status_code == 422


def test_login_rotation_and_role_permissions(client):
    assert client.post(API + "/auth/login", json={}).status_code in (403, 422)
    assert client.post(API + "/auth/login", headers=HEADER, json={
        "email": "admin@example.test", "password": "Invalid"}).status_code == 401
    first = login(client, "analyst")
    assert client.get(API + "/auth/me", headers=first).json()["roles"] == ["ANALYST"]
    assert client.get(API + "/audit-logs", headers=first).status_code == 403
    assert client.get(API + "/users", headers=first).status_code == 403
    profile = client.patch(API + "/auth/me", headers=first,
                           json={"language": "en", "theme": "light", "name": "Test analyst"})
    assert profile.json()["language"] == "en"
    response = client.post(API + "/auth/refresh", headers=HEADER)
    assert response.status_code == 200
    new = {"Authorization": "Bearer " + response.json()["access_token"]}
    assert client.get(API + "/auth/me", headers=first).status_code == 401
    assert client.get(API + "/auth/me", headers=new).json()["theme"] == "light"
    assert client.post(API + "/auth/logout", headers=HEADER).status_code == 204
    assert client.get(API + "/auth/me", headers=new).status_code == 401
    demo = login(client, "demo")
    assert client.get(API + "/assets", headers=demo).status_code == 403
    assert client.get(API + "/experiments", headers=demo).status_code == 403


def test_policy_version_and_activation_gate(client):
    admin = login(client)
    original = _approve(client, admin, "original")
    rejected = client.post(original + "/activate", headers=admin)
    assert rejected.status_code == 409
    assert rejected.json()["details"]["audit"]["reachability"]["unreachable"] == ["HIGH"]
    robust = _approve(client, admin, "robust")
    active = client.post(robust + "/activate", headers=admin)
    assert active.status_code == 200
    assert active.json()["state"] == "ACTIVE"
    nominal = _approve(client, admin, "nominal")
    assert client.post(nominal + "/activate", headers=admin).status_code == 200
    assert _policy(client, admin, "robust")["versions"][0]["state"] == "ARCHIVED"
    second = client.post(robust + "/versions", headers=admin, json={"high": "41.25", "rho": "0.1"})
    assert second.json()["number"] == 2
    assert second.json()["state"] == "DRAFT"
    assert client.post(robust + "/audit?version=2&store=true", headers=admin).json()["oracle_agrees"]
    assert client.post(API + "/policies/synthesize", headers=admin,
                       json={"rho": "1/10"}).json()["optimal_threshold"] == "43.125"
    history = client.get(API + "/audit-logs?action=POLICY_ACTIVATION_REJECTED", headers=admin).json()
    assert history["total"] == 1


def test_asset_to_assessment_to_ticket_and_history(client):
    admin = login(client)
    nominal = _approve(client, admin, "nominal")
    assert client.post(nominal + "/activate", headers=admin).status_code == 200
    analyst = login(client, "analyst")
    payload = {"identifier": "A-1", "name": "Public interface", "kind": "Server", "criticality": 5,
               "software": [{"product": "Example", "version": "1"}]}
    asset = client.post(API + "/assets", headers=analyst, json=payload)
    assert asset.status_code == 201, asset.text
    assert asset.json()["software"][0]["version"] == "1"
    asset_id = asset.json()["id"]
    assert client.patch(f"{API}/assets/{asset_id}", headers=analyst,
                        json={"department": "Infrastructure"}).status_code == 200
    assert client.post(API + "/assets", headers=analyst, json=payload).status_code == 409
    upload = client.post(API + "/vulnerabilities/import",
                         headers={**analyst, "Content-Type": "text/csv"},
                         content="cve_id,description\nCVE-2099-1111,Fixture\n")
    assert upload.json()["created"] == 1
    link = client.post(f"{API}/assets/{asset_id}/vulnerabilities", headers=analyst,
                       json={"cve_id": "CVE-2099-1111", "evidence": "Verified inventory fixture"})
    assert link.status_code == 201, link.text
    association = link.json()["id"]
    evaluation = {"association_id": association}
    unknown = client.post(API + "/risk/evaluate", headers=analyst, json=evaluation)
    assert unknown.status_code == 201, unknown.text
    assert unknown.json()["alert"] == "INDETERMINATE"
    assert client.get(API + "/alerts?kind=REVIEW", headers=analyst).json()["total"] == 1
    with transaction() as db:
        vuln_id = db.scalar(select(Vulnerability.id).where(Vulnerability.cve_id == "CVE-2099-1111"))
        for kind, source, value in [("KEV", "kev", 1), ("CVSS", "nvd", 10)]:
            db.add(Signal(vulnerability_id=vuln_id, kind=kind, source=source, value=Decimal(value)))
    for _ in range(2):
        result = client.post(API + "/risk/evaluate", headers=analyst, json=evaluation)
        assert result.status_code == 201, result.text
        assert result.json()["priority"] == "CRITICAL"
        assert result.json()["result"]["score"] == ["75", "100"]
    assert client.get(API + "/alerts?kind=CONFIRMED", headers=analyst).json()["total"] == 1
    tickets = client.get(API + "/tickets", headers=analyst).json()
    assert tickets["total"] == 1
    ticket_url = f"{API}/tickets/{tickets['items'][0]['id']}"
    assert client.patch(ticket_url, headers=analyst, json={"status": "ANALYSIS"}).status_code == 200
    assert client.post(ticket_url + "/comments", headers=analyst, json={"body": "Review started"}).status_code == 201
    assert len(client.get(ticket_url, headers=analyst).json()["history"]) == 2
    overview = client.get(API + "/overview", headers=analyst).json()
    assert (overview["assets"], overview["associations"], overview["linked_unique_cves"]) == (1, 1, 1)
    assert overview["known_exploited"] == 1
    assert client.delete(f"{API}/assets/{asset_id}", headers=analyst).status_code == 204
    assert client.get(API + "/assets", headers=analyst).json()["total"] == 0


def test_experiment_and_history_permissions(client):
    researcher = login(client, "researcher")
    assert client.get(API + "/assets", headers=researcher).status_code == 403
    run = client.post(API + "/experiments/oracle/run", headers=researcher)
    assert run.status_code == 201, run.text
    assert run.json()["result"]["agreements"] == 111
    row_id = run.json()["id"]
    assert "text/csv" in client.get(f"{API}/experiment-runs/{row_id}/export", headers=researcher).headers["Content-Type"]
    analyst = login(client, "analyst")
    assert client.get(f"{API}/experiment-runs/{row_id}", headers=analyst).status_code == 404
    auditor = login(client, "auditor")
    assert client.get(f"{API}/experiment-runs/{row_id}", headers=auditor).status_code == 200
    assert client.get(API + "/audit-logs/export", headers=auditor).status_code == 200
