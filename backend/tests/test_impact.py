from decimal import Decimal

from sqlalchemy import select

from app.core.db import transaction, utcnow
from app.models.operations import Signal, Source, Vulnerability

from test_api import API, _approve, _policy
from conftest import login


def test_exposure_signal_filters_and_version_impact(client):
    admin = login(client)
    accepted = _approve(client, admin, "nominal")
    assert client.post(accepted + "/activate", headers=admin).status_code == 200
    cve = "CVE-2099-4890"
    assert client.post(API + "/vulnerabilities", headers=admin, json={"cve_id": cve}).status_code == 201
    asset = client.post(API + "/assets", headers=admin, json={
        "identifier": "QA-09", "name": "Testing exposure", "kind": "server", "criticality": 5}).json()
    link = client.post(f"{API}/assets/{asset['id']}/vulnerabilities", headers=admin,
                       json={"cve_id": cve, "evidence": "Association test fixture"}).json()
    with transaction() as db:
        key = db.scalar(select(Vulnerability.id).where(Vulnerability.cve_id == cve))
        for name, value in [("KEV", "0"), ("EPSS", "0.6"), ("CVSS", "10")]:
            db.add(Signal(vulnerability_id=key, kind=name, source=name.lower(), value=Decimal(value)))
        source = db.scalar(select(Source).where(Source.name == "kev"))
        source.last_success = utcnow()
        source.synchronized_mode = "live"
    matches = client.get(API + "/vulnerabilities?min_cvss=10&min_epss=0.6&sort=epss", headers=admin)
    assert matches.status_code == 200 and matches.json()["total"] == 1
    assert client.get(API + "/vulnerabilities?min_epss=0.61", headers=admin).json()["total"] == 0
    csv = client.get(API + "/vulnerabilities/export?min_cvss=10", headers=admin)
    assert csv.status_code == 200 and "signals" in csv.text and cve in csv.text
    assessment = client.post(API + "/risk/evaluate", headers=admin,
                             json={"association_id": link["id"]}).json()
    assert assessment["priority"] == "HIGH"
    assert assessment["result"]["score"] == ["40", "40"]
    rows = client.get(API + "/overview", headers=admin).json()
    assert rows["exposure_by_asset"] == [{"asset": "Testing exposure", "count": 1}]
    assert rows["signal_distributions"] == {"epss": [0, 0, 0, 1, 0], "cvss": [0, 0, 0, 0, 1]}
    original = _policy(client, admin, "original")["versions"][0]["id"]
    nominal = _policy(client, admin, "nominal")["versions"][0]["id"]
    comparison = client.post(API + "/policies/compare", headers=admin,
        json={"presets": [], "versions": [original, nominal], "include_asset_impact": True})
    assert comparison.status_code == 200, comparison.text
    impact = comparison.json()["impact"]
    assert impact["evaluated_associations"] == 1 and not impact["truncated"]
    assert impact["policies"][original]["transitions"] == {"HIGH→MEDIUM": 1}
    assert impact["policies"][nominal]["transitions"] == {"HIGH→HIGH": 1}
