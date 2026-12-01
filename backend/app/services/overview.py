"""Operational aggregates derived from the latest evaluation per association."""

from sqlalchemy import func, select

from cyberrisk_engine.policy import rational

from ..models.operations import Asset


def signal_distributions(inputs):
    epss = [0] * 5
    cvss = [0] * 5
    for item in inputs:
        if item["e"] is not None:
            epss[min(4, int(rational(item["e"]) * 5))] += 1
        if item["v"] is not None:
            cvss[min(4, int(rational(item["v"]) / 2))] += 1
    return {"epss": epss, "cvss": cvss}


def exposure_by_asset(db, links):
    count = func.count(links.c.id).label("count")
    query = select(Asset.name, count).join(links, links.c.asset_id == Asset.id).group_by(
        Asset.id, Asset.name).order_by(count.desc(), Asset.name).limit(12)
    return [{"asset": name, "count": total} for name, total in db.execute(query)]
