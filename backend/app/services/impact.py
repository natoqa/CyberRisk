"""Evaluate version impact from saved association inputs and their provenance."""

from collections import Counter

from sqlalchemy import func, select

from cyberrisk_engine.policy import rational
from cyberrisk_engine.uncertainty import uncertainty

from ..models.operations import Asset, AssetVulnerability
from ..models.policy import Assessment

MAX_ASSOCIATIONS = 3000


def impact(db, policies):
    ranked = select(Assessment, func.row_number().over(
        partition_by=Assessment.association_id,
        order_by=(Assessment.created_at.desc(), Assessment.id.desc())).label("position")
        ).join(AssetVulnerability, AssetVulnerability.id == Assessment.association_id
               ).join(Asset, Asset.id == AssetVulnerability.asset_id
                      ).where(Asset.archived.is_(False)).subquery()
    latest = list(db.execute(select(ranked.c.priority, ranked.c.inputs)
                             .where(ranked.c.position == 1)
                             .order_by(ranked.c.created_at.desc(), ranked.c.id.desc())
                             .limit(MAX_ASSOCIATIONS + 1)))
    output = {}
    for key, policy in policies.items():
        priorities, transitions = Counter(), Counter()
        outside = 0
        for previous, saved in latest[:MAX_ASSOCIATIONS]:
            c = saved.get("inventory_criticality", saved["c"])
            value = saved["v"]
            if c is not None and c not in policy.levels or value is not None and rational(value) > policy.vmax:
                outside += 1
                continue
            results = uncertainty(saved["k"], saved["e"], value, c, policy, joint=False)
            before, after = previous or "UNKNOWN", results["conclusive_priority"] or "UNKNOWN"
            priorities[after] += 1
            transitions[before + "→" + after] += 1
        output[key] = {"classifications": dict(priorities), "transitions": dict(transitions),
                       "outside_policy_domain": outside}
    return {"evaluated_associations": min(MAX_ASSOCIATIONS, len(latest)),
            "truncated": len(latest) > MAX_ASSOCIATIONS, "policies": output}
