"""Closed intervals and half-open priority bands (Proposition 1)."""

from fractions import Fraction as Q

from .policy import Priority
from .scoring import evaluate


def intervals(policy):
    width = policy.epss + policy.cvss * policy.vmax
    return [(c * policy.criticality, c * policy.criticality + width)
            for c in policy.levels]


def union(ranges):
    merged = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
        else:
            merged.append((low, high))
    return merged


def intersects(low, high, lower, upper):
    return high >= lower and (upper is None or low < upper)


def reachable_labels(policy, ranges):
    return [label for label, lower, upper in policy.bands
            if any(intersects(low, high, lower, upper) for low, high in ranges)]


def reachability(policy):
    per_level = intervals(policy)
    merged = union(per_level)
    non_kev = reachable_labels(policy, merged)
    witnesses = {}
    for label, lower, upper in policy.bands:
        for c, (low, high) in zip(policy.levels, per_level, strict=True):
            if intersects(low, high, lower, upper):
                target = max(low, lower) - low
                e = min(Q(1), target / policy.epss)
                v = (target - policy.epss * e) / policy.cvss
                witnesses[label] = {"k": 0, "e": e, "v": v, "c": c,
                                    "decision": evaluate(0, e, v, c, policy)}
                break
    labels = [label for label in Priority if label in non_kev or label == Priority.CRITICAL]
    c = policy.levels[0]
    witnesses.setdefault(Priority.CRITICAL, {"k": 1, "e": Q(0), "v": Q(0), "c": c,
                                             "decision": evaluate(1, 0, 0, c, policy)})
    return {
        "per_criticality": dict(zip(policy.levels, per_level, strict=True)),
        "intervals_raw": merged,
        "intervals_scored": union((min(policy.cap, a), min(policy.cap, b)) for a, b in merged),
        "gaps_open": [(a[1], b[0]) for a, b in zip(merged, merged[1:])],
        "max_non_kev_raw": merged[-1][1],
        "max_non_kev": min(policy.cap, merged[-1][1]),
        "bands": policy.bands,
        "non_kev": non_kev,
        "reachable": labels,
        "unreachable": [label for label in Priority if label not in labels],
        "witnesses": witnesses,
    }
