"""Scoring and independent alert evaluation (article equations 1–2)."""

from dataclasses import dataclass
from fractions import Fraction as Q

from .policy import ORIGINAL, Policy, Priority, rational


@dataclass(frozen=True, slots=True)
class Decision:
    score: Q
    priority: Priority
    alert: bool
    contributions: dict[str, Q]


def priority(k, score, medium, high, critical):
    if k or score >= critical:
        return Priority.CRITICAL
    if score >= high:
        return Priority.HIGH
    if score >= medium:
        return Priority.MEDIUM
    return Priority.LOW


def validate_known(k, c, policy):
    if k is not None and (type(k) is not int or k not in (0, 1)):
        raise ValueError("KEV must be 0, 1 or unknown")
    if c is not None and (type(c) is not int or c not in policy.levels):
        raise ValueError("Criticality is outside the policy domain")


def evaluate(k: int, e, v, c: int, policy: Policy = ORIGINAL):
    validate_known(k, c, policy)
    if k is None or c is None:
        raise ValueError("Scoring requires verified KEV and criticality")
    e, v = rational(e), rational(v)
    if not 0 <= e <= 1 or not 0 <= v <= policy.vmax:
        raise ValueError("EPSS or CVSS is outside the policy domain")
    parts = dict(kev=policy.kev * k, epss=policy.epss * e, cvss=policy.cvss * v,
                 criticality=policy.criticality * c)
    score = min(policy.cap, sum(parts.values()))
    return Decision(score, priority(k, score, policy.medium, policy.high, policy.critical),
                    bool(k or e >= policy.alert), parts)
