"""Alert implication with a strict EPSS bound (Proposition 2)."""

from fractions import Fraction as Q

from .scoring import evaluate


def consistency(policy):
    c = policy.levels[-1]
    v = policy.vmax
    intercept = policy.cvss * v + policy.criticality * c
    supremum = policy.epss * policy.alert + intercept
    witness = None
    if policy.high < supremum:
        e_min = max(Q(0), (policy.high - intercept) / policy.epss)
        e = (policy.alert + e_min) / 2
        witness = {"k": 0, "e": e, "v": v, "c": c,
                   "decision": evaluate(0, e, v, c, policy),
                   "reason": "HIGH_OR_CRITICAL_WITHOUT_ALERT"}
    return {"upper_supremum_raw": supremum, "consistent": witness is None,
            "counterexample": witness}
