"""Robust synthesis for a box of independent relative weight changes."""

from itertools import product

from .policy import rational


def _domain(policy, scales):
    e_scale, v_scale, c_scale = scales
    e = policy.epss * e_scale
    v = policy.cvss * v_scale * policy.vmax
    c = policy.criticality * c_scale
    return e * policy.alert + v + c * policy.levels[-1], e + v + c * policy.levels[-1]


def synthesize(policy, rho=None):
    rho = policy.rho if rho is None else rational(rho)
    if not 0 <= rho < 1:
        raise ValueError("Perturbation must be in [0,1)")
    lower_factor, upper_factor = 1 - rho, 1 + rho
    _, min_max = _domain(policy, (lower_factor,) * 3)
    lower, max_max = _domain(policy, (upper_factor,) * 3)
    max_min = policy.criticality * policy.levels[0] * upper_factor
    min_width = (policy.epss + policy.cvss * policy.vmax) * lower_factor
    reasons = []
    if any(policy.criticality * (b - a) * upper_factor > min_width
           for a, b in zip(policy.levels, policy.levels[1:])):
        reasons.append("DISCONNECTED_NON_KEV_DOMAIN")
    if not max_min < policy.medium < min_max:
        reasons.append("MEDIUM_OUTSIDE_REQUIRED_INTERIOR")
    if not max_max < policy.critical:
        reasons.append("MAXIMUM_REACHES_CRITICAL_THRESHOLD")
    if reasons:
        return {"applicable": False, "rho": rho, "reasons": reasons}

    # m < b < B <= M < h holds throughout the box once the checks pass.
    bottom = max(lower, policy.medium)
    bottom_closed = lower > policy.medium
    reachable = None
    positive = None
    if bottom < min_max or (bottom == min_max and bottom_closed):
        reachable = {"lower": bottom, "upper": min_max,
                     "lower_closed": bottom_closed, "upper_closed": True}
    if bottom < min_max:
        positive = {"lower": bottom, "upper": min_max,
                    "lower_closed": bottom_closed, "upper_closed": False}

    midpoint_valid = policy.medium < lower < min_max < policy.critical
    factors = (lower_factor, upper_factor)
    vertices = []
    for scales in product(dict.fromkeys(factors), repeat=3):
        u, m = _domain(policy, scales)
        vertices.append({"factors": scales, "u": u, "m": m,
                         "policy_threshold_feasible": u <= policy.high <= m})
    nominal_u, nominal_m = _domain(policy, (1, 1, 1))
    return {"applicable": True, "rho": rho, "L": lower, "B": min_max,
            "reachable_interval": reachable, "positive_interval": positive,
            "optimal_threshold": (lower + min_max) / 2 if midpoint_valid else None,
            "slack": (min_max - lower) / 2 if midpoint_valid else None,
            "policy_threshold_robust": bool(positive and lower <= policy.high < min_max),
            "tolerance_alert_vs_coverage": (nominal_m - nominal_u) / (nominal_m + nominal_u),
            "vertices": vertices}
