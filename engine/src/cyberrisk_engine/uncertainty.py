"""Interval decisions and joint priority/alert feasibility."""

from fractions import Fraction as Q

from .oracle import alert_constraint, box, feasible, score_constraints
from .policy import Alert, ORIGINAL, Priority, rational
from .reachability import reachable_labels
from .scoring import evaluate, validate_known


def signal_interval(value, maximum):
    if value is None:
        return Q(0), Q(maximum)
    if isinstance(value, (tuple, list)):
        if len(value) != 2:
            raise ValueError("A signal interval requires two endpoints")
        low, high = map(rational, value)
    else:
        low = high = rational(value)
    if not 0 <= low <= high <= maximum:
        raise ValueError("Signal interval is outside the policy domain")
    return low, high


def uncertainty(k, e, v, c, policy=ORIGINAL, *, joint=True):
    validate_known(k, c, policy)
    e_bounds = signal_interval(e, 1)
    v_bounds = signal_interval(v, policy.vmax)
    missing = [key for key, value in zip(("KEV", "EPSS", "CVSS", "CRITICALITY"), (k,e,v,c),
                                        strict=True) if value is None]
    needs_review = [key for key in ("KEV", "CRITICALITY") if key in missing]
    alert = Alert.INDETERMINATE
    if k == 1 or e_bounds[0] >= policy.alert:
        alert = Alert.CERTAIN
    elif k == 0 and e_bounds[1] < policy.alert:
        alert = Alert.RULED_OUT
    score = None
    labels = [Priority.CRITICAL] if k == 1 else []
    if not needs_review:
        low = evaluate(k, e_bounds[0], v_bounds[0], c, policy)
        high = evaluate(k, e_bounds[1], v_bounds[1], c, policy)
        score = (low.score, high.score)
        if k == 0:
            labels = reachable_labels(policy, [score])
    states = None
    if joint:
        if k == 1:
            states = [(Priority.CRITICAL, True)]
        elif not needs_review:
            inputs = box(e_bounds, v_bounds)
            states = [(label, flagged) for label, low, high in policy.bands
                      if label in labels for flagged in (False, True)
                      if feasible(inputs + score_constraints(policy, c, low, high)
                                  + [alert_constraint(policy, flagged)])]
    guidance = {"KEV": "VERIFY_SOURCE_SYNC", "CRITICALITY": "VERIFY_ASSET_INVENTORY",
                "EPSS": "COMPLETE_EPSS_SIGNAL", "CVSS": "COMPLETE_CVSS_SIGNAL"}
    return {"score": score, "possible_priorities": labels,
            "conclusive_priority": labels[0] if len(labels) == 1 else None,
            "alert": alert, "missing": missing, "requires_review": needs_review,
            "review_actions": [guidance[key] for key in missing], "joint": states}
