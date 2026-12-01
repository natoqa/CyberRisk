"""Independent rational linear feasibility via Fourier–Motzkin."""

from fractions import Fraction as Q

from .policy import Priority


def feasible(rows):
    rows = [(tuple(map(Q, a)), Q(bound), strict) for a, bound, strict in rows]
    if not rows:
        return True
    dimensions = len(rows[0][0])
    if any(len(a) != dimensions for a, _, _ in rows):
        raise ValueError("Inconsistent dimensions")
    for _ in range(dimensions):
        pos = [row for row in rows if row[0][0] > 0]
        neg = [row for row in rows if row[0][0] < 0]
        rest = [(a[1:], d, s) for a, d, s in rows if not a[0]]
        for a, d, s in pos:
            for b, f, t in neg:
                p, n = a[0], -b[0]
                coefficients = tuple(n * x + p * y for x, y in zip(a[1:], b[1:], strict=True))
                rest.append((coefficients, n * d + p * f, s or t))
        rows = rest
    return all(d > 0 if strict else d >= 0 for _, d, strict in rows)


def box(e, v):
    return [((-1, 0), -e[0], False), ((1, 0), e[1], False),
            ((0, -1), -v[0], False), ((0, 1), v[1], False)]


def score_constraints(policy, c, lower, upper):
    offset = policy.criticality * c
    w_e, w_v = policy.epss, policy.cvss
    rows = [((-w_e, -w_v), offset - lower, False)]
    if upper is not None:
        rows.append(((w_e, w_v), upper - offset, True))
    return rows


def alert_constraint(policy, alert):
    return ((-1, 0), -policy.alert, False) if alert else ((1, 0), policy.alert, True)


def oracle(policy):
    labels = {Priority.CRITICAL}
    non_kev = set()
    contradiction = False
    inputs = box((0, 1), (0, policy.vmax))
    for c in policy.levels:
        for label, low, high in policy.bands:
            if feasible(inputs + score_constraints(policy, c, low, high)):
                labels.add(label)
                non_kev.add(label)
        if not contradiction:
            contradiction = feasible(inputs + score_constraints(policy, c, policy.high, None)
                                     + [alert_constraint(policy, False)])
    return {"reachable": [label for label in Priority if label in labels],
            "non_kev": [label for label in Priority if label in non_kev],
            "contradiction": contradiction}
