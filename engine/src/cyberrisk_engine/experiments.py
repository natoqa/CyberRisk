"""Deterministic reproductions of the four algorithms in the V7 article."""

from collections import Counter
from dataclasses import replace
from fractions import Fraction as Q
from itertools import product
from math import lcm

from .consistency import consistency
from .coverage import geometric_coverage
from .oracle import oracle
from .policy import NOMINAL, ORIGINAL, ROBUST, Priority
from .reachability import intervals, reachability, reachable_labels
from .robust import synthesize
from .scoring import evaluate, priority

POINTS = range(101)


def grid(policy, kev=(0,)):
    """Compile grid steps to one integer scale, preserving every comparison."""
    coefficients = (policy.kev, policy.epss / 100, policy.cvss * policy.vmax / 100,
                    policy.criticality, policy.cap, policy.medium, policy.high, policy.critical)
    scale = lcm(*(value.denominator for value in coefficients))
    wk, we, wv, wc, cap, b, t, h = [int(value * scale) for value in coefficients]
    alarm = policy.alert * 100
    for k, c, i, j in product(kev, policy.levels, POINTS, POINTS):
        score = min(cap, wk * k + we * i + wv * j + wc * c)
        yield k, i, j, c, score, scale, priority(k, score, b, t, h), bool(k or i >= alarm)


def grid_audit(policy):
    seen = {Priority.CRITICAL}
    contradiction = False
    states = 0
    for _, _, _, _, _, _, label, alert in grid(policy):
        seen.add(label)
        contradiction |= label in (Priority.HIGH, Priority.CRITICAL) and not alert
        states += 1
    return {"reachable": [label for label in Priority if label in seen],
            "contradiction": contradiction, "states": states}


def baseline():
    a, b, transitions = Counter(), Counter(), Counter()
    invariant = True
    for first, second in zip(grid(ORIGINAL, (0, 1)), grid(NOMINAL, (0, 1)), strict=True):
        a[first[6]] += 1
        b[second[6]] += 1
        invariant &= Q(first[4], first[5]) == Q(second[4], second[5]) and first[7] == second[7]
        if first[6] != second[6]:
            transitions[first[6] + "→" + second[6]] += 1
    sensitivity = []
    for t in (Q(35), Q(75, 2), Q(40), Q(45), Q(50), Q(55)):
        candidate = replace(ORIGINAL, high=t)
        high_count = no_alert = total = 0
        for _, _, _, _, _, _, label, alert in grid(candidate):
            high_count += label == Priority.HIGH
            no_alert += label == Priority.HIGH and not alert
            total += 1
        sensitivity.append({"threshold": t, "high": high_count, "grid_coverage": Q(high_count, total),
                            "high_without_alert": no_alert,
                            "geometric_coverage": geometric_coverage(candidate)[Priority.HIGH]})
    return {"states": a.total(), "original": {p: a[p] for p in Priority},
            "nominal": {p: b[p] for p in Priority}, "transitions": dict(transitions),
            "score_order_and_alert_invariant": invariant, "thresholds": sensitivity}


def factorial_configurations():
    return [replace(ORIGINAL, epss=e, cvss=v, criticality=c, high=t)
            for e, v, c, t in product((5, 25), (1, 2), (2, 20), (35, 40, 55))]


def _analytical(policy):
    return {"reachable": reachability(policy)["reachable"],
            "contradiction": not consistency(policy)["consistent"]}


def factorial():
    rows = []
    for policy in factorial_configurations():
        analytic = _analytical(policy)
        enumerated = grid_audit(policy)
        rows.append({"policy": policy, **analytic, "states": enumerated["states"],
                     "agrees": all(analytic[key] == enumerated[key] for key in analytic)})
    return {"configurations": len(rows), "states": sum(row["states"] for row in rows),
            "agreements": sum(row["agrees"] for row in rows),
            "unreachable": sum(len(row["reachable"]) < 4 for row in rows),
            "contradictions": sum(row["contradiction"] for row in rows),
            "valid": sum(len(row["reachable"]) == 4 and not row["contradiction"] for row in rows),
            "cases": rows}


def boundary_configurations():
    return [
        ("original", ORIGINAL, None),
        ("nominal", NOMINAL, None),
        ("gap", replace(ORIGINAL, epss=5, cvss=1, criticality=20, medium=36, high=39), None),
        ("near_alert", replace(ORIGINAL, high=Q("37.49")), (0, Q("0.4998"), 10, 5)),
        ("maximum", replace(ORIGINAL, high=50), (0, 1, 10, 5)),
        ("narrow_band", replace(ORIGINAL, medium=Q("2.01"), high=Q("2.02")),
         (0, Q("0.0006"), 0, 1)),
    ]


def boundaries():
    rows = []
    for key, policy, case in boundary_configurations():
        analytical = _analytical(policy)
        from_start, to_end = intervals(policy)[0][0], intervals(policy)[-1][1]
        envelope = reachable_labels(policy, [(from_start, to_end)])
        envelope = [p for p in Priority if p in envelope or p == Priority.CRITICAL]
        rows.append({"case": key, "policy": policy, "analytic": analytical,
                     "envelope": envelope, "grid": grid_audit(policy), "oracle": oracle(policy),
                     "witness": evaluate(*case, policy) if case else None,
                     "witness_inputs": case})
    return rows


def oracle_configurations():
    extra = [replace(ORIGINAL, epss=e, cvss=v, criticality=c, high=t)
             for e, v, c, t in product((1, 10, 25), (Q("0.1"), Q("1.5"), 3), (1, 7, 20),
                                       (Q("30.01"), Q("37.49"), Q("79.99")))]
    return {"factorial": factorial_configurations(),
            "boundary": [policy for _, policy, _ in boundary_configurations()], "rational": extra}


def oracle_comparison():
    cases = []
    groups = []
    for key, group in oracle_configurations().items():
        for policy in group:
            analytical = _analytical(policy)
            independent = oracle(policy)
            agrees = all(analytical[name] == independent[name] for name in analytical)
            cases.append({"group": key, "policy": policy, "agrees": agrees,
                          "analytic": analytical, "oracle": independent})
        groups.append({"group": key, "instances": len(group),
                       "agreements": sum(row["agrees"] for row in cases if row["group"] == key)})
    return {"instances": len(cases), "agreements": sum(row["agrees"] for row in cases),
            "groups": groups, "cases": cases}


def missing_cases():
    # Article Algorithm 1, specialized to NOMINAL and its exact hundredth-point grid.
    for me, mv in product((False, True), repeat=2):
        ei = (0,) if me else POINTS
        vj = (0,) if mv else POINTS
        for k, i, j, c in product((0, 1), ei, vj, NOMINAL.levels):
            raw = 5000 * k + 25 * i + 15 * j + 200 * c
            low = min(10000, raw)
            high = min(10000, raw + 2500 * me + 1500 * mv)
            a, b = priority(k, low, 3000, 4000, 8000), priority(k, high, 3000, 4000, 8000)
            yield {"k": k, "e": None if me else Q(i, 100), "v": None if mv else Q(j, 10),
                   "c": c, "missing_e": me, "missing_v": mv, "low": Q(low, 100),
                   "high": Q(high, 100), "ambiguous_priority": a != b,
                   "indeterminate_alert": bool(me and not k)}


def missing():
    by_pattern = {(me, mv): Counter() for me, mv in product((False, True), repeat=2)}
    for row in missing_cases():
        counts = by_pattern[row["missing_e"], row["missing_v"]]
        counts["states"] += 1
        counts["ambiguous_priorities"] += row["ambiguous_priority"]
        counts["indeterminate_alerts"] += row["indeterminate_alert"]
    return {"states": sum(row["states"] for row in by_pattern.values()),
            "complete": by_pattern[False, False]["states"],
            "incomplete": sum(row["states"] for key, row in by_pattern.items() if any(key)),
            "patterns": [{"missing_e": me, "missing_v": mv, **counts}
                         for (me, mv), counts in by_pattern.items()]}


def sensitivity():
    thresholds = (Q(75, 2), Q(40), ROBUST.high, Q(45), Q(50))
    measures = ("uniform", "low_epss", "high_epss", "high_criticality",
                "positive_dependence", "negative_dependence")
    masses = [0] * len(measures)
    high = [[0] * len(thresholds) for _ in measures]
    scaled_thresholds = {}
    for _, i, j, c, score, scale, _, _ in grid(NOMINAL):
        if scale not in scaled_thresholds:
            scaled_thresholds[scale] = [t * scale for t in thresholds]
        weights = (1, 101-i, i+1, c, int(i == j), int(i+j == 100))
        passing = [n for n, t in enumerate(scaled_thresholds[scale]) if score >= t]
        for n, mass in enumerate(weights):
            masses[n] += mass
            for k in passing:
                high[n][k] += mass
    rows = [{"measure": name, "threshold": t, "total_mass": masses[n], "high_mass": high[n][k],
             "coverage": Q(high[n][k], masses[n])}
            for n, name in enumerate(measures) for k, t in enumerate(thresholds)]
    sensitivity_rows = [synthesize(NOMINAL, rho) for rho in
                        (Q(0), Q("0.05"), Q("0.10"), Q("0.14"), Q(1, 7), Q("0.15"))]
    return {"weighted_coverage": rows, "robustness": sensitivity_rows}


EXPERIMENTS = {"baseline": baseline, "factorial": factorial, "boundaries": boundaries,
               "oracle": oracle_comparison, "missing": missing, "sensitivity": sensitivity}
