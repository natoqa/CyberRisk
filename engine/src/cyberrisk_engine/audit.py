"""Combined audit and admission check for policy activation."""

from .consistency import consistency
from .coverage import geometric_coverage
from .oracle import oracle
from .reachability import reachability
from .robust import synthesize


def audit(policy):
    reachable = reachability(policy)
    alert = consistency(policy)
    independent = oracle(policy)
    coverage = geometric_coverage(policy)
    robustness = synthesize(policy)
    agrees = (reachable["reachable"] == independent["reachable"]
              and reachable["non_kev"] == independent["non_kev"]
              and alert["consistent"] != independent["contradiction"])
    objections = []
    if reachable["unreachable"]:
        objections.append("UNREACHABLE_PRIORITIES")
    if not alert["consistent"]:
        objections.append("ALERT_CONTRADICTION")
    if not agrees:
        objections.append("ORACLE_DISAGREEMENT")
    if policy.rho and not robustness.get("policy_threshold_robust", False):
        objections.append("ROBUSTNESS_REQUIREMENT_FAILED")
    return {"reachability": reachable, "consistency": alert, "coverage": coverage,
            "zero_geometric_coverage_non_kev": [label for label, share in coverage.items() if not share],
            "robustness": robustness, "oracle": independent, "oracle_agrees": agrees,
            "activation_objections": objections}
