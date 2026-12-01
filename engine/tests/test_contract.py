from dataclasses import replace
from fractions import Fraction as Q
import unittest

from cyberrisk_engine import NOMINAL, ORIGINAL, ROBUST, Policy
from cyberrisk_engine.audit import audit
from cyberrisk_engine.consistency import consistency
from cyberrisk_engine.coverage import geometric_coverage
from cyberrisk_engine.oracle import feasible, oracle
from cyberrisk_engine.policy import Alert, Priority, exact, rational
from cyberrisk_engine.reachability import reachability, union
from cyberrisk_engine.robust import synthesize
from cyberrisk_engine.scoring import evaluate
from cyberrisk_engine.uncertainty import uncertainty


class PolicyContract(unittest.TestCase):
    def test_scoring_and_alert(self):
        cases = [
            (0, 0, 0, 1, 2, Priority.LOW, False),
            (0, "0.8", 6, 1, 31, Priority.MEDIUM, True),
            (0, 1, 10, 5, 50, Priority.MEDIUM, True),
            (0, "0.5", 0, 1, Q("14.5"), Priority.LOW, True),
            (1, 0, 0, 1, 52, Priority.CRITICAL, True),
            (1, 1, 10, 5, 100, Priority.CRITICAL, True),
        ]
        for k, e, v, c, score, label, alert in cases:
            d = evaluate(k, e, v, c)
            self.assertEqual((d.score, d.priority, d.alert), (score, label, alert))
            self.assertEqual(sum(d.contributions.values()), score)
        self.assertEqual(evaluate(0, "0.6", 10, 5, NOMINAL).priority, Priority.HIGH)
        self.assertEqual(evaluate(0, "0.8", 0, 5).priority, Priority.MEDIUM)
        capped = replace(ORIGINAL, cap=80, kev=200)
        self.assertEqual(evaluate(1, 1, 10, 5, capped).score, 80)

    def test_validation_and_serialization(self):
        self.assertEqual(Policy.from_mapping({"levels": [5, 1], "high": "345/8"}).levels, (1, 5))
        for kw in ({"levels": []}, {"levels": [0]}, {"levels": [1, 1]},
                   {"medium": 60}, {"epss": 0}, {"alert": 1}, {"vmax": 11}, {"rho": 1}):
            with self.subTest(**kw), self.assertRaises(ValueError):
                Policy(**kw)
        for bad in (False, 0.5, "1e-3", "1/0", "x", "1" * 81):
            with self.assertRaises(ValueError):
                rational(bad)
        for inputs in ((2, 0, 0, 1), (0, 0, 0, 6), (0, -1, 0, 1),
                       (0, 1, 11, 1), (None, 0, 0, 1)):
            with self.assertRaises(ValueError):
                evaluate(*inputs)
        self.assertEqual(exact([Q(-1, 8), Q(1, 3), Q(27)]), ["-0.125", "1/3", "27"])
        with self.assertRaises(ValueError):
            Policy.from_mapping({"foo": 1})

    def test_reachability_and_current_policy_gate(self):
        result = reachability(ORIGINAL)
        self.assertEqual(result["intervals_raw"], [(2, 50)])
        self.assertEqual(result["max_non_kev"], 50)
        self.assertEqual(result["unreachable"], [Priority.HIGH])
        self.assertIn(Priority.CRITICAL, result["reachable"])
        self.assertNotIn(Priority.CRITICAL, result["non_kev"])
        p = replace(ORIGINAL, epss=5, cvss=1, criticality=20, medium=36, high=39)
        result = reachability(p)
        self.assertIn((35, 40), result["gaps_open"])
        self.assertGreater(result["max_non_kev_raw"], result["max_non_kev"])
        self.assertIn(Priority.CRITICAL, result["non_kev"])
        self.assertEqual(result["unreachable"], [Priority.MEDIUM])
        self.assertEqual(union([(9, 11), (1, 4), (4, 9)]), [(1, 11)])
        self.assertEqual(audit(ORIGINAL)["activation_objections"], ["UNREACHABLE_PRIORITIES"])
        self.assertEqual(audit(NOMINAL)["activation_objections"], [])
        self.assertEqual(audit(ROBUST)["activation_objections"], [])
        self.assertEqual(audit(replace(ROBUST, high=40))["activation_objections"],
                         ["ROBUSTNESS_REQUIREMENT_FAILED"])
        top_only = replace(ORIGINAL, high=50)
        self.assertIn(Priority.HIGH, reachability(top_only)["reachable"])
        self.assertEqual(geometric_coverage(top_only)[Priority.HIGH], 0)

    def test_consistency_supremum_and_exact_witness(self):
        self.assertTrue(consistency(replace(ORIGINAL, high="37.5"))["consistent"])
        result = consistency(replace(ORIGINAL, high="37.49"))
        witness = result["counterexample"]
        self.assertEqual(result["upper_supremum_raw"], Q("37.5"))
        self.assertEqual((witness["e"], witness["decision"].score), (Q("0.4998"), Q("37.495")))
        self.assertFalse(witness["decision"].alert)
        self.assertEqual(witness["decision"].priority, Priority.HIGH)

    def test_robust_conditions_and_boundaries(self):
        solution = synthesize(ROBUST)
        self.assertEqual((solution["L"], solution["B"], solution["optimal_threshold"],
                          solution["slack"]), (Q("41.25"), 45, Q("43.125"), Q("1.875")))
        self.assertFalse(solution["positive_interval"]["upper_closed"])
        self.assertTrue(solution["positive_interval"]["lower_closed"])
        self.assertEqual(solution["tolerance_alert_vs_coverage"], Q(1, 7))
        self.assertTrue(synthesize(replace(ROBUST, high="41.25"))["policy_threshold_robust"])
        self.assertFalse(synthesize(replace(ROBUST, high=45))["policy_threshold_robust"])
        limit = synthesize(ROBUST, "1/7")
        self.assertEqual(limit["reachable_interval"]["lower"], Q(300, 7))
        self.assertIsNone(limit["positive_interval"])
        self.assertIsNone(synthesize(ROBUST, "0.15")["reachable_interval"])
        p = replace(ORIGINAL, epss=5, cvss=1, criticality=20)
        self.assertIn("DISCONNECTED_NON_KEV_DOMAIN", synthesize(p)["reasons"])
        with self.assertRaises(ValueError):
            synthesize(p, "-1/100")

    def test_uncertainty_joint_feasibility_and_unknown_inputs(self):
        result = uncertainty(0, None, 10, 5, NOMINAL)
        self.assertEqual(result["score"], (25, 50))
        self.assertEqual(result["possible_priorities"], [Priority.LOW, Priority.MEDIUM, Priority.HIGH])
        self.assertEqual(result["alert"], Alert.INDETERMINATE)
        self.assertNotIn((Priority.HIGH, False), result["joint"])
        self.assertNotIn((Priority.LOW, True), result["joint"])
        self.assertEqual(uncertainty(1, None, None, None)["alert"], Alert.CERTAIN)
        self.assertEqual(uncertainty(1, None, None, None)["conclusive_priority"], Priority.CRITICAL)
        self.assertIsNone(uncertainty(None, 0, 10, 5)["score"])
        self.assertIsNone(uncertainty(0, 0, 10, None)["joint"])
        self.assertEqual(uncertainty(0, 0, None, 5)["alert"], Alert.RULED_OUT)
        self.assertEqual(uncertainty(0, "0.5", None, 5)["alert"], Alert.CERTAIN)
        for bounds in (["1/2"], [1, 0], [-1, 0], [0, 2]):
            with self.assertRaises(ValueError):
                uncertainty(0, bounds, 10, 5)

    def test_oracle_strict_and_non_strict(self):
        self.assertTrue(feasible([]))
        self.assertTrue(feasible([((1,), 1, False), ((-1,), -1, False)]))
        self.assertFalse(feasible([((1,), 1, True), ((-1,), -1, False)]))
        self.assertFalse(feasible([((0,), 0, True)]))
        self.assertTrue(feasible([((1,), -1, True)]))
        with self.assertRaises(ValueError):
            feasible([((1, 1), 0, True), ((1,), 0, True)])
        self.assertEqual(oracle(ORIGINAL)["reachable"], reachability(ORIGINAL)["reachable"])

    def test_metamorphic_properties(self):
        order = list(Priority)
        variants = (ORIGINAL, NOMINAL, ROBUST)
        for policy in variants:
            for samples in ([(0, e, 5, 3) for e in ("0", "0.1", "0.5", "1")],
                            [(0, "0.7", v, 3) for v in range(11)],
                            [(0, "0.9", 8, c) for c in range(1, 6)]):
                actual = [order.index(evaluate(*sample, policy).priority) for sample in samples]
                self.assertEqual(actual, sorted(actual))
            for c in policy.levels:
                d = evaluate(1, 0, 0, c, policy)
                self.assertEqual((d.priority, d.alert), (Priority.CRITICAL, True))
            narrow = uncertainty(0, ["0.2", "0.5"], [2, 5], 3, policy)
            wide = uncertainty(0, [0, 1], [0, 10], 3, policy)
            self.assertTrue(set(narrow["joint"]).issubset(wide["joint"]))
        for e in ("0", "0.4", "0.5", "1"):
            outcomes = {(d.score, d.alert) for policy in variants
                        for d in [evaluate(0, e, 10, 5, policy)]}
            self.assertEqual(len(outcomes), 1)
