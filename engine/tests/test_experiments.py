from fractions import Fraction as Q
import unittest

from cyberrisk_engine.experiments import baseline, boundaries, factorial, missing, oracle_comparison, sensitivity
from cyberrisk_engine.policy import Priority


class Reproduction(unittest.TestCase):
    def test_baseline(self):
        result = baseline()
        self.assertEqual(result["states"], 102010)
        self.assertEqual(list(result["original"].values()), [33405, 17600, 0, 51005])
        self.assertEqual(list(result["nominal"].values()), [33405, 14483, 3117, 51005])
        self.assertEqual(result["transitions"], {"MEDIUM→HIGH": 3117})
        self.assertTrue(result["score_order_and_alert_invariant"])
        self.assertEqual([r["high"] for r in result["thresholds"]], [8934, 5609, 3117, 523, 1, 0])
        self.assertEqual([r["high_without_alert"] for r in result["thresholds"]], [85, 0, 0, 0, 0, 0])
        self.assertEqual([r["geometric_coverage"] for r in result["thresholds"]],
                         [Q(43, 250), Q(107, 1000), Q(22, 375), Q(7, 750), 0, 0])

    def test_factorial(self):
        result = factorial()
        self.assertEqual(tuple(result[key] for key in
                               ("configurations", "states", "agreements", "unreachable",
                                "contradictions", "valid")), (24, 1224120, 24, 6, 14, 4))

    def test_boundary_cases(self):
        result = {row["case"]: row for row in boundaries()}
        self.assertEqual(len(result), 6)
        self.assertIn(Priority.MEDIUM, result["gap"]["envelope"])
        self.assertNotIn(Priority.MEDIUM, result["gap"]["analytic"]["reachable"])
        self.assertTrue(result["near_alert"]["analytic"]["contradiction"])
        self.assertFalse(result["near_alert"]["grid"]["contradiction"])
        self.assertIn(Priority.MEDIUM, result["narrow_band"]["analytic"]["reachable"])
        self.assertNotIn(Priority.MEDIUM, result["narrow_band"]["grid"]["reachable"])
        self.assertEqual(result["narrow_band"]["witness"].score, Q("2.015"))

    def test_oracle_agreement(self):
        result = oracle_comparison()
        self.assertEqual((result["instances"], result["agreements"]), (111, 111))
        self.assertEqual([row["agreements"] for row in result["groups"]], [24, 6, 81])

    def test_missing(self):
        result = missing()
        self.assertEqual((result["states"], result["complete"], result["incomplete"]),
                         (104040, 102010, 2030))
        self.assertEqual([r["ambiguous_priorities"] for r in result["patterns"]], [0, 325, 478, 5])
        self.assertEqual([r["indeterminate_alerts"] for r in result["patterns"]], [0, 0, 505, 5])

    def test_weighted_and_robust_coverage(self):
        result = sensitivity()
        rows = [row for row in result["weighted_coverage"] if row["threshold"] == 40]
        self.assertEqual([row["total_mass"] for row in rows],
                         [51005, 2601255, 2601255, 153015, 505, 505])
        self.assertEqual(min(row["coverage"] for row in rows), 0)
        self.assertEqual(max(row["coverage"] for row in rows), Q(80, 505))
        self.assertEqual([row["optimal_threshold"] for row in result["robustness"]],
                         list(map(Q, ("43.75", "43.4375", "43.125", "42.875"))) + [None, None])
