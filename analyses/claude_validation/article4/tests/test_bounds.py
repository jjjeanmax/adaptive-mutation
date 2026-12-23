"""Unit tests of the bound rules and of the exact binomial limits (no data needed)."""
import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bounds as B


class Envelope(unittest.TestCase):
    cols = [[0, 2, 1], [3.0, 4.0, 2.0], [50.0, 97.0, 60.0], [0.04, 0.08, 0.06]]

    def test_v1_matches_runner_rule(self):
        self.assertEqual(B.envelope(self.cols, "aE", "v1"), [3, 1.25 * 4.0 + 2, 100, 1.25 * .08 + .01])

    def test_v2_matches_runner_rule(self):
        self.assertEqual(B.envelope(self.cols, "aS", "v2"), [4, max(10, 1.5 * 4.0 + 5), 100, max(.15, 1.5 * .08 + .02)])

    def test_keep_has_zero_readiness(self):
        self.assertEqual(B.envelope(self.cols, "a0", "v1")[3], 0)
        self.assertEqual(B.envelope(self.cols, "a0", "v2")[3], 0)

    def test_v2_floors(self):
        low = [[0], [1.0], [10.0], [0.01]]
        self.assertEqual(B.envelope(low, "aE", "v2"), [2, 10, 100, .15])

    def test_unknown_rule_is_an_error(self):
        with self.assertRaises(ValueError):
            B.envelope(self.cols, "aE", "v3")

    def test_empty_calibration_is_an_error(self):
        with self.assertRaises(ValueError):
            B.envelope([[], [], [], []], "aE", "v1")


class FixedMargin(unittest.TestCase):
    def test_mean_and_last(self):
        cols = [[1, 3], [2.0, 4.0], [10.0, 30.0], [0.0, 0.2]]
        self.assertEqual(B.fixed_margin(cols, .5, "mean"), [3.0, 4.5, 30.0, 0.15000000000000002])
        self.assertEqual(B.fixed_margin(cols, .5, "last"), [4.5, 6.0, 45.0, 0.30000000000000004])

    def test_unknown_base_is_an_error(self):
        with self.assertRaises(ValueError):
            B.fixed_margin([[1]], .5, "median")


class Conformal(unittest.TestCase):
    def test_rank(self):
        self.assertEqual(B.conformal_rank(12, .90), 12)      # ceil(13 * 0.9) = 12: the maximum
        self.assertIsNone(B.conformal_rank(12, .95))         # ceil(13 * 0.95) = 13 > 12
        self.assertIsNone(B.conformal_rank(6, .90))
        self.assertEqual(B.conformal_rank(19, .95), 19)
        self.assertEqual(B.conformal_rank(9, .90), 9)
        self.assertEqual(B.conformal_rank(20, .90), 19)
        self.assertEqual(B.conformal_rank(99, .95), 95)

    def test_quantile(self):
        values = list(range(20, 0, -1))
        self.assertEqual(B.conformal_quantile(values, .90), 19)
        self.assertTrue(math.isinf(B.conformal_quantile(values[:12], .95)))

    def test_smallest_calibration(self):
        self.assertEqual(B.min_calibration(.90), 9)
        self.assertEqual(B.min_calibration(.95), 19)
        self.assertEqual(B.min_calibration(1 - .05 / 4), 79)

    def test_joint_score_bound(self):
        cols = [[0] * 9, [float(i) for i in range(1, 10)], [10.0] * 9, [0.0] * 9]
        u = B.conformal_joint(cols, .90, scale=(20, 100, 100, .75))
        self.assertEqual(u, [0.1 * 20, 0.1 * 100, 0.1 * 100, 0.1 * .75])   # the CPU share 10/100 dominates

    def test_finite_sample_validity_by_enumeration(self):
        # For exchangeable distinct values the bound of rank k covers the next value in k of n+1 orderings.
        n, level = 9, .90
        k = B.conformal_rank(n, level)
        values = list(range(n + 1))
        covered = sum(1 for test in values
                      if test <= sorted(v for v in values if v != test)[k - 1])
        self.assertGreaterEqual(covered / (n + 1), level)


class Binomial(unittest.TestCase):
    def test_closed_forms(self):
        self.assertAlmostEqual(B.cp_lower(18, 18), .05 ** (1 / 18), places=9)
        self.assertAlmostEqual(B.cp_upper(0, 10, .975), 1 - .025 ** (1 / 10), places=9)
        self.assertEqual(B.cp_lower(0, 10), 0.0)
        self.assertEqual(B.cp_upper(10, 10), 1.0)

    def test_known_interval(self):
        lo, hi = B.clopper_pearson(5, 10)
        self.assertAlmostEqual(lo, 0.187086, places=5)
        self.assertAlmostEqual(hi, 0.812914, places=5)

    def test_against_scipy_when_available(self):
        try:
            from scipy.stats import beta
        except ImportError:
            self.skipTest("scipy is not installed")
        for k, n in ((937, 990), (58, 60), (149, 162), (1, 12), (11, 12), (507, 540)):
            lo, hi = B.clopper_pearson(k, n)
            self.assertAlmostEqual(lo, beta.ppf(.025, k, n - k + 1), places=8)
            self.assertAlmostEqual(hi, beta.ppf(.975, k + 1, n - k), places=8)
            self.assertAlmostEqual(B.cp_lower(k, n), beta.ppf(.05, k, n - k + 1), places=8)

    def test_cdf_tails_agree(self):
        for k in range(0, 30):
            direct = sum(math.comb(30, i) * .3 ** i * .7 ** (30 - i) for i in range(k + 1))
            self.assertAlmostEqual(B.binom_cdf(k, 30, .3), direct, places=12)

    def test_required_windows(self):
        self.assertEqual(B.min_windows(.95), 59)
        self.assertEqual(B.min_windows(.90), 29)
        self.assertLess(B.cp_lower(58, 58), .95)
        self.assertGreaterEqual(B.cp_lower(59, 59), .95)
        self.assertLess(B.cp_lower(28, 28), .90)
        self.assertGreaterEqual(B.cp_lower(29, 29), .90)


if __name__ == "__main__":
    unittest.main()
