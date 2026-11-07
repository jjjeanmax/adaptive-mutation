"""The series-size plan is one reproducible computation from summary.json (review of 8 November, item 4)."""
import json
import math
import sys
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "tools"))

import r04_plan  # noqa: E402

PILOT = LAB / "results" / "r04" / "pilot02_eps0.0" / "summary.json"


class ExactTestTests(unittest.TestCase):
    def test_sign_test_needs_six_unanimous_pairs_at_two_sided_005(self):
        self.assertEqual(r04_plan.min_discordant(1.0, 0.05, 0.8), 6)
        self.assertLess(r04_plan.sign_test_power(5, 1.0, 0.05), 0.8)
        self.assertEqual(r04_plan.sign_test_power(6, 1.0, 0.05), 1.0)

    def test_power_grows_with_m_and_pi(self):
        p = [r04_plan.sign_test_power(m, 0.8, 0.05) for m in (10, 20, 40)]
        self.assertTrue(p[0] <= p[1] <= p[2])
        self.assertLess(r04_plan.sign_test_power(20, 0.7, 0.05), r04_plan.sign_test_power(20, 0.9, 0.05))
        self.assertLessEqual(r04_plan.sign_test_power(20, 0.5, 0.05), 0.05)  # size under the null

    def test_power_is_not_monotone_and_the_block_safe_threshold_covers_the_crossing_range(self):
        a = 0.05 / 3
        table = r04_plan.power_table(40, 0.75, a, 49)
        self.assertAlmostEqual(table[40], 0.8209, places=4)
        self.assertAlmostEqual(table[41], 0.7944, places=4)
        self.assertAlmostEqual(table[42], 0.7664, places=4)
        self.assertTrue(all(table[k] >= 0.8 for k in range(43, 50)))
        self.assertAlmostEqual(min(table[k] for k in range(43, 50)), 0.81, places=2)  # 44 pairs: 0.80997
        self.assertEqual(r04_plan.block_safe_threshold(40, 0.75, a, 0.8, 6), 43)
        self.assertEqual(r04_plan.block_safe_threshold(40, 0.75, a, 0.8, 0), 40)

    def test_sensitivity_grid_reproduces_the_registered_plan_row(self):
        rows = r04_plan.sensitivity([0.75, 0.9], [0.3, 0.067], 0.05 / 3, 0.8, 6, 5.0, 7, 9)
        reg = next(r for r in rows if r['pi'] == 0.75 and r['p_d'] == 0.3)
        self.assertEqual((reg['m'], reg['threshold'], reg['pairs'], reg['blocks'], reg['episodes']), (40, 43, 144, 29, 1827))
        low = next(r for r in rows if r['pi'] == 0.75 and r['p_d'] == 0.067)
        self.assertEqual((low['pairs'], low['blocks']), (642, 129))
        self.assertEqual(next(r for r in rows if r['pi'] == 0.9 and r['p_d'] == 0.3)['blocks'], 12)
        self.assertIn('| 0.75 | 40 | 43 | 0.3 | 144 | 29 | 1827 |', r04_plan.render_sensitivity(rows, 0.05 / 3, 0.8))

    def test_registered_plan_sensitivity_holds_threshold_and_cap_fixed(self):
        reg = r04_plan.registered_plan_sensitivity(43, 40, 5.0, [0.7, 0.75, 0.8], [0.2, 0.3], 0.05 / 3, 6)
        p07 = next(r for r in reg['power_by_pi'] if r['pi'] == 0.7)
        self.assertAlmostEqual(p07['power_min'], 0.548, places=3)
        self.assertAlmostEqual(p07['power_max'], 0.642, places=3)
        p075 = next(r for r in reg['power_by_pi'] if r['pi'] == 0.75)
        self.assertAlmostEqual(p075['power_min'], 0.810, places=3)
        self.assertEqual(reg['pairs_in_cap'], 200)
        r03 = next(r for r in reg['reach_by_rate'] if r['p_d'] == 0.3)
        self.assertEqual((r03['expected_blocks'], r03['within_cap']), (29, True))
        self.assertGreater(r03['p_reach_within_cap'], 0.99)
        r02 = next(r for r in reg['reach_by_rate'] if r['p_d'] == 0.2)
        self.assertEqual((r02['expected_blocks'], r02['within_cap']), (43, False))
        self.assertAlmostEqual(r02['p_reach_within_cap'], 0.324, places=2)
        self.assertIn('| 0.7 | 0.548–0.642 |', r04_plan.render_registered(reg))

    def test_binomial_cdf_boundaries(self):
        self.assertEqual(r04_plan.binom_cdf(42, 40, 1.0), 1.0)  # threshold above the pairs available: no 0 ** negative
        self.assertEqual(r04_plan.binom_cdf(40, 40, 0.3), 1.0)
        self.assertEqual(r04_plan.binom_cdf(-1, 40, 0.3), 0.0)
        reg = r04_plan.registered_plan_sensitivity(43, 40, 1.0, [0.75], [1.0], 0.05 / 3, 6)
        self.assertEqual(reg['reach_by_rate'][0]['p_reach_within_cap'], 0.0)

    def test_clopper_pearson_known_values(self):
        lo, hi = r04_plan.clopper_pearson(3, 10)
        self.assertAlmostEqual(lo, 0.0667, places=3)
        self.assertAlmostEqual(hi, 0.6525, places=3)
        lo, hi = r04_plan.clopper_pearson(0, 10)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 0.3085, places=3)
        self.assertEqual(r04_plan.clopper_pearson(0, 0), (None, None))


class PilotRecountTests(unittest.TestCase):
    def setUp(self):
        self.summary = json.loads(PILOT.read_text(encoding="utf-8"))

    def test_recount_matches_the_stored_cells_and_the_design_text(self):
        expected = {"Prule": [("C2_transition_unused", 0), ("C2_transition_unused", 1), ("C3_pivot_in_use", 1)],
                    "Pstate": [("C7_discovery_unused", 0), ("C7_discovery_unused", 1)],
                    "PI_obs": [("C3_pivot_in_use", 1)]}
        for b, fams in expected.items():
            cells, discordant = r04_plan.recount(self.summary["rows"], "PI_phase", b)
            stored = self.summary["paired_relevance_PI_phase_minus_" + b]
            self.assertEqual({c: cells[c] for c in r04_plan.CELLS}, {c: stored[c] for c in r04_plan.CELLS}, b)
            self.assertEqual([(f["case"], f["block"]) for f in discordant], fams, b)
            self.assertTrue(all(f["cell"] == "(1,0)" for f in discordant), b)

    def test_plan_is_computed_from_all_conditions_with_defined_relevance(self):
        result = r04_plan.plan(self.summary, list(r04_plan.PRIMARY_CONTRASTS), 0.05, 0.8, [0.75, 0.9])
        c = result["contrasts"]["paired_relevance_PI_phase_minus_Prule"]
        self.assertEqual((c["pairs_defined"], c["discordant"]), (10, 3))
        self.assertAlmostEqual(c["p_discordant"], 0.3)
        self.assertTrue(c["stored_cells_consistent"])
        self.assertAlmostEqual(result["alpha_per_contrast"], 0.05 / 3)
        s = c["sizes"]["0.75"]
        self.assertEqual((s["m_discordant"], s["threshold"]), (40, 43))
        self.assertEqual(s["pairs_point"], math.ceil(43 / 0.3))
        self.assertEqual((s["pairs_point"], s["blocks_point"], s["episodes_point"]), (144, 29, 1827))
        self.assertEqual((s["pairs_lower_bound"], s["blocks_lower_bound"]), (645, 129))
        self.assertEqual(c["pairs_per_block"], 5.0)  # C1-C4 and C7 verifiable in the pilot, C5 and C6 not
        self.assertEqual((result["cases"], result["overshoot"], result["episodes_per_block"]), (7, 6, 63))
        self.assertLess(c["sizes"]["0.9"]["m_discordant"], s["m_discordant"])
        self.assertEqual(c["sizes"]["0.9"]["threshold"], 17)
        text = r04_plan.render(result, "x")
        self.assertIn("совпадает", text)
        self.assertNotIn("РАСХОЖДЕНИЕ", text)


if __name__ == "__main__":
    unittest.main()
