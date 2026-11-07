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
        self.assertEqual(s["families_point"], math.ceil(s["m_discordant"] / 0.3))
        self.assertEqual((s["m_discordant"], s["families_point"], s["families_lower_bound"]), (40, 134, 600))
        self.assertGreater(s["families_lower_bound"], s["families_point"])
        self.assertLess(c["sizes"]["0.9"]["m_discordant"], s["m_discordant"])
        text = r04_plan.render(result, "x")
        self.assertIn("совпадает", text)
        self.assertNotIn("РАСХОЖДЕНИЕ", text)


if __name__ == "__main__":
    unittest.main()
