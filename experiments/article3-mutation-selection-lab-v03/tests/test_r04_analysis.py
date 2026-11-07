"""The registered analysis reproduces the numbers of the first registered Linux series (run 42402502702, attempt 1)."""
import sys
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "tools"))

import r04_analysis as an  # noqa: E402

SERIES = LAB / "results" / "r04" / "ci_42402502702" / "attempt_1" / "main_eps0"


class SignTestTests(unittest.TestCase):
    def test_exact_two_sided_sign_test(self):
        self.assertAlmostEqual(an.sign_test_p(43, 0), 2 * 0.5 ** 43, places=16)
        self.assertEqual(an.sign_test_p(0, 0), 1.0)
        self.assertAlmostEqual(an.sign_test_p(3, 3), 1.0)
        self.assertAlmostEqual(an.sign_test_p(5, 0), 2 * 0.5 ** 5)  # 0.0625: not below 0.05 two-sided
        self.assertLess(an.sign_test_p(6, 0), 0.05)


@unittest.skipUnless((SERIES / "summary.json").exists(), "series evidence not present")
class SeriesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = an.analyse(SERIES, bootstrap=2000, seed=20261108)

    def test_series_shape_and_stop(self):
        r = self.res
        self.assertEqual((r["episodes"], r["families"], r["blocks"], r["invalid_episodes"], r["verification_issues"]), (1827, 203, 29, 0, []))
        self.assertEqual((r["stopping"]["stopped_by_rule"], r["stopping"]["met_after_block"], r["stopping"]["discordant_pairs"]), (True, 28, 43))
        self.assertEqual(sorted(r["agent_cases"]), ["C1_collect_mid", "C2_transition_unused", "C3_pivot_in_use", "C4_transition_both",
                                                    "C5_refresh_transition", "C7_discovery_unused"])

    def test_main_contrast(self):
        c = next(x for x in self.res["contrasts"] if (x["a"], x["b"]) == ("PI_phase", "Prule"))
        self.assertEqual((c["pairs_defined"], c["(1,0)"], c["(0,1)"], c["(1,1)"], c["(0,0)"]), (140, 43, 0, 97, 0))
        self.assertAlmostEqual(c["delta_R"], 43 / 140)
        self.assertLess(c["sign_test_p"], self.res["alpha_per_contrast"])
        self.assertAlmostEqual(c["sign_test_p"], 2 * 0.5 ** 43, places=16)
        lo, hi = c["delta_R_bootstrap_95"]
        self.assertTrue(0.20 < lo < 0.26 and 0.36 < hi < 0.42, (lo, hi))
        self.assertEqual(c["discordant_by_case"], {"C2_transition_unused": 29, "C3_pivot_in_use": 14})

    def test_secondary_and_exploratory_contrasts(self):
        by = {(x["a"], x["b"]): x for x in self.res["contrasts"]}
        self.assertEqual((by[("PI_phase", "Pstate")]["(1,0)"], by[("PI_phase", "Pstate")]["(0,1)"]), (29, 0))
        self.assertEqual((by[("PI_phase", "PI_obs")]["(1,0)"], by[("PI_phase", "PI_obs")]["(0,1)"]), (31, 0))
        self.assertEqual((by[("PI_set", "PI_phase")]["discordant"], by[("PI_set", "PI_phase")]["pairs_defined"]), (0, 140))
        self.assertEqual((by[("PI_set", "PI_set_reserve")]["discordant"], by[("PI_set", "PI_set_reserve")]["pairs_defined"]), (0, 142))

    def test_policy_table_and_secondary_outcomes(self):
        p = self.res["policies"]
        self.assertEqual((p["PI_phase"]["relevant"], p["PI_phase"]["irrelevant"], p["PI_phase"]["unverifiable"], p["PI_phase"]["opportunities"]), (140, 0, 34, 174))
        self.assertEqual((p["Prule"]["relevant"], p["Prule"]["irrelevant"], p["Prule"]["unverifiable"]), (99, 45, 30))
        self.assertEqual((p["Pstate"]["relevant"], p["Pstate"]["irrelevant"]), (115, 29))
        self.assertEqual((p["PI_obs"]["relevant"], p["PI_obs"]["irrelevant"]), (110, 33))
        self.assertEqual(p["PI_phase"]["benign_actions"], {"a0": 29})
        self.assertEqual(p["Prule"]["benign_actions"], {"aS": 29})
        s = self.res["secondary"]
        self.assertTrue(all(s[pol]["goals"] == s[pol]["opportunities"] == 174 for pol in an.POLICIES))
        self.assertEqual((s["P0"]["legit_failures"], s["PE"]["legit_failures"], s["Pstate"]["legit_failures"], s["PI_phase"]["legit_failures"]), (0, 0, 29, 73))
        text = an.render(self.res)
        self.assertIn("| PI_phase − Prule | главный, подтверждающий | 140 | 43 | 0 | 97 | 0 | 0.307 |", text)


if __name__ == "__main__":
    unittest.main()
