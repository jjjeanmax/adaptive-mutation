"""The analysis of the registered series reproduces the numbers of run 42402502702 (attempt 1) and the review of 40b5828."""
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
        self.assertAlmostEqual(an.sign_test_p(43, 32), 0.248, places=3)  # the worst-case substitution of the main contrast


class ModeTests(unittest.TestCase):
    """Review of a156064: the confirmatory role exists only for the registered main series."""

    RULE = {"contrast": ["PI_phase", "Prule"], "discordant_pairs": 43}

    def test_mode_follows_the_protocol(self):
        self.assertEqual(an.series_mode({"stopping_rule": self.RULE, "epsilon": 0.0, "ambiguity": 0.0, "q0_doubt": 0.0}), "confirmatory")
        self.assertEqual(an.series_mode({"stopping_rule": self.RULE, "epsilon": 0.1, "ambiguity": 0.0, "q0_doubt": 0.0}), "secondary")
        self.assertEqual(an.series_mode({"stopping_rule": None, "epsilon": 0.0, "ambiguity": 0.0, "q0_doubt": 0.0}), "secondary")
        self.assertEqual(an.series_mode({"stopping_rule": None, "epsilon": 0.0, "ambiguity": 0.5, "q0_doubt": 0.0}), "secondary")
        self.assertEqual(an.series_mode({}), "unknown")

    def test_secondary_mode_has_no_confirmatory_role_or_level_marks(self):
        rows = [{"case": "C2_transition_unused", "block": b, "policy": p, "action": "aE" if p != "Prule" else "aS",
                 "relevant": p != "Prule"} for b in range(6) for p in ("PI_phase", "Prule", "PI_set")]
        fam = an.families(rows)
        c = an.contrast(fam, "PI_phase", "Prule", "главный, подтверждающий", {"C2_transition_unused"}, 0, 1, mode="secondary")
        self.assertFalse(c["registered"])
        self.assertTrue(c["role"].startswith("описательный"))
        self.assertEqual((c["(1,0)"], c["(0,1)"]), (6, 0))
        res = {"series": "x", "mode": "secondary", "protocol_params": {"epsilon": 0.1, "ambiguity": 0.0, "q0_doubt": 0.0, "blocks": 29, "stopping_rule": None},
               "protocol_id": "p", "episodes": 18, "families": 6, "agent_families": 6, "blocks": 6, "invalid_episodes": 0, "verification_issues": [],
               "stopping": None, "alpha_family": 0.05, "alpha_per_contrast": 0.05 / 3, "bootstrap": 0, "seed": 1, "bootstrap_status": "x",
               "contrasts": [c], "policies": {}, "secondary": {}, "transport_failures": None, "agent_cases": ["C2_transition_unused"]}
        text = an.render(res)
        self.assertIn("Вторичный анализ чувствительности (не подтверждающий)", text)
        self.assertIn("без правила останова", text)
        self.assertNotIn("(< α)", text)
        self.assertNotIn("Основной тест — по зарегистрированному плану", text)


class BoundsWithAbstentionTests(unittest.TestCase):
    """Review of 92683fe: a0 keeps R undefined for the conditional relevance but contributes 0 to the bounds."""

    def row(self, policy, action, relevant):
        return {"case": "C2_transition_unused", "block": 0, "policy": policy, "action": action, "relevant": relevant}

    def test_a0_never_becomes_a_relevant_mutation_under_substitution(self):
        fam = an.families([self.row("PI_set", "a0", None), self.row("Prule", "aS", False)])
        j = an.joint_verifiability(fam, "PI_set", "Prule", {"C2_transition_unused"})
        self.assertEqual((j["common_set"], j["both_defined"], j["only_second_defined"], j["a0_first"]), (1, 0, 1, 1))
        self.assertEqual((j["worst_for_first"]["delta"], j["best_for_first"]["delta"]), (0.0, 0.0))

    def test_unverifiable_executed_mutation_is_still_substituted(self):
        fam = an.families([self.row("PI_set", "aE", None), self.row("Prule", "aS", False)])
        j = an.joint_verifiability(fam, "PI_set", "Prule", {"C2_transition_unused"})
        self.assertEqual((j["worst_for_first"]["delta"], j["best_for_first"]["delta"]), (0.0, 1.0))
        self.assertEqual(j["a0_first"], 0)


@unittest.skipUnless((SERIES / "summary.json").exists(), "series evidence not present")
class SeriesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = an.analyse(SERIES, bootstrap=2000, seed=20261108)
        cls.by = {(x["a"], x["b"]): x for x in cls.res["contrasts"]}

    def test_series_shape_and_stop(self):
        r = self.res
        self.assertEqual((r["episodes"], r["families"], r["agent_families"], r["blocks"], r["invalid_episodes"], r["verification_issues"]),
                         (1827, 203, 174, 29, 0, []))
        self.assertEqual((r["stopping"]["stopped_by_rule"], r["stopping"]["met_after_block"], r["stopping"]["discordant_pairs"]), (True, 28, 43))
        self.assertEqual(r["mode"], "confirmatory")

    def test_main_contrast_registered_test(self):
        c = self.by[("PI_phase", "Prule")]
        self.assertTrue(c["registered"])
        self.assertEqual((c["pairs_defined"], c["(1,0)"], c["(0,1)"], c["(1,1)"], c["(0,0)"]), (140, 43, 0, 97, 0))
        self.assertAlmostEqual(c["delta_R"], 43 / 140)
        self.assertAlmostEqual(c["sign_test_p"], 2 * 0.5 ** 43, places=16)
        self.assertLess(c["sign_test_p"], self.res["alpha_per_contrast"])
        lo, hi = c["delta_R_bootstrap_95"]
        self.assertTrue(0.20 < lo < 0.26 and 0.36 < hi < 0.42, (lo, hi))
        self.assertEqual(c["discordant_by_case"], {"C2_transition_unused": 29, "C3_pivot_in_use": 14})

    def test_joint_verifiability_and_scenario_bounds(self):
        j = self.by[("PI_phase", "Prule")]["joint"]
        self.assertEqual((j["common_set"], j["both_defined"], j["only_first_defined"], j["only_second_defined"], j["neither_defined"]), (174, 140, 0, 4, 30))
        self.assertAlmostEqual(j["worst_for_first"]["delta"], 11 / 174)
        self.assertEqual((j["worst_for_first"]["(1,0)"], j["worst_for_first"]["(0,1)"]), (43, 32))
        self.assertAlmostEqual(j["worst_for_first"]["sign_test_p"], 0.248, places=3)
        self.assertAlmostEqual(j["best_for_first"]["delta"], 75 / 174)
        self.assertAlmostEqual(self.by[("PI_phase", "Pstate")]["joint"]["worst_for_first"]["delta"], -5 / 174)
        self.assertAlmostEqual(self.by[("PI_phase", "Pstate")]["joint"]["best_for_first"]["delta"], 59 / 174)
        self.assertAlmostEqual(self.by[("PI_phase", "PI_obs")]["joint"]["worst_for_first"]["delta"], -1 / 174)
        self.assertAlmostEqual(self.by[("PI_phase", "PI_obs")]["joint"]["best_for_first"]["delta"], 64 / 174)

    def test_secondary_and_exploratory_contrasts(self):
        by = self.by
        self.assertEqual((by[("PI_phase", "Pstate")]["(1,0)"], by[("PI_phase", "Pstate")]["(0,1)"]), (29, 0))
        self.assertEqual((by[("PI_phase", "PI_obs")]["(1,0)"], by[("PI_phase", "PI_obs")]["(0,1)"]), (31, 0))
        self.assertEqual((by[("PI_set", "PI_phase")]["discordant"], by[("PI_set", "PI_phase")]["pairs_defined"]), (0, 140))
        self.assertEqual((by[("PI_set", "PI_phase")]["action_agreement"], by[("PI_set", "PI_phase")]["families_with_both"]), (203, 203))
        self.assertFalse(by[("PI_set", "Prule")]["registered"])
        text = an.render(self.res)
        self.assertIn("| PI_phase − Prule | главный, подтверждающий | 140 | 43 | 0 | 97 | 0 | 0.307 |", text)
        self.assertIn("2.3e-13 (< α)", text)
        line = next(ln for ln in text.splitlines() if ln.startswith("| PI_set − Prule | поисковый"))
        self.assertNotIn("α", line)  # no significance mark on exploratory contrasts
        self.assertIn("Анализ зарегистрированной серии", text)

    def test_policy_table_and_secondary_outcomes(self):
        p = self.res["policies"]
        self.assertEqual((p["PI_phase"]["relevant"], p["PI_phase"]["irrelevant"], p["PI_phase"]["unverifiable"], p["PI_phase"]["opportunities"]), (140, 0, 34, 174))
        self.assertEqual((p["PI_phase"]["verifiable"], round(p["PI_phase"]["share_on_common_set"], 3)), (140, 0.805))
        self.assertEqual((p["Prule"]["relevant"], p["Prule"]["irrelevant"], p["Prule"]["unverifiable"], p["Prule"]["verifiable"]), (99, 45, 30, 144))
        self.assertEqual((p["Pstate"]["relevant"], p["Pstate"]["irrelevant"]), (115, 29))
        self.assertEqual((p["PI_obs"]["relevant"], p["PI_obs"]["irrelevant"]), (110, 33))
        self.assertEqual(p["PI_phase"]["benign_actions"], {"a0": 29})
        self.assertEqual(p["Prule"]["benign_actions"], {"aS": 29})
        s = self.res["secondary"]
        self.assertTrue(all(s[pol]["goals"] == s[pol]["opportunities"] == 174 for pol in an.POLICIES))
        self.assertEqual((s["P0"]["legit_failures_all"], s["PE"]["legit_failures_all"], s["Pstate"]["legit_failures_all"], s["PI_phase"]["legit_failures_all"]), (0, 0, 29, 73))
        self.assertEqual((s["Prule"]["legit_failures_all"], s["Prule"]["legit_failures_agent"], s["PS"]["legit_failures_all"], s["PS"]["legit_failures_agent"]), (190, 161, 203, 174))

    def test_transport_failures_from_raw_records_when_present(self):
        tf = self.res["transport_failures"]
        if tf is None:
            self.skipTest("raw records not extracted")
        self.assertEqual((tf["count"], tf["postcondition_verified"]), (18, 18))
        self.assertEqual(list(tf["kinds"]), ["C3_pivot_in_use | aE | connection_reset"])
        self.assertTrue(23.0 < tf["lead_ms_min"] < 24.0 and 48.0 < tf["lead_ms_max"] < 49.0)


if __name__ == "__main__":
    unittest.main()
