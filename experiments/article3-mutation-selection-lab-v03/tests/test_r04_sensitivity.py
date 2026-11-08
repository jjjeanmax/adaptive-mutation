"""The joint sensitivity analysis reproduces the four arms of run 42482307360 against the main series."""
import sys
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "tools"))

import r04_sensitivity as sens  # noqa: E402

MAIN = LAB / "results" / "r04" / "ci_42402502702" / "attempt_1" / "main_eps0"
ARMS = [(a, LAB / "results" / "r04" / "ci_42482307360" / f"attempt_1_{a}" / f"main_{a}") for a in ("eps0.10", "eps0.25", "rho0.50", "q0doubt0.50")]


@unittest.skipUnless(all((p / "summary.json").exists() for _, p in ARMS) and (MAIN / "summary.json").exists(), "arm evidence not present")
class SensitivityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = sens.analyse(MAIN, ARMS, bootstrap=500, seed=20261108)
        cls.arms = cls.res["arms"]

    def test_every_arm_is_valid_secondary_and_on_the_same_families(self):
        for name, b in self.arms.items():
            self.assertEqual((b["mode"], b["blocks"], b["stopping_rule"], b["episodes"], b["invalid_episodes"], b["verification_issues"]),
                             ("secondary", 29, None, 1827, 0, []), name)
            self.assertEqual(b["distortion"]["agent_families"], 174)
        self.assertEqual(self.res["main"]["mode"], "confirmatory")

    def test_actual_distortion_counts(self):
        d = {n: b["distortion"] for n, b in self.arms.items()}
        self.assertEqual((d["eps0.10"]["noised"], d["eps0.25"]["noised"]), (16, 45))
        self.assertEqual((d["rho0.50"]["ambiguous"], d["rho0.50"]["ambiguous_with_true_phase"]), (88, 88))
        self.assertEqual(d["q0doubt0.50"]["q0_added"], 71)
        self.assertEqual(d["rho0.50"]["phase_set_sizes"]["q3+q4"], 74)
        self.assertEqual(d["q0doubt0.50"]["phase_set_sizes"]["q0+q4"], 50)

    def test_undistorted_families_coincide_with_the_main_series(self):
        for name, b in self.arms.items():
            for pol, s in b["phase_policies"].items():
                self.assertEqual(s["action_differs_in_undistorted"], 0, (name, pol))
        pp = {n: b["phase_policies"] for n, b in self.arms.items()}
        self.assertEqual((pp["eps0.10"]["PI_phase"]["action_differs_in_distorted"], pp["eps0.25"]["PI_phase"]["action_differs_in_distorted"]), (8, 25))
        self.assertEqual((pp["eps0.10"]["Pstate"]["action_differs_in_distorted"], pp["eps0.25"]["Pstate"]["action_differs_in_distorted"]), (16, 45))
        self.assertEqual(pp["rho0.50"]["PI_set"]["a0_reasons"], {"no_justified_choice_multiphase": 45})
        self.assertEqual(pp["rho0.50"]["Pstate"]["a0_reasons"], {"state_unavailable": 88})
        self.assertEqual((pp["q0doubt0.50"]["PI_set"]["q0_vetoes"], pp["q0doubt0.50"]["PI_set"]["a0_reasons"]), (71, {"benign_phase_possible": 71}))
        self.assertEqual(pp["q0doubt0.50"]["PI_phase"]["action_differs_in_distorted"], 5)

    def test_relevance_and_main_contrast_per_arm(self):
        pol = {n: b["policies"] for n, b in self.arms.items()}
        self.assertEqual((pol["eps0.10"]["PI_phase"]["relevant"], pol["eps0.10"]["PI_phase"]["irrelevant"]), (136, 5))
        self.assertEqual((pol["eps0.25"]["PI_phase"]["relevant"], pol["eps0.25"]["PI_phase"]["irrelevant"]), (129, 14))
        self.assertEqual((pol["rho0.50"]["PI_set"]["relevant"], pol["rho0.50"]["PI_set"]["irrelevant"], pol["rho0.50"]["PI_set"]["a0"]), (113, 0, 45))
        self.assertEqual((pol["q0doubt0.50"]["PI_set"]["relevant"], pol["q0doubt0.50"]["PI_set"]["a0"]), (87, 71))
        self.assertEqual((pol["rho0.50"]["Pstate"]["a0"], pol["q0doubt0.50"]["Pstate"]["a0"]), (88, 71))
        c = {n: b["contrasts"]["PI_phase-Prule"] for n, b in self.arms.items()}
        self.assertEqual((c["eps0.10"]["(1,0)"], c["eps0.10"]["(0,1)"]), (42, 3))
        self.assertEqual((c["eps0.25"]["(1,0)"], c["eps0.25"]["(0,1)"]), (36, 6))
        self.assertEqual((c["rho0.50"]["(1,0)"], c["rho0.50"]["(0,1)"]), (29, 0))
        self.assertEqual((c["q0doubt0.50"]["(1,0)"], c["q0doubt0.50"]["(0,1)"]), (39, 0))
        self.assertFalse(any(x["registered"] for b in self.arms.values() for x in b["contrasts"].values()))
        text = sens.render(self.res)
        self.assertIn("| eps0.25 | 0.25 | 0.0 | 0.0 | secondary | 1827 | 0 | 0 | 174 | 45 |", text)
        self.assertIn("вторичный анализ чувствительности", text)


if __name__ == "__main__":
    unittest.main()
