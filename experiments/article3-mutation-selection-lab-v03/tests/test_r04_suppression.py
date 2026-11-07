"""The suppression counter describes the saved records: reasons of u = 0 and abstentions (review of v0.5.1)."""
import sys
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "tools"))

import r04_suppression as sup  # noqa: E402

PILOT = LAB / "results" / "r04" / "pilot02_eps0.0"


def hyp(hid, paths, **over):
    h = {"id": hid, "paths": paths, "complete": True, "already_stale": False, "gateway_available": False, "active": True}
    h.update(over)
    return h


class ClassifyTests(unittest.TestCase):
    def test_reasons_follow_the_conservative_clauses_of_formula_2(self):
        u = {"aE": {"h1": 1, "h2": 0}, "aS": {"h1": 0, "h2": 0}}
        self.assertIsNone(sup.classify(hyp("h1", [["e:x"]]), u))
        self.assertEqual(sup.classify(hyp("h2", [["e:x"], []]), u), "empty_path_bypass")
        self.assertEqual(sup.classify(hyp("h2", [["e:x"]], gateway_available=True), u), "gateway_path")
        self.assertEqual(sup.classify(hyp("h2", [["e:x"]], already_stale=True), u), "already_stale")
        self.assertEqual(sup.classify(hyp("h2", [["e:x"]], complete=False), u), "incomplete")
        self.assertEqual(sup.classify(hyp("h2", [["e:x"]]), u), "not_affected_by_catalogue")


class PilotTests(unittest.TestCase):
    def test_pilot_records_have_no_suppressed_active_hypotheses_and_known_abstentions(self):
        per, by_policy = sup.analyse(PILOT)
        pp, po = per["pi_phase"], per["pi_obs"]
        self.assertEqual((pp["episodes"], pp["hypotheses"], pp["active"], pp["zero_active"]), (98, 266, 98, 0))
        self.assertEqual(dict(pp["abstention_reasons"]), {"benign_phase": 14, "incomparable": 14})
        self.assertEqual((po["episodes"], po["active"], po["zero_active"], po["abstentions"]), (98, 266, 0, 42))
        self.assertEqual(per["pi_set"]["episodes"], 0)  # PI_set did not take part in the pilots
        text = sup.render(str(PILOT), per, by_policy)
        self.assertIn("| pi_phase | 98 | 266 | 98 | 0 |", text)


if __name__ == "__main__":
    unittest.main()
