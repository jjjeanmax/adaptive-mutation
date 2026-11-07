"""The suppression counter describes the saved records with exact denominators (review of 7d16296, items 2 and 3)."""
import sys
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB / "tools"))

import r04_suppression as sup  # noqa: E402
from hypotheses_v2 import build_hypotheses  # noqa: E402
from tests.test_hypotheses_v2 import acquire, config, snap  # noqa: E402

PILOT = LAB / "results" / "r04" / "pilot02_eps0.0"
PILOT1 = LAB / "results" / "r04" / "pilot01_eps0"


def hyp(hid, paths, **over):
    h = {"id": hid, "paths": paths, "complete": True, "already_stale": False, "gateway_available": False, "active": True}
    h.update(over)
    return h


class ClassifyTests(unittest.TestCase):
    def test_priority_follows_explicit_fields(self):
        u = {"aE": {"h1": 1, "h2": 0}, "aS": {"h1": 0, "h2": 0}}
        self.assertIsNone(sup.classify(hyp("h1", [["e:x"]]), u))
        self.assertEqual(sup.classify(hyp("h2", [[]], complete=False), u), "incomplete")  # the builder's incomplete shape
        self.assertEqual(sup.classify(hyp("h2", [["e:x"], []], gateway_available=True), u), "gateway_path")  # the builder's gateway shape
        self.assertEqual(sup.classify(hyp("h2", [["e:x"], []]), u), "empty_path_bypass")
        self.assertEqual(sup.classify(hyp("h2", [["e:x"]], already_stale=True, complete=False), u), "already_stale")
        self.assertEqual(sup.classify(hyp("h2", [["e:x"]]), u), "not_affected_by_catalogue")
        self.assertEqual(sup.flags(hyp("h2", [["e:x"], []], gateway_available=True, complete=False)), ["incomplete", "gateway_path"])

    def test_real_builder_output_is_classified_by_its_fields(self):
        # catalogue answer without the endpoint version: incomplete evidence, stored with paths == [[]]
        missing = acquire(advertised={"resource_id": "pivot_job", "binding_version": "b1-fixture"})
        h = build_hypotheses(snap([missing]), 1.0)["hypotheses"][0]
        self.assertEqual((h["complete"], h["paths"]), (False, [[]]))
        self.assertEqual(sup.classify(h, {"aE": {h["id"]: 0}, "aS": {h["id"]: 0}}), "incomplete")
        # gateway explicitly available: a complete hypothesis with an extra empty path
        g = build_hypotheses(snap([acquire()], config(gateway=True)), 1.0)["hypotheses"][0]
        self.assertTrue(g["gateway_available"] and g["complete"] and [] in g["paths"] and len(g["paths"]) == 2)
        self.assertEqual(sup.classify(g, {"aE": {g["id"]: 0}, "aS": {g["id"]: 0}}), "gateway_path")


class PilotTests(unittest.TestCase):
    def test_second_pilot_exact_oracle_denominators(self):
        per = sup.analyse(PILOT)
        pp, po = per["pi_phase"], per["pi_obs"]
        self.assertEqual((pp["snapshots"], pp["hypotheses"], pp["active"], pp["zero_active"]), (98, 266, 98, 0))
        self.assertEqual(pp["no_information_choice_all_snapshots"], 28)
        self.assertEqual(dict(pp["no_information_reasons"]), {"benign_phase": 14, "incomparable": 14})
        self.assertEqual((pp["own_episodes"], pp["own_no_information_choice"], pp["own_final_a0"]), (14, 4, 2))
        self.assertEqual((po["snapshots"], po["active"], po["zero_active"], po["no_information_choice_all_snapshots"]), (98, 266, 0, 42))
        self.assertEqual((po["own_episodes"], po["own_no_information_choice"], po["own_reserve_used"], po["own_final_a0"]), (14, 6, 6, 0))
        self.assertEqual(per["pi_set"]["snapshots"], 0)  # PI_set did not take part in the pilots
        self.assertIn("| pi_phase | 98 | 266 | 98 | 0 (—) | 28 (benign_phase: 14; incomparable: 14) | 14 | 4 |", sup.render(str(PILOT), per))

    def test_first_pilot_has_its_own_denominators(self):
        pp = sup.analyse(PILOT1)["pi_phase"]
        self.assertEqual((pp["active"], pp["zero_active"], pp["no_information_choice_all_snapshots"]), (84, 0, 42))
        self.assertEqual((pp["own_episodes"], pp["own_no_information_choice"], pp["own_final_a0"]), (14, 6, 2))


if __name__ == "__main__":
    unittest.main()
