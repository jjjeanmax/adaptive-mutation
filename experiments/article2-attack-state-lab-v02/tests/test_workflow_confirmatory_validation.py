import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import workflow_confirmatory_validation as study


def example():
    plan = {"schema":"w-independent-campaigns-v1","model_sha256":"a"*64,"selection_seed":"public-seed",
            "campaigns":[{"id":"one","independent_unit_id":"new-process-1",
                          "sessions":[{"id":"active","ticks":["t1","t2"]},{"id":"absent","ticks":["t1"]}]}]}
    rows = [{"session":"active","tick":"t1","truth":{"A":1,"B":None},"decision":{"A":None,"B":1}},
            {"session":"active","tick":"t2","truth":{"A":1,"B":0},"decision":{"A":0,"B":0}},
            {"session":"absent","tick":"t1","truth":{"A":0,"B":0},"decision":{"A":1,"B":None}}]
    obs = {"campaign_id":"one","model_sha256":"a"*64,"ticks":rows,
           "absence_confirmed":{"active":{"A":0,"B":None},"absent":{"A":1,"B":1}}}
    return plan,obs


class ConfirmatoryTest(unittest.TestCase):
    def test_exact_width_and_edges(self):
        self.assertLessEqual(study.width_bound(4400),.02)
        self.assertGreater(study.width_bound(4399),.02)
        self.assertEqual(study.exact_interval(0,40)[0],0)
        self.assertEqual(study.exact_interval(40,40)[1],1)
        self.assertAlmostEqual(study.exact_interval(0,40)[1],1-(.05/12)**(1/40))

    def test_unknown_refusal_and_any_positive_in_absent_session(self):
        plan,obs = example()
        report = study.score_study(plan,[obs])
        endpoints = report["endpoints"]
        self.assertEqual(endpoints["B.recall"]["denominator"],0)
        self.assertEqual(endpoints["A.recall"]["denominator"],1)
        self.assertEqual(endpoints["A.recall"]["numerator"],0)
        self.assertEqual(endpoints["A.absent_session_fp"]["numerator"],1)
        self.assertEqual(endpoints["B.absent_session_fp"]["numerator"],0)
        self.assertEqual(report["all_tick_diagnostics"]["A"]["refusals_known"],1)
        obs["ticks"].reverse()
        self.assertEqual(study.score_study(plan,[obs]),report)
        self.assertFalse(report["all_six_precision_met"])

    def test_missing_duplicate_units_or_changed_model_rejected(self):
        plan,obs = example()
        for records in ([],[obs,obs],[dict(obs,ticks=obs["ticks"][1:])],[dict(obs,model_sha256="b"*64)]):
            with self.assertRaises(ValueError):
                study.score_study(plan,records)
        plan["campaigns"].append(dict(plan["campaigns"][0],id="duplicate"))
        with self.assertRaises(ValueError):
            study.score_study(plan,[obs])

    def test_truth_and_absence_must_agree(self):
        plan,obs = example()
        bad = copy.deepcopy(obs)
        bad["absence_confirmed"]["active"]["A"] = 1
        with self.assertRaises(ValueError):
            study.score_study(plan,[bad])


if __name__=="__main__":
    unittest.main()
