"""Causality, strict source readiness and operational qualification of the released R5 instance."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from workflow_r5 import inference as w


class ResearchInstanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = w.load_models()
        cls.example = json.loads((w.ROOT/"example-prefix.json").read_bytes())
        cls.binding = json.loads((w.ROOT/"example-session.json").read_bytes())

    def setUp(self):
        self.obs = deepcopy(self.example)
        self.session = deepcopy(self.binding)

    def apply(self, issue=None):
        result = w.predict(self.models, self.obs, self.session, issue=issue)
        self.assertEqual(result["qualification"], "NOT_QUALIFIED")
        return result

    def minimal(self, age_ms=5, kind="ok"):
        t = self.obs["tick"] - age_ms*w.engine.MS
        self.obs["events"] = []
        self.obs["polls"] = [dict(kind=kind, slot=t-5000, send=t-2000, returned=t-1000,
                                  installed=t, watermark=0, prior=0, empty=True)]

    def issue(self, n):
        return dict(issued_ns=n, tick=self.obs["tick"], sid=self.session["sid"], boot=w.BOOT)

    def test_archived_probability_and_decision(self):
        r=self.apply()
        for score,expected in zip(r["probabilities"],(0.08828008808401316,0.4104417195807576)):
            self.assertAlmostEqual(score,expected,places=14)
        self.assertEqual(r["decision"],[0,0])
        self.assertIsNone(r["issued_ns"])
        self.assertIsNone(r["reason"])

    def test_fresh_empty_poll(self):
        self.minimal()
        self.assertIsNone(self.apply()["reason"])

    def test_no_poll_error_and_age_boundary(self):
        self.minimal(kind="error"); self.assertEqual(self.apply()["reason"],"poll_failed")
        self.minimal(age_ms=125); self.assertIsNone(self.apply()["reason"])
        self.minimal(age_ms=126); self.assertEqual(self.apply()["reason"],"poll_stale")
        self.obs["polls"]=[]; self.assertEqual(self.apply()["reason"],"no_poll")

    def test_missed_poll_preserves_watermark_but_expires(self):
        self.minimal(age_ms=90); base=self.obs["polls"][0]
        self.obs["polls"].append(dict(kind="missed",watermark=0,slot=base["slot"]+50*w.engine.MS,installed=base["installed"]+50*w.engine.MS))
        self.assertIsNone(self.apply()["reason"])
        self.obs["polls"][-1]["watermark"]=1
        self.assertEqual(self.apply()["reason"],"invalid_poll")

    def test_unknown_session_and_epoch(self):
        self.obs["sid"]="other"; self.assertEqual(self.apply()["reason"],"unknown_session")
        self.obs["sid"]=self.session["sid"]; self.obs["origin"]-=1
        self.assertEqual(self.apply()["reason"],"unknown_session_epoch")
        self.obs["origin"]=self.session["origin"]; self.obs["boot"]="other"
        self.assertEqual(self.apply()["reason"],"unresolved_clock")

    def test_missing_late_and_boundary_decision(self):
        tick=self.obs["tick"]
        self.assertEqual(self.apply(self.issue(None))["reason"],"decision_missing")
        self.assertIsNone(self.apply(self.issue(tick+25*w.engine.MS))["reason"])
        self.assertEqual(self.apply(self.issue(tick+25*w.engine.MS+1))["reason"],"decision_late")
        self.assertEqual(self.apply(self.issue(tick-1))["reason"],"issue_clock_invalid")

    def test_future_and_equality_pollution_invariant(self):
        expected=self.apply()
        tick=self.obs["tick"]
        for offset in (0,1,1_000_000_000):
            self.obs["events"].append({"received_ns":tick+offset,"seq":"broken","sid":"foreign"})
            self.obs["polls"].append({"installed":tick+offset,"watermark":"broken","kind":"error"})
        self.assertEqual(self.apply(),expected)

    def test_malformed_visible_record_refuses(self):
        self.obs["events"][0]["server_journal_ns"]=self.obs["tick"]+200
        self.assertEqual(self.apply()["reason"],"event_clock_invalid")
        self.minimal();self.obs["polls"][0]["watermark"]=2
        self.assertEqual(self.apply()["reason"],"invalid_watermark")

    def test_unqualified_binding_or_off_grid(self):
        self.obs["qualified"]=False;self.assertEqual(self.apply()["reason"],"prefix_not_qualified")
        self.obs["qualified"]=True;self.obs["tick"]+=1
        self.assertEqual(self.apply()["reason"],"unregistered_tick")


if __name__=="__main__":
    unittest.main()
