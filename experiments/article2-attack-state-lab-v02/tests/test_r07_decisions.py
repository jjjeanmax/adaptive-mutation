"""Regression tests for the exact state/alert decisions used at inference."""
import unittest
import numpy as np
from r07_models import causal_filter,evaluate,evaluate_decisions,detection_delay
from uncertainty import window_decision,observed_source_mask,calibrate_uncertainty


class RuntimeDecisionTests(unittest.TestCase):
    def setUp(self):
        self.cfg={"min_confidence":.8,"min_margin":.1,"min_sources":1,"calibrated":True}

    def test_zero_coverage_cannot_claim_operational_recall(self):
        rows=[({"family_id":"benign","window_index":0,"state_label":0},{}),
              ({"family_id":"attack","window_index":0,"state_label":1},{}),
              ({"family_id":"attack","window_index":1,"state_label":1},{})]
        proba=np.asarray([[.99,.01,0,0,0,0],[.01,.99,0,0,0,0],[.01,.99,0,0,0,0]])
        failed={**self.cfg,"calibrated":False}
        decisions=[window_decision(p,{"flow":True},.5,failed) for p in proba]
        self.assertEqual(evaluate(rows,proba,.5)["binary"]["recall"],1.0)
        deployed=evaluate_decisions(rows,proba,.5,decisions)
        self.assertEqual(deployed["coverage"],0.0)
        self.assertEqual(deployed["binary"]["recall"],0.0)
        self.assertEqual(deployed["binary"]["fn"],2)
        self.assertEqual(deployed["binary"]["abstained_benign_windows"],1)
        self.assertIsNone(deployed["state"]["accepted_accuracy"])
        self.assertEqual(deployed["state"]["confusion_matrix"][1][6],2)
        self.assertEqual(detection_delay(rows,proba,.5,decisions)["missed_families"],1)
        self.assertEqual(detection_delay(rows,proba,.5)["detected_families"],1)

    def test_abstentions_remain_in_true_state_denominators(self):
        rows=[({"family_id":"x","window_index":i,"state_label":q},{})
              for i,q in enumerate([0,1,1,2])]
        proba=np.asarray([[.99,.01,0,0,0,0],[.01,.99,0,0,0,0],
                          [.3,.4,.3,0,0,0],[.01,.01,.98,0,0,0]])
        decisions=[window_decision(p,{"flow":True},.5,self.cfg) for p in proba]
        met=evaluate_decisions(rows,proba,.5,decisions)
        self.assertEqual(met["coverage"],.75)
        self.assertEqual(met["binary"]["recall"],2/3)
        self.assertEqual(met["state"]["per_state"][1]["recall"],.5)
        self.assertEqual(met["state"]["per_state"][1]["support"],2)
        self.assertEqual(met["state"]["per_state"][1]["abstained"],1)
        self.assertEqual(met["state"]["accepted_accuracy"],1.0)
        self.assertEqual(met["state"]["correct_fraction_all_windows"],.75)

    def test_runtime_alert_delay_uses_first_accepted_alert(self):
        rows=[({"family_id":"a","window_index":i,"state_label":int(i>0)},{}) for i in range(4)]
        proba=np.asarray([[.99,.01,0,0,0,0],[.2,.4,.4,0,0,0],
                          [.1,.6,.3,0,0,0],[.01,.99,0,0,0,0]])
        decisions=[window_decision(p,{"flow":True},.5,self.cfg) for p in proba]
        raw=detection_delay(rows,proba,.5)
        deployed=detection_delay(rows,proba,.5,decisions)
        self.assertEqual(raw["mean_delay_windows"],0)
        self.assertEqual(deployed["mean_delay_windows"],2)

    def test_invalid_or_uncalibrated_distribution_never_alerts(self):
        invalid=window_decision([float("nan")]*6,{"flow":True},.5,self.cfg)
        self.assertEqual(invalid["decision"],"abstain")
        self.assertIsNone(invalid["attack_score"])
        self.assertFalse(invalid["attack_detected"])
        with self.assertRaises(ValueError):
            calibrate_uncertainty([[float("nan")]*6],[1],[{"flow":True}])

    def test_source_presence_is_observed_not_declared(self):
        mask=observed_source_mask({"events":[{"source":"flow"}],
                                   "available_sources":["flow","auth","endpoint"]})
        self.assertTrue(mask["flow"])
        self.assertFalse(mask["auth"])
        rejected=window_decision([.01,.99,0,0,0,0],mask,.5,{**self.cfg,"min_sources":2})
        self.assertFalse(rejected["attack_detected"])

    def test_first_observation_uses_initial_prior_without_fictitious_transition(self):
        rows=[({"family_id":"a","window_index":0},{}),
              ({"family_id":"a","window_index":1},{}),
              ({"family_id":"b","window_index":0},{})]
        transition=np.eye(6)
        transition[0]=[0,1,0,0,0,0]
        prior=np.asarray([1.,0,0,0,0,0])
        result=causal_filter(rows,np.full((3,6),1/6),transition,prior)
        self.assertEqual(np.argmax(result[0]),0)
        self.assertEqual(np.argmax(result[1]),1)
        self.assertEqual(np.argmax(result[2]),0)

    def test_runtime_and_report_share_exact_policy(self):
        from evaluator_runtime import evaluate_windows
        from r07_features import P3,vectorize_records
        class Model:
            def predict_proba(self,x):
                return np.tile([.1,.9,0,0,0,0],(len(x),1))
        class Anomaly:
            def score_one(self,features):
                return {"anomaly_score":0.0}
        class Techniques:
            def predict_one(self,features):
                return []
        observations=[{"family_id":"a","window_index":0,
                       "events":[{"source":"flow","occurred_s":0.,"received_s":0.,"target":"host"}]}]
        bundle={"state_models":{"P3":Model()},"anomaly_model":Anomaly(),
                "technique_classifier":Techniques(),"transition_matrix":np.eye(6),
                "initial_state_prior":np.ones(6)/6,"feature_sets":{"P3":P3},
                "attack_thresholds":{"P3":.5},"uncertainty_thresholds":{"P3":self.cfg}}
        runtime=evaluate_windows(observations,bundle)["results"][0]
        proba=np.asarray(list(runtime["state_distribution"].values()))
        expected=window_decision(proba,observed_source_mask(observations[0]),.5,self.cfg)
        for key in expected:
            self.assertEqual(runtime[key],expected[key])
        labelled={**observations[0],"state_label":1}
        met=evaluate_decisions([(labelled,{})],np.asarray([proba]),.5,[expected])
        self.assertEqual(met["binary"]["tp"],int(runtime["attack_detected"]))


if __name__=="__main__":
    unittest.main()
