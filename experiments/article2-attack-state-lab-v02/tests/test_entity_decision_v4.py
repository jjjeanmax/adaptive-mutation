"""Numerical software fixtures, not actual source/oracle/accuracy evidence."""
import copy
from pathlib import Path
import sys
import unittest

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/"deployment/corporate-services-v4"))
import entity_decision_v4 as decision
import entity_estimator_v4 as estimator

MODEL="a"*64
PROTOCOL="b"*64


def rows(labels,prefix="cal",wrong=None,normal_windows_share_sessions=False):
    result=[]
    for i,y in enumerate(labels):
        predicted=y if i!=wrong else 1
        p=[.02]*6;p[predicted]=.9
        session=prefix+":"+((f"benign-{i%2}"if normal_windows_share_sessions else f"benign-{i}")if y==0 else f"active-{i}")
        result.append({"kind":estimator.KIND,"feature_id":prefix+str(i),"model_sha256":MODEL,
            "entity_key":session+"-target-clock","session_key":session,"identity":{"source_family":"api"},
            "final_uncalibrated_distribution":p,"candidate_state":predicted,
            "original_observation_tokens":[prefix+"-event-"+str(i)],
            "TRAIN_partition_tokens_sha256":decision.sha({k:[]for k in("features","sessions","observations","components")}),
            "applicable":True,"reasons":[],"quality":{"sparse_n1":1.,"sparse_n2":0.,"sparse_n3plus":0.},
            "normal_reference_profile":{"tier":0}})
    return result


def calibrated():
    labels=list(range(6))*2;scores=rows(labels);groups=["C"+str(i%2)for i in range(len(labels))]
    return decision.calibrate(scores,labels,groups,partition="calibration",model_sha256=MODEL,
        protocol_sha256=PROTOCOL,expected_inventory_sha256=decision.inventory_sha256(scores,labels,groups),software_fixture=True)


def select(scores,labels,**changes):
    groups=["P"+str(i%2)for i in range(len(labels))]
    normal=sorted({r["session_key"]for r,y in zip(scores,labels)if y==0})
    options={"partition":"policy","calibration":calibrated(),
        "expected_inventory_sha256":decision.inventory_sha256(scores,labels,groups),
        "confirmed_benign_session_keys":normal,"effect_support_mask":[True]*len(labels),"software_fixture":True}
    options.update(changes)
    return decision.select(scores,labels,groups,**options)


class EntityDecisionV4Tests(unittest.TestCase):
    def test_window_false_alarm_budget_cannot_hide_session_false_alarm_burden(self):
        labels=[0]*100+list(range(1,6))*4
        scores=rows(labels,prefix="policy",wrong=0,normal_windows_share_sessions=True)
        rejected=select(scores,labels)
        self.assertEqual(rejected["status"],"unavailable_constraints")
        p=[r["final_uncalibrated_distribution"]for r in scores]
        import numpy as np
        metrics=decision._metrics(scores,np.asarray(p),labels,["P0","P1"]*60,np.ones(120,dtype=bool),["policy:benign-0","policy:benign-1"])
        self.assertEqual(metrics["window_false_alarm_fraction"],.01)
        self.assertEqual(metrics["session_false_alarm_fraction"],.5)
        with self.assertRaisesRegex(estimator.EstimatorError,"missing_from_complete_benign_roster"):
            select(scores,labels,confirmed_benign_session_keys=["policy:benign-1"])
        # Same one error across 100 actually distinct benign sessions fits 5%.
        separate=select(rows(labels,prefix="separate",wrong=0),labels)
        self.assertEqual(separate["status"],"selected")
        self.assertEqual(separate["metrics"]["session_false_alarm_fraction"],.01)

    def test_final_calibration_and_source_ood_refusals_are_separate(self):
        labels=list(range(6))*4;scores=rows(labels,prefix="P")
        policy=select(scores,labels)
        self.assertEqual(policy["status"],"selected")
        scores[1]["applicable"]=False;scores[1]["reasons"]=["ood_TRAIN_neighbour_distance"]
        mask=[True]*len(scores);mask[2]=False
        decisions=decision.decide(scores,calibration=calibrated(),policy=policy,effect_support_mask=mask,allow_software_fixture=True)
        self.assertFalse(decisions[1]["accepted"])
        self.assertIn("ood_TRAIN_neighbour_distance",decisions[1]["reasons"])
        self.assertFalse(decisions[2]["accepted"])
        self.assertIn("candidate_effect_evidence_support_unavailable",decisions[2]["reasons"])
        self.assertIsNone(decisions[2]["state"])
        self.assertFalse(decisions[2]["alarm"])
        for row in decisions:
            self.assertEqual(row["alarm"],row["accepted"]and row["candidate_state"]>0)
            self.assertFalse(row["automatic_defender_action_authorized"])

    def test_TEST_and_partition_pin_mismatch_cannot_fit_calibration_or_policy(self):
        labels=list(range(6))*2;scores=rows(labels);groups=["C0","C1"]*6
        with self.assertRaisesRegex(estimator.EstimatorError,"requires_CALIBRATION"):
            decision.calibrate(scores,labels,groups,partition="test",model_sha256=MODEL,protocol_sha256=PROTOCOL,
                expected_inventory_sha256=decision.inventory_sha256(scores,labels,groups),software_fixture=True)
        with self.assertRaisesRegex(estimator.EstimatorError,"requires_POLICY"):
            select(rows(labels,prefix="P"),labels,partition="test")
        with self.assertRaisesRegex(estimator.EstimatorError,"reserved_partition"):
            select(rows(labels,prefix="P"),labels,expected_inventory_sha256="0"*64)

    def test_sparse_quality_and_unknown_truth_do_not_turn_into_benign(self):
        labels=list(range(6))*4;scores=rows(labels,prefix="P")
        policy=select(scores,labels)
        scored=copy.deepcopy(scores[0]);scored["feature_id"]="unseen-stratum"
        scored["quality"]={"sparse_n1":0.,"sparse_n2":1.,"sparse_n3plus":0.}
        result=decision.decide([scored],calibration=calibrated(),policy=policy,
            effect_support_mask=[True],allow_software_fixture=True)[0]
        self.assertIsNone(result["state"])
        self.assertIn("CALIBRATION_or_POLICY_quality_stratum_support_unavailable",result["reasons"])

    def test_campaign_session_or_source_reuse_across_partitions_is_refused(self):
        labels=list(range(6))*2;scores=rows(labels,prefix="cal")
        with self.assertRaisesRegex(estimator.EstimatorError,"observed_partition_overlap"):
            select(scores,labels)
        isolated=rows(labels,prefix="policy")
        isolated[0]["original_observation_tokens"]=["cal-event-0"]
        with self.assertRaisesRegex(estimator.EstimatorError,"observed_partition_overlap_observations"):
            select(isolated,labels)

    def test_absent_distribution_is_unknown_without_manufactured_uniform_confidence(self):
        labels=list(range(6))*4;scores=rows(labels,prefix="policy")
        policy=select(scores,labels)
        row=copy.deepcopy(scores[0]);row["final_uncalibrated_distribution"]=None
        row["applicable"]=False;row["reasons"]=["source_family_not_in_TRAIN"]
        result=decision.decide([row],calibration=calibrated(),policy=policy,effect_support_mask=[False],allow_software_fixture=True)[0]
        self.assertIsNone(result["state"])
        self.assertIsNone(result["distribution"])
        self.assertIsNone(result["confidence"])
        self.assertFalse(result["accepted"])


if __name__=="__main__":unittest.main()
