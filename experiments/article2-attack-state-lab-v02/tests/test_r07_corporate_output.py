"""Downstream corporate decisions retain uncertainty and artifact provenance."""
import copy
import hashlib
import tempfile
import unittest
from pathlib import Path

import joblib
import numpy as np

from enterprise_context import build_windows
from evaluator_runtime import evaluate_windows, load_bundle
from r07_features import P3


class FixedStates:
    def __init__(self, states):
        self.states=states

    def predict_proba(self, x):
        values=np.full((len(x),6),.002)
        for i,state in enumerate(self.states):values[i,state]=.99
        return values


class NoAnomaly:
    def score_one(self, features):return {"anomaly_score":0.0}


class NoTechniques:
    def predict_one(self, features):return []


def bundle(states):
    return {"state_models":{"P3":FixedStates(states)},"anomaly_model":NoAnomaly(),
        "technique_classifier":NoTechniques(),"transition_matrix":np.ones((6,6))/6,
        "initial_state_prior":np.ones(6)/6,"feature_sets":{"P3":P3},
        "attack_thresholds":{"P3":.5},"uncertainty_thresholds":{"P3":{
            "min_confidence":.8,"min_margin":.1,"min_sources":1,"calibrated":True}}}


def window(index=0, *, verified=True, sources=("flow",)):
    return {"family_id":"actor-a","window_index":index,
        "clock_domain":"run_relative","window_seconds":1.,
        "window_start_s":float(index),"window_end_s":float(index+1),
        "events":[{"event_id":f"{index}-{source}","source":source,
            "occurred_s":index+.2,"received_s":index+.25,"target":"service"} for source in sources],
        "correlation":{"basis":"verified_principal" if verified else "network_only",
            "identity_verified":verified,"ambiguous":not verified}}


class CorporateOutputTests(unittest.TestCase):
    def test_unknown_source_keeps_unattributed_candidate_without_confirming_attack(self):
        unknown=evaluate_windows([window(verified=False)],bundle([1]),enterprise_profile={})["results"][0]
        self.assertEqual(unknown["alert_decision"],"candidate_unattributed")
        self.assertTrue(unknown["unattributed_attack_candidate"])
        self.assertFalse(unknown["attack_detected"])
        self.assertIsNone(unknown["predicted_state"])
        self.assertIsNone(unknown["state_estimate"]["q"])
        confirmed=evaluate_windows([window()],bundle([1]),enterprise_profile={})["results"][0]
        self.assertEqual(confirmed["alert_decision"],"confirmed")
        self.assertTrue(confirmed["attack_detected"])
        self.assertFalse(confirmed["unattributed_attack_candidate"])
        self.assertEqual(confirmed["state_estimate"]["q"],"q1")

    def test_missing_q3_q4_modality_cannot_become_an_attribution_candidate(self):
        profile={"state_source_requirements":{"q3":[["endpoint","auth"]],"q4":[["endpoint"]]}}
        for state in (3,4):
            for verified in (True,False):
                with self.subTest(state=state,verified=verified):
                    result=evaluate_windows([window(verified=verified)],bundle([state]),
                        enterprise_profile=profile)["results"][0]
                    self.assertEqual(result["alert_decision"],"no_alert")
                    self.assertFalse(result["unattributed_attack_candidate"])
                    self.assertIsNone(result["state_estimate"]["q"])
                    self.assertTrue(any(r.startswith("missing_state_evidence:") for r in result["applicability"]["reasons"]))

    def test_uncalibrated_model_never_emits_unattributed_candidate(self):
        model=bundle([1]);model["uncertainty_thresholds"]["P3"]["calibrated"]=False
        result=evaluate_windows([window(verified=False)],model,enterprise_profile={})["results"][0]
        self.assertEqual(result["alert_decision"],"no_alert")
        self.assertFalse(result["unattributed_attack_candidate"])

    def test_state_transition_does_not_bridge_unknown_or_missing_interval(self):
        records=[window(0),window(1,verified=False),window(2),window(4)]
        results=evaluate_windows(records,bundle([1,2,3,4]),enterprise_profile={})["results"]
        self.assertEqual(results[1]["state_transition"]["status"],"unavailable")
        self.assertEqual(results[2]["state_transition"]["status"],"unavailable")
        self.assertEqual(results[3]["state_transition"]["status"],"unobserved_interval")

    def test_window_builder_declares_run_relative_interval(self):
        row=build_windows([{"event_id":"a","source":"flow","occurred_s":3.,"received_s":3.2}],
            window_seconds=2.5)[0]
        self.assertEqual(row["clock_domain"],"run_relative")
        self.assertEqual(row["window_index"],1)
        self.assertEqual(row["window_start_s"],2.5)
        self.assertEqual(row["window_end_s"],5.)
        self.assertEqual(row["window_seconds"],2.5)

    def test_replay_age_is_unknown_without_explicit_matching_clock(self):
        row=window()
        timing=evaluate_windows([copy.deepcopy(row)],bundle([1]))["results"][0]["state_estimate"]["timing"]
        self.assertIsNone(timing["observation_age_s"])
        self.assertIsNone(timing["evaluation_time_s"])
        self.assertAlmostEqual(timing["max_reported_delivery_lag_s"],.05)
        timing=evaluate_windows([copy.deepcopy(row)],bundle([1]),evaluation_time_s=2.,
            evaluation_clock_domain="run_relative")["results"][0]["state_estimate"]["timing"]
        self.assertAlmostEqual(timing["observation_age_s"],1.8)
        with self.assertRaisesRegex(ValueError,"explicit run_relative"):
            evaluate_windows([row],bundle([1]),evaluation_time_s=2.)
        row.pop("clock_domain")
        with self.assertRaisesRegex(ValueError,"same explicit clock"):
            evaluate_windows([row],bundle([1]),evaluation_time_s=2.,evaluation_clock_domain="run_relative")

    def test_model_hash_is_actual_loaded_artifact_and_missing_for_in_memory_bundle(self):
        model=bundle([1]);model["_runtime_model_sha256"]="forged"
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"model.joblib";joblib.dump(model,path)
            loaded=load_bundle(path)
            expected=hashlib.sha256(path.read_bytes()).hexdigest()
            output=evaluate_windows([window()],loaded)
            self.assertEqual(output["model_sha256"],expected)
            self.assertEqual(output["results"][0]["state_estimate"]["model_sha256"],expected)
        output=evaluate_windows([window()],bundle([1]))
        self.assertIsNone(output["model_sha256"])


if __name__=="__main__":unittest.main()
