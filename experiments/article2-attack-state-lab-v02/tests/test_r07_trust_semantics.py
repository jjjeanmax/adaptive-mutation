"""Regressions for trust metadata and behavior-classification inputs."""
import unittest
import json
import tempfile
from pathlib import Path

import numpy as np

from source_trust import assess_source_context, aggregate_source_context
from technique_classifier import TechniqueClassifier
from telemetry_adapter import normalize_events
from r07_scenarios import ATTACKS, generate


class SourceTrustContractTests(unittest.TestCase):
    def event(self, **extra):
        return {"event_id":"one", "source":"http", "occurred_s":0.0,
                "received_s":0.01, "route":"/profile", "status":200, **extra}

    def approved(self, **extra):
        return {"identity_verified":True, "allowlisted":True,
                "approved_ticket_active":True, "scope_match":True,
                "window_valid":True, "principal_type":"tester", **extra}

    def test_missing_context_stays_missing_after_repeated_normalization(self):
        first=normalize_events([self.event()])["events"]
        second=normalize_events(first)["events"]
        self.assertEqual(first,second)
        self.assertEqual(aggregate_source_context(second)["source_context_missing_fraction"],1.0)

    def test_explicit_context_stays_present_after_repeated_normalization(self):
        first=normalize_events([self.event(source_context={"allowlisted":False})])["events"]
        second=normalize_events(first)["events"]
        self.assertEqual(first,second)
        self.assertEqual(aggregate_source_context(second)["source_context_missing_fraction"],0.0)

    def test_truthy_non_boolean_flags_never_authorize(self):
        for field in ("identity_verified","allowlisted","approved_ticket_active",
                      "scope_match","window_valid"):
            for malformed in ("false","true",1,[],{}):
                context=self.approved(**{field:malformed})
                with self.subTest(field=field,value=malformed):
                    with self.assertRaises(ValueError):
                        assess_source_context(context)
                    self.assertEqual(normalize_events([self.event(source_context=context)])
                                     ["counts"]["accepted"],0)

    def test_presence_marker_must_be_boolean(self):
        with self.assertRaises(ValueError):
            assess_source_context({},context_present="false")
        result=normalize_events([self.event(source_context_present="false")])
        self.assertEqual(result["counts"]["rejected"],{"invalid_source_context":1})

    def test_allowlist_does_not_override_scope_ticket_or_time(self):
        for field in ("approved_ticket_active","scope_match","window_valid"):
            result=assess_source_context(self.approved(**{field:False}))
            self.assertEqual(result["source_allowlisted"],1)
            self.assertEqual(result["source_authorized_test"],0)

    def test_vpn_qa_needs_verified_identity_and_authorization(self):
        good=self.approved(allowlisted=False,corporate_vpn=True)
        self.assertEqual(assess_source_context(good)["source_authorized_test"],1)
        self.assertEqual(assess_source_context({**good,"identity_verified":False})
                         ["source_authorized_test"],0)

    def test_unknown_source_only_describes_context(self):
        result=assess_source_context({})
        self.assertEqual(result["source_untrusted_external"],1)
        self.assertFalse({"attack_binary","attack_id","predicted_state"}.intersection(result))

    def test_non_finite_times_and_numeric_fields_are_rejected_without_crashing(self):
        for field in ("occurred_s","received_s","latency_ms","bytes","status","parameter_count"):
            for value in (float("nan"),float("inf"),"invalid"):
                with self.subTest(field=field,value=value):
                    result=normalize_events([self.event(**{field:value})])
                    self.assertEqual(result["counts"]["accepted"],0)


class TechniqueContractTests(unittest.TestCase):
    def classifier(self, score=0.5):
        classifier=TechniqueClassifier(["x"])
        width=len(classifier.labels)
        class DummyModel:
            def predict_proba(self, x):
                return np.full((len(x),width),score)
        classifier.model=DummyModel()
        return classifier

    def test_fractional_or_unknown_targets_are_rejected_before_integer_conversion(self):
        classifier=self.classifier()
        for value in (0.5,1.5,2,-1,"unknown"):
            targets=np.full((10,len(classifier.labels)),value)
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    classifier.fit([{"x":0.0}]*10,targets)
                with self.assertRaises(ValueError):
                    classifier.calibrate_thresholds([{"x":0.0}]*10,targets,min_benign=1)

    def test_zero_negative_support_is_never_calibrated(self):
        classifier=self.classifier()
        targets=np.ones((10,len(classifier.labels)),dtype=int)
        for support in (0,-1,True,1.5):
            with self.assertRaises(ValueError):
                classifier.calibrate_thresholds([{"x":0.0}]*10,targets,min_benign=support)
        report=classifier.calibrate_thresholds([{"x":0.0}]*10,targets,min_benign=1)
        self.assertTrue(all(not item["calibrated"] for item in report))
        self.assertEqual(classifier.predict_one({"x":0.0}),[])

    def test_non_finite_or_out_of_range_model_scores_are_rejected(self):
        for score in (float("nan"),float("inf"),-0.1,1.1):
            classifier=self.classifier(score)
            with self.assertRaises(ValueError):
                classifier.predict_one({"x":0.0})

    def test_calibration_negative_support_is_explicit(self):
        classifier=self.classifier()
        targets=np.zeros((10,len(classifier.labels)),dtype=int)
        report=classifier.calibrate_thresholds([{"x":0.0}]*10,targets,min_benign=5)
        self.assertTrue(all(item["negative_support"]==10 for item in report))
        self.assertTrue(all("including other attacks" in item["negative_population"] for item in report))

    def test_all_scenario_labels_and_attack_ids_agree_with_taxonomy(self):
        taxonomy={item["behavior"]:item for item in self.classifier().taxonomy["mappings"]}
        self.assertEqual(set(ATTACKS),set(taxonomy))
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"fixture.jsonl"
            generate(path,seed=443,families=5)
            rows=[json.loads(line) for line in path.read_text().splitlines()]
        active_behaviors=set()
        for row in rows:
            behaviors=row["behavior_labels"]
            self.assertEqual(len(behaviors),len(set(behaviors)))
            self.assertFalse(set(behaviors)-set(taxonomy))
            expected_ids={attack_id for behavior in behaviors
                          for attack_id in taxonomy[behavior]["attack_ids"]}
            self.assertEqual(set(row["attack_ids"]),expected_ids)
            self.assertEqual(bool(behaviors),bool(row["attack_binary"]))
            self.assertEqual(row["behavior_label"],behaviors[0] if len(behaviors)==1 else None)
            active_behaviors.update(behaviors)
        self.assertEqual(active_behaviors,set(ATTACKS))


if __name__=="__main__":
    unittest.main()
