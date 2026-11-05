"""Composed signed-input runtime fixtures, never corporate quality estimates."""
import copy
from pathlib import Path
import tempfile
import unittest

import numpy as np

from elapsed_state_filter import fit_elapsed_transition
import enterprise_features_r08 as features
import enterprise_inputs_r08 as inputs
import enterprise_runtime_r08 as runtime
from probability_calibration import fit_temperature, select_policy
from state_estimator import SupervisedStateEstimator
import test_enterprise_features_r08 as feature_fixture


class EnterpriseRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        feature_fixture.EnterpriseFeatureTests.setUpClass()
        labels = np.arange(240, dtype=int) % 6
        logits = np.eye(6)[labels]*4
        cls.calibration = fit_temperature(logits, labels,
            group_ids=["fixture-cal-"+str(i//3) for i in range(240)], protocol_sha256=inputs.PROTOCOL_SHA256)
        probabilities = np.full((240, 6), .002)
        probabilities[np.arange(240), labels] = .99
        cls.policy = select_policy(probabilities, labels,
            group_ids=["fixture-policy-"+str(i//3) for i in range(240)],
            applicability_mask=[True]*240, protocol_sha256=inputs.PROTOCOL_SHA256,
            calibration_artifact=cls.calibration)
        if cls.policy["status"] != "selected":raise AssertionError(cls.policy)

    @classmethod
    def tearDownClass(cls):
        feature_fixture.EnterpriseFeatureTests.tearDownClass()

    def bundle(self, directory, *, approved=False):
        fixture = feature_fixture.EnterpriseFeatureTests(methodName="runTest")
        source = feature_fixture.source_fixture.EnterpriseInputTests(methodName="runTest")
        rows, profile, native, authorization = source.loaded(Path(directory), approved=approved)
        batch = inputs.admit_inputs(rows, profile, authorization, native)
        prepared = features.prepare_features(batch)
        baseline = fixture.fitted_baseline(prepared[0])
        # Artificial labeled rows exercise numerical composition only. They do
        # not relabel the protected observation or enter measured experiments.
        rows = [({"state_label": q}, {name: float(q+j/10) for j, name in enumerate(features.FEATURE_NAMES)})
                for q in range(6) for _ in range(2)]
        classifier = SupervisedStateEstimator(features.FEATURE_NAMES).fit(rows)
        variant = {"calibration": None, "policy": None, "status": "unavailable_or_unselected"}
        bundle = {"schema_version": 1, "kind": runtime.KIND, "protocol_sha256": inputs.PROTOCOL_SHA256,
            "feature_schema_id": features.FEATURE_SCHEMA_ID, "feature_names": list(features.FEATURE_NAMES),
            "baseline": baseline.to_dict(), "classifier": classifier, "temporal": None,
            "variants": {name: copy.deepcopy(variant) for name in runtime.VARIANTS},
            "provenance": {"kind": "artificial_software_fixture"}, "software_fixture": True}
        return batch, bundle

    def evaluate(self, batch, bundle, **kwargs):
        return runtime.evaluate_batch(batch, bundle, allow_software_fixture=True, **kwargs)

    def fitted_configuration(self, bundle, variant):
        calibration = copy.deepcopy(self.calibration)
        calibration["score_source_sha256"] = runtime.score_source_sha256(bundle, variant)
        labels = np.arange(240, dtype=int) % 6
        probabilities = np.full((240, 6), .002)
        probabilities[np.arange(240), labels] = .99
        policy = select_policy(probabilities, labels, group_ids=["fixture-policy-"+str(i//3) for i in range(240)],
            applicability_mask=[True]*240, protocol_sha256=inputs.PROTOCOL_SHA256, calibration_artifact=calibration)
        return {"calibration": calibration, "policy": policy, "status": "selected_research_candidate"}

    def test_fixture_cannot_be_silently_presented_as_measured_model(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, bundle = self.bundle(directory)
            with self.assertRaisesRegex(ValueError, "software fixture"):
                runtime.evaluate_batch(batch, bundle)
            bundle["software_fixture"] = False
            with self.assertRaisesRegex(ValueError, "baseline support"):
                runtime.evaluate_batch(batch, bundle)

    def test_uncalibrated_scores_are_preserved_but_never_called_confidence(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, bundle = self.bundle(directory)
            before = copy.deepcopy(batch.records)
            result = self.evaluate(batch, bundle)
            self.assertFalse(result["ground_truth_used"])
            self.assertEqual(batch.records, before)
            for row in result["results"]:
                self.assertIsNotNone(row["raw_distribution"])
                self.assertEqual(row["raw_distribution"], row["final_uncalibrated_distribution"])
                self.assertIsNone(row["calibrated_distribution"])
                self.assertEqual(row["coverage"], "unobserved")
                self.assertEqual(row["decision"]["decision"], "abstain")
                self.assertIsNone(row["decision"]["confidence"])
                self.assertFalse(row["decision"]["attack_detected"])
                self.assertFalse(row["transition"]["observed_transition"])

    def test_unfitted_elapsed_variant_does_not_fall_back_to_unfiltered_scores(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, bundle = self.bundle(directory)
            result = self.evaluate(batch, bundle, variant=runtime.VARIANTS[1])
            self.assertEqual(len(result["results"]), len(batch.records))
            for row in result["results"]:
                self.assertIsNotNone(row["raw_distribution"])
                self.assertIsNone(row["final_uncalibrated_distribution"])
                self.assertIn("elapsed_train_support_unavailable", row["decision"]["reasons"])

    def test_matching_policy_and_temperature_cannot_bypass_native_authorization_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, bundle = self.bundle(directory, approved=True)
            # Make the shared fitted classifier propose an observed dual-use
            # native action. Its valid QA permit does not establish an attack.
            classifier = bundle["classifier"].model[-1]
            classifier.coef_[:] = 0
            classifier.intercept_[:] = -20
            classifier.intercept_[3] = 20
            bundle["variants"][runtime.VARIANTS[0]] = self.fitted_configuration(bundle, runtime.VARIANTS[0])
            result = self.evaluate(batch, bundle)
            for row in result["results"]:
                self.assertIsNotNone(row["calibrated_distribution"])
                self.assertEqual(row["decision"]["candidate_state"], 3)
                self.assertEqual(row["decision"]["decision"], "abstain")
                self.assertIn("conservative_approved_native_dual_use_uncertain", row["decision"]["reasons"])
                self.assertTrue(row["evidence"]["observed_effects"])

    def test_ample_endpoint_labels_do_not_manufacture_a_trained_continuous_path(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, bundle = self.bundle(directory)
            episodes = [{"trajectory_id": "fixture-"+str(i), "samples": [
                {"receipt_time_s": j+1, "state_label": q, "coverage": "observed"}
                for j, q in enumerate(np.repeat(np.arange(6), 22).tolist())]} for i in range(10)]
            bundle["temporal"] = fit_elapsed_transition(episodes, inputs.load_protocol(),
                protocol_sha256=inputs.PROTOCOL_SHA256)
            self.assertEqual(bundle["temporal"]["status"], "refused_state_path_not_independently_confirmed")
            result = self.evaluate(batch, bundle, variant=runtime.VARIANTS[1])
            for row in result["results"]:
                self.assertIsNotNone(row["raw_distribution"])
                self.assertIsNone(row["final_uncalibrated_distribution"])
                self.assertIsNone(row["calibrated_distribution"])
                self.assertEqual(row["decision"]["decision"], "abstain")

    def test_slow_decisions_preserve_original_scores_and_model_asof(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, bundle = self.bundle(directory)
            original = self.evaluate(batch, bundle)
            delayed = self.evaluate(batch, bundle, decision_times=[row["first_receipt_s"]+120 for row in original["results"]])
            for first, late in zip(original["results"], delayed["results"]):
                self.assertEqual(first["raw_distribution"], late["raw_distribution"])
                self.assertEqual(first["first_receipt_s"], late["first_receipt_s"])
                self.assertEqual(first["model_asof_s"], late["model_asof_s"])
                self.assertEqual(first["decision_time_s"]+120, late["decision_time_s"])

    def test_artifacts_from_another_protocol_or_policy_calibration_pair_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, bundle = self.bundle(directory)
            bundle["variants"][runtime.VARIANTS[0]] = self.fitted_configuration(bundle, runtime.VARIANTS[0])
            calibration = copy.deepcopy(bundle["variants"][runtime.VARIANTS[0]]["calibration"])
            calibration["temperature"] *= 1.01
            bundle["variants"][runtime.VARIANTS[0]] = {"calibration": calibration,
                "policy": bundle["variants"][runtime.VARIANTS[0]]["policy"], "status": "selected_research_candidate"}
            with self.assertRaisesRegex(ValueError, "matching policy"):
                self.evaluate(batch, bundle)

    def test_temperature_artifact_cannot_move_between_variants_or_changed_classifiers(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, bundle = self.bundle(directory)
            fitted = self.fitted_configuration(bundle, runtime.VARIANTS[0])
            bundle["variants"][runtime.VARIANTS[1]] = copy.deepcopy(fitted)
            with self.assertRaisesRegex(ValueError, "another model"):
                self.evaluate(batch, bundle)
            bundle["variants"][runtime.VARIANTS[1]] = {"calibration": None, "policy": None, "status": "unavailable_or_unselected"}
            bundle["variants"][runtime.VARIANTS[0]] = fitted
            bundle["classifier"].model[-1].intercept_[0] += .01
            with self.assertRaisesRegex(ValueError, "another model"):
                self.evaluate(batch, bundle)

    def test_changing_scaler_or_solver_cannot_preserve_a_calibration_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, bundle = self.bundle(directory)
            variant = runtime.VARIANTS[0]
            bundle["variants"][variant] = self.fitted_configuration(bundle, variant)
            original = runtime.score_source_sha256(bundle, variant)
            bundle["classifier"].model[0].with_mean = False
            self.assertNotEqual(original, runtime.score_source_sha256(bundle, variant))
            with self.assertRaisesRegex(ValueError, "preregistered classifier"):
                self.evaluate(batch, bundle)
            bundle["classifier"].model[0].with_mean = True
            bundle["classifier"].model[-1].solver = "liblinear"
            with self.assertRaisesRegex(ValueError, "preregistered classifier"):
                self.evaluate(batch, bundle)


if __name__ == "__main__":
    unittest.main()
