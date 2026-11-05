"""Numerical/protocol fixtures only, never measured corporate performance."""
import copy
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import numpy as np

import probability_calibration as calibration


PROTOCOL = "a" * 64


class ProbabilityCalibrationR08Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.truth = np.arange(240, dtype=int) % 6
        predicted = cls.truth.copy()
        predicted[np.arange(len(predicted)) % 10 == 0] = (predicted[np.arange(len(predicted)) % 10 == 0] + 1) % 6
        cls.logits = np.zeros((len(predicted), 6))
        cls.logits[np.arange(len(predicted)), predicted] = 10.
        cls.groups = ["calibration-session-" + str(i // 3) for i in range(len(predicted))]
        cls.fitted = calibration.fit_temperature(cls.logits, cls.truth,
            group_ids=cls.groups, protocol_sha256=PROTOCOL)
        if cls.fitted["status"] != "fitted":
            raise AssertionError(cls.fitted)

    def policy_data(self, n=180, *, groups=60):
        truth = np.arange(n, dtype=int) % 6
        p = np.full((n, 6), .002)
        p[np.arange(n), truth] = .99
        group_ids = ["policy-session-" + str(i % groups) for i in range(n)]
        return p, truth, group_ids

    def choose(self, *, probabilities=None, labels=None, group_ids=None, applicable=None,
               artifact=None, requirements=None):
        default_p, default_y, default_g = self.policy_data()
        probabilities = default_p if probabilities is None else probabilities
        labels = default_y if labels is None else labels
        group_ids = default_g if group_ids is None else group_ids
        applicable = [True] * len(labels) if applicable is None else applicable
        return calibration.select_policy(probabilities, labels, group_ids=group_ids,
            applicability_mask=applicable, calibration_artifact=self.fitted if artifact is None else artifact,
            protocol_sha256=PROTOCOL, requirements=requirements)

    def assess(self, p, policy, *, applicable=True, reasons=(), artifact=None, protocol=PROTOCOL):
        return calibration.assess_prediction(p, policy, applicable=applicable,
            applicability_reasons=reasons, calibration_artifact=self.fitted if artifact is None else artifact,
            protocol_sha256=protocol)

    def test_temperature_reduces_controlled_overconfidence_without_changing_argmax(self):
        artifact = self.fitted
        self.assertGreater(artifact["temperature"], 1.)
        self.assertLess(artifact["metrics"]["after"]["nll"], artifact["metrics"]["before"]["nll"])
        self.assertLess(artifact["metrics"]["after"]["multiclass_brier"], artifact["metrics"]["before"]["multiclass_brier"])
        transformed = calibration.apply_temperature(self.logits, artifact, protocol_sha256=PROTOCOL)
        np.testing.assert_array_equal(np.argmax(transformed, axis=1), np.argmax(self.logits, axis=1))
        np.testing.assert_allclose(transformed.sum(axis=1), 1., rtol=0, atol=1e-12)
        self.assertEqual(artifact["support"]["samples"], 240)
        self.assertEqual(artifact["support"]["groups"], 80)
        self.assertEqual(len(artifact["group_sha256"]), 80)
        self.assertNotIn("calibration-session", json.dumps(artifact))

    def test_repeated_windows_do_not_create_independent_calibration_support(self):
        artifact = calibration.fit_temperature(self.logits, self.truth,
            group_ids=["one-dependent-session"] * len(self.truth), protocol_sha256=PROTOCOL)
        self.assertEqual(artifact["status"], "insufficient_support")
        self.assertIsNone(artifact["temperature"])
        self.assertEqual(artifact["support"]["groups"], 1)
        with self.assertRaisesRegex(ValueError, "not fitted"):
            calibration.apply_temperature(self.logits, artifact, protocol_sha256=PROTOCOL)
        policy = self.choose(artifact=artifact)
        self.assertEqual(policy["status"], "uncalibrated")
        decision = self.assess([.99, .002, .002, .002, .002, .002], policy, artifact=artifact)
        self.assertEqual(decision["decision"], "abstain")
        self.assertIsNone(decision["predicted_state"])
        self.assertFalse(decision["attack_detected"])
        self.assertIn("temperature_calibration_not_fitted", decision["reasons"])

    def test_calibration_requires_each_state_and_software_fixture_override_is_explicit(self):
        y = np.zeros(240, dtype=int)
        artifact = calibration.fit_temperature(self.logits, y,
            group_ids=self.groups, protocol_sha256=PROTOCOL)
        self.assertEqual(artifact["status"], "insufficient_support")
        self.assertEqual(artifact["support"]["groups_per_state"]["q5"], 0)
        tiny_y = np.arange(6, dtype=int)
        tiny_logits = np.eye(6) * 2.
        tiny = calibration.fit_temperature(tiny_logits, tiny_y,
            group_ids=["fixture-cal-" + str(q) for q in range(6)], protocol_sha256=PROTOCOL,
            requirements={"min_samples": 6, "min_groups": 6, "min_groups_per_state": 1,
                          "temperature_bounds": [.05, 20.]})
        self.assertEqual(tiny["status"], "fitted")
        self.assertEqual(tiny["requirements"]["min_samples"], 6)
        self.assertEqual(calibration.CALIBRATION_REQUIREMENTS["min_samples"], 120)

    def test_optimizer_failure_or_worse_nll_never_publishes_identity_as_fitted(self):
        failed_result = SimpleNamespace(success=False, x=0., nfev=1)
        with patch.object(calibration, "minimize_scalar", return_value=failed_result):
            artifact = calibration.fit_temperature(self.logits, self.truth,
                group_ids=self.groups, protocol_sha256=PROTOCOL)
        self.assertEqual(artifact["status"], "optimization_failed")
        self.assertIsNone(artifact["temperature"])
        correct_logits = np.eye(6)[self.truth] * 4.
        worse_result = SimpleNamespace(success=True, x=float(np.log(20.)), nfev=1)
        with patch.object(calibration, "minimize_scalar", return_value=worse_result):
            artifact = calibration.fit_temperature(correct_logits, self.truth,
                group_ids=self.groups, protocol_sha256=PROTOCOL)
        self.assertEqual(artifact["status"], "objective_not_improved")
        self.assertIsNone(artifact["temperature"])
        self.assertIsNone(artifact["metrics"]["after"])
        self.assertGreater(artifact["metrics"]["rejected_candidate"]["nll"], artifact["metrics"]["before"]["nll"])

    def test_inputs_reject_booleans_nonfinite_labels_unknown_truth_and_bad_requirements(self):
        cases = [np.full((6, 6), True), np.full((6, 6), np.nan), np.ones((6, 5)),
                 np.asarray([["1"] * 6] * 6), []]
        for logits in cases:
            with self.subTest(logits=str(logits)[:30]), self.assertRaises(ValueError):
                calibration.fit_temperature(logits, list(range(6)), group_ids=["g"] * 6, protocol_sha256=PROTOCOL)
        for bad in ([True] * 240, [0.] * 240, [None] * 240, [6] * 240):
            with self.subTest(labels=str(bad[:2])), self.assertRaises(ValueError):
                calibration.fit_temperature(self.logits, bad, group_ids=self.groups, protocol_sha256=PROTOCOL)
        for bad in ("same-string", [""] * 240, [True] * 240):
            with self.subTest(groups=str(bad)[:30]), self.assertRaises(ValueError):
                calibration.fit_temperature(self.logits, self.truth, group_ids=bad, protocol_sha256=PROTOCOL)
        for requirement in ({}, {**calibration.CALIBRATION_REQUIREMENTS, "min_samples": True},
                            {**calibration.CALIBRATION_REQUIREMENTS, "temperature_bounds": [1., 20.]},
                            {**calibration.CALIBRATION_REQUIREMENTS, "temperature_bounds": [.05, float("inf")]}):
            with self.subTest(requirement=requirement), self.assertRaises(ValueError):
                calibration.fit_temperature(self.logits, self.truth, group_ids=self.groups,
                    protocol_sha256=PROTOCOL, requirements=requirement)

    def test_policy_applies_verified_gate_before_coverage_and_preserves_abstained_false_negatives(self):
        p, y, groups = self.policy_data()
        eligible = np.arange(len(y)) % 5 != 0
        artifact = self.choose(probabilities=p, labels=y, group_ids=groups, applicable=eligible)
        self.assertEqual(artifact["status"], "selected")
        metrics = artifact["metrics"]
        self.assertEqual(metrics["known_truth_windows"], 180)
        self.assertEqual(metrics["accepted"], 144)
        self.assertEqual(metrics["abstained"], 36)
        self.assertAlmostEqual(metrics["coverage_known_truth"], .8)
        self.assertEqual(metrics["binary"]["tp"], 120)
        self.assertEqual(metrics["binary"]["fn"], 30)
        self.assertEqual(metrics["binary"]["tn"], 30)
        self.assertEqual(metrics["binary"]["fp"], 0)
        self.assertEqual(metrics["empirical_selective_risk"], 0.)
        too_few_applicable = np.arange(len(y)) % 5 < 3
        rejected = self.choose(probabilities=p, labels=y, group_ids=groups, applicable=too_few_applicable)
        self.assertEqual(rejected["status"], "no_feasible_policy")
        self.assertIsNone(rejected["rule"])
        self.assertEqual(rejected["applicability"]["eligible_samples"], 108)

    def test_many_windows_in_twenty_nine_accepted_groups_cannot_satisfy_thirty_group_policy(self):
        p, y, groups = self.policy_data(n=180, groups=30)
        eligible = [group != "policy-session-29" for group in groups]
        artifact = self.choose(probabilities=p, labels=y, group_ids=groups, applicable=eligible)
        self.assertGreater(np.mean(eligible), .9)
        self.assertEqual(artifact["applicability"]["eligible_groups"], 29)
        self.assertEqual(artifact["status"], "no_feasible_policy")

    def test_unavailable_policy_scores_remain_in_coverage_q0_and_attack_denominators(self):
        p, y, groups = self.policy_data()
        missing = np.arange(len(y)) % 5 == 0
        values = [None if absent else row.tolist() for row, absent in zip(p, missing)]
        artifact = self.choose(probabilities=values, labels=y, group_ids=groups, applicable=~missing)
        self.assertEqual(artifact["status"], "selected")
        self.assertEqual(artifact["applicability"]["unavailable_probability_count"], 36)
        self.assertEqual(artifact["metrics"]["known_truth_windows"], 180)
        self.assertEqual(artifact["metrics"]["accepted"], 144)
        self.assertEqual(artifact["metrics"]["abstained"], 36)
        self.assertAlmostEqual(artifact["metrics"]["coverage_known_truth"], .8)
        self.assertEqual(artifact["metrics"]["binary"]["fn"], 30)
        self.assertEqual(artifact["metrics"]["binary"]["tn"], 30)
        with self.assertRaisesRegex(ValueError, "requires finite"):
            self.choose(probabilities=values, labels=y, group_ids=groups, applicable=[True] * len(y))
        absent = self.choose(probabilities=[None] * len(y), labels=y, group_ids=groups,
                             applicable=[False] * len(y))
        self.assertEqual(absent["status"], "no_feasible_policy")
        self.assertEqual(absent["applicability"]["unavailable_probability_count"], len(y))

    def test_unavailable_inference_has_no_uniform_posterior_or_candidate(self):
        policy = self.choose()
        refused = self.assess(None, policy, applicable=False, reasons=["insufficient_context_baseline"])
        self.assertEqual(refused["decision"], "abstain")
        self.assertFalse(refused["attack_detected"])
        for key in ("predicted_state", "candidate_state", "confidence", "margin", "attack_score"):
            self.assertIsNone(refused[key])
        self.assertEqual(refused["reasons"], ["insufficient_context_baseline", "state_probabilities_unavailable"])
        with self.assertRaisesRegex(ValueError, "requires finite"):
            self.assess(None, policy, applicable=True)

    def test_irreducible_high_confidence_errors_do_not_relax_risk_for_coverage(self):
        p, y, groups = self.policy_data()
        p[:] = .002
        p[:, 0] = .99
        artifact = self.choose(probabilities=p, labels=y, group_ids=groups)
        self.assertEqual(artifact["status"], "no_feasible_policy")
        self.assertIsNone(artifact["rule"])

    def test_calibration_policy_group_reuse_protocol_mismatch_and_boolean_masks_refuse(self):
        with self.assertRaisesRegex(ValueError, "groups overlap"):
            self.choose(group_ids=self.groups[:180])
        with self.assertRaisesRegex(ValueError, "boolean mask"):
            self.choose(applicable=[1] * 180)
        for requirements in ({}, {**calibration.POLICY_REQUIREMENTS, "min_accepted_groups": True},
                             {**calibration.POLICY_REQUIREMENTS, "max_fpr": float("nan")}):
            with self.subTest(requirements=requirements), self.assertRaises(ValueError):
                self.choose(requirements=requirements)
        bad = copy.deepcopy(self.fitted)
        bad["protocol_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "protocol"):
            self.choose(artifact=bad)

    def test_inference_cannot_promote_high_confidence_when_native_or_domain_gate_refuses(self):
        artifact = self.choose()
        p = [.0001, .0001, .0001, .9995, .0001, .0001]
        accepted = self.assess(p, artifact)
        self.assertEqual(accepted["decision"], "accepted")
        self.assertEqual(accepted["predicted_state"], 3)
        refused = self.assess(p, artifact, applicable=False, reasons=["missing_native_outcome:q3", "unseen_service_role_context"])
        self.assertEqual(refused["decision"], "abstain")
        self.assertIsNone(refused["predicted_state"])
        self.assertEqual(refused["candidate_state"], 3)
        self.assertFalse(refused["attack_detected"])
        self.assertEqual(refused["reasons"], ["missing_native_outcome:q3", "unseen_service_role_context"])
        with self.assertRaises(ValueError):
            self.assess(p, artifact, applicable=True, reasons=["conflicting_refusal"])
        with self.assertRaises(ValueError):
            self.assess(p, artifact, applicable=1)

    def test_artifact_round_trip_is_stable_and_modified_policy_or_calibration_refuses(self):
        before_logits, before_labels, before_groups = self.logits.copy(), self.truth.copy(), list(self.groups)
        clone = json.loads(json.dumps(self.fitted, allow_nan=False))
        np.testing.assert_array_equal(calibration.apply_temperature(self.logits, clone, protocol_sha256=PROTOCOL),
                                      calibration.apply_temperature(self.logits, self.fitted, protocol_sha256=PROTOCOL))
        policy = self.choose()
        p = [.99, .002, .002, .002, .002, .002]
        self.assertEqual(self.assess(p, json.loads(json.dumps(policy))), self.assess(p, policy))
        bad_calibration = copy.deepcopy(clone)
        bad_calibration["temperature"] = True
        with self.assertRaises(ValueError):
            calibration.apply_temperature(self.logits, bad_calibration, protocol_sha256=PROTOCOL)
        bad_calibration = copy.deepcopy(clone)
        bad_calibration["temperature"] *= 1.01
        with self.assertRaisesRegex(ValueError, "matching policy"):
            self.assess(p, policy, artifact=bad_calibration)
        bad_policy = copy.deepcopy(policy)
        bad_policy["rule"]["min_confidence"] = True
        with self.assertRaises(ValueError):
            self.assess(p, bad_policy)
        bad_policy = copy.deepcopy(policy)
        bad_policy["metrics"]["coverage_known_truth"] = .999
        with self.assertRaisesRegex(ValueError, "denominator"):
            self.assess(p, bad_policy)
        np.testing.assert_array_equal(self.logits, before_logits)
        np.testing.assert_array_equal(self.truth, before_labels)
        self.assertEqual(self.groups, before_groups)

    def test_small_or_one_class_policy_is_explicitly_unsuccessful(self):
        p, y, g = self.policy_data(n=60, groups=30)
        artifact = self.choose(probabilities=p, labels=y, group_ids=g)
        self.assertEqual(artifact["status"], "insufficient_support")
        p, y, g = self.policy_data()
        y[:] = 0
        artifact = self.choose(probabilities=p, labels=y, group_ids=g)
        self.assertEqual(artifact["status"], "insufficient_support")
        self.assertEqual(artifact["reason"], "policy_requires_known_benign_and_attack_samples")


if __name__ == "__main__":
    unittest.main()
