"""Independent variant review: source admission precedes every tier's features."""
import copy
import tempfile
import unittest
from unittest.mock import patch

import evaluator_runtime as runtime
from test_r07_corporate_output import FixedStates
import test_r07_native_outcomes as native_fixtures
from test_r07_native_outcomes import fact, profile, q3_facts, q4_facts
from test_r07_runtime_variants import all_tiers


class RuntimeVariantAdmissionReview(unittest.TestCase):
    def setUp(self):
        self.fixture = native_fixtures.NativeOutcomeTests("test_q3_requires_actual_linked_execution_not_endpoint_presence")

    def test_p1_p2_refuse_unknown_native_before_vectorization_and_prediction(self):
        for tier in ("P1", "P2"):
            for valid_context in (False, True):
                with self.subTest(tier=tier, valid_context=valid_context), tempfile.TemporaryDirectory() as directory:
                    valid = q3_facts() if valid_context else []
                    native, _ = self.fixture.snapshot(directory, valid)
                    unknown = fact("review-unknown-native", "discovery_action", time=.3)
                    unknown.update(sensor_id="management-operator-sensor", execution_unit="ssh.service")
                    windows = [self.fixture.window(valid + [unknown])]
                    models = all_tiers()
                    selected = models["state_models"][tier]
                    with patch.object(runtime, "vectorize_records") as vectorize, \
                         patch.object(selected, "predict_proba") as predict:
                        with self.assertRaisesRegex(ValueError, "native_admission_unenrolled_sensor"):
                            runtime.evaluate_windows(windows, models, variant=tier,
                                                     enterprise_profile=profile(), native_evidence=native)
                        vectorize.assert_not_called()
                        predict.assert_not_called()

    def test_missing_q3_q4_outcomes_abstain_symmetrically_after_valid_admission(self):
        cases = [(3, q3_facts()[1:], "missing_native_execution_context"),
                 (4, [event for event in q4_facts() if event["operation"] != "remote_authentication"],
                  "missing_native_remote_authentication")]
        for state, facts, reason in cases:
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                native, _ = self.fixture.snapshot(directory, facts)
                results = []
                for tier in ("P1", "P2", "P3"):
                    models = all_tiers();models["state_models"][tier] = FixedStates([state])
                    output = runtime.evaluate_windows([self.fixture.window(facts)], models, variant=tier,
                                                     enterprise_profile=profile(), native_evidence=native)
                    result = output["results"][0]
                    self.assertEqual(output["native_admission"]["admitted_native_observations"], len(facts))
                    self.assertIsNone(result["predicted_state"])
                    self.assertFalse(result["attack_detected"])
                    self.assertFalse(result["unattributed_attack_candidate"])
                    self.assertIn(reason, result["applicability"]["reasons"])
                    results.append((result["decision"], result["native_outcomes"]["reasons"]))
                self.assertEqual(results[0], results[1]);self.assertEqual(results[1], results[2])

    def test_valid_outcomes_permit_but_never_replace_each_tier_model_proposal(self):
        with tempfile.TemporaryDirectory() as directory:
            facts = q3_facts();native, _ = self.fixture.snapshot(directory, facts)
            windows = [self.fixture.window(facts)]
            for tier in ("P1", "P2", "P3"):
                with self.subTest(tier=tier):
                    models = all_tiers();models["state_models"][tier] = FixedStates([3])
                    accepted = runtime.evaluate_windows(copy.deepcopy(windows), models, variant=tier,
                                                        enterprise_profile=profile(), native_evidence=native)
                    self.assertEqual(accepted["results"][0]["predicted_state"], 3)
                    models["state_models"][tier] = FixedStates([1])
                    proposed = runtime.evaluate_windows(copy.deepcopy(windows), models, variant=tier,
                                                        enterprise_profile=profile(), native_evidence=native)
                    self.assertEqual(proposed["results"][0]["predicted_state"], 1)
                    self.assertFalse(proposed["results"][0]["native_outcomes"]["required"])


if __name__ == "__main__":unittest.main()
