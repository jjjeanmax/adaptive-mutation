"""The optional q2 evidence contract must run before all three model tiers."""
import copy
import tempfile
import unittest
from unittest.mock import patch

import evaluator_runtime as runtime
from test_q2_support import positive_profile, iam_fixture, calibration_fixture
from test_r07_runtime_variants import all_tiers
from test_r07_corporate_output import FixedStates, window


class Q2RuntimeAdmissionTests(unittest.TestCase):
    def test_missing_or_forged_snapshot_refuses_before_vectorization_for_each_tier(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = positive_profile()
            _, row, _ = iam_fixture(directory, profile)
            for tier in ('P1', 'P2', 'P3'):
                for evidence in (None, {'verified': True}):
                    with self.subTest(tier=tier, evidence=evidence), patch.object(runtime, 'vectorize_records') as vectorize:
                        with self.assertRaises(ValueError):
                            runtime.evaluate_windows([copy.deepcopy(row)], all_tiers(), variant=tier,
                                enterprise_profile=profile, q2_evidence=evidence)
                        vectorize.assert_not_called()

    def test_verified_and_separately_calibrated_pattern_supports_only_the_model_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = positive_profile()
            evidence, row, _ = iam_fixture(directory, profile)
            calibration, _ = calibration_fixture(directory, profile)
            for tier in ('P1', 'P2', 'P3'):
                for candidate in (0, 2):
                    with self.subTest(tier=tier, candidate=candidate):
                        models = all_tiers()
                        models['state_models'][tier] = FixedStates([candidate])
                        result = runtime.evaluate_windows([copy.deepcopy(row)], models, variant=tier,
                            enterprise_profile=profile, q2_evidence=evidence, q2_calibration=calibration)
                        self.assertEqual(result['results'][0]['predicted_state'], candidate)
                        self.assertEqual(result['q2_iam_admission']['admitted_unique_iam_observations'], 8)

    def test_retained_raw_batch_snapshot_cannot_retime_a_polling_record(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = positive_profile()
            evidence, row, _ = iam_fixture(directory, profile)
            row['events'][0]['received_s'] -= .01
            with patch.object(runtime, 'vectorize_records') as vectorize, self.assertRaisesRegex(ValueError, 'time_mismatch'):
                runtime.evaluate_windows([row], all_tiers(), enterprise_profile=profile, q2_evidence=evidence)
            vectorize.assert_not_called()

    def test_optional_artifacts_require_matching_profile_and_cannot_be_plain_flags(self):
        with patch.object(runtime, 'vectorize_records') as vectorize, self.assertRaisesRegex(ValueError, 'schema2'):
            runtime.evaluate_windows([window()], all_tiers(), q2_calibration={'calibrated': True})
        vectorize.assert_not_called()


if __name__ == '__main__':
    unittest.main()
