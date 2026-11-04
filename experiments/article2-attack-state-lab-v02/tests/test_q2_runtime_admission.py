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

    def test_repeated_iam_anchors_refuse_before_each_tier_features(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = positive_profile()
            evidence, row, _ = iam_fixture(directory, profile)
            within = copy.deepcopy(row)
            within['events'].append(copy.deepcopy(within['events'][0]))
            split_left, split_right = copy.deepcopy(row), copy.deepcopy(row)
            split_left['events'], split_right['events'] = split_left['events'][:4], split_right['events'][4:]
            cases = [([within], 'replayed_event'), ([row, copy.deepcopy(row)], 'replayed_event'),
                     ([split_left, split_right], 'replayed_window')]
            for tier in ('P1', 'P2', 'P3'):
                for rows, reason in cases:
                    with self.subTest(tier=tier, reason=reason):
                        models = all_tiers()
                        with patch.object(runtime, 'vectorize_records') as vectorize, \
                             patch.object(models['state_models'][tier], 'predict_proba') as predict:
                            with self.assertRaisesRegex(ValueError, reason):
                                runtime.evaluate_windows(copy.deepcopy(rows), models, variant=tier,
                                    enterprise_profile=profile, q2_evidence=evidence)
                            vectorize.assert_not_called()
                            predict.assert_not_called()

    def test_iam_receipt_cannot_be_repackaged_into_another_window(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = positive_profile()
            evidence, row, _ = iam_fixture(directory, profile)
            for change in ({'window_index': 3, 'window_start_s': 3., 'window_end_s': 4.},
                           {'window_end_s': 999.}, {'window_seconds': True}):
                bad = {**copy.deepcopy(row), **change}
                for tier in ('P1', 'P2', 'P3'):
                    with self.subTest(tier=tier, change=change), patch.object(runtime, 'vectorize_records') as vectorize:
                        with self.assertRaisesRegex(ValueError, 'receipt_bucket_mismatch'):
                            runtime.evaluate_windows([copy.deepcopy(bad)], all_tiers(), variant=tier,
                                enterprise_profile=profile, q2_evidence=evidence)
                        vectorize.assert_not_called()


if __name__ == '__main__':
    unittest.main()
