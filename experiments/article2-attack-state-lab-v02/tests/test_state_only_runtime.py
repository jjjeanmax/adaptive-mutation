"""Unannotated behaviors must remain unavailable rather than synthetic negatives."""
import unittest
from unittest.mock import patch

import evaluator_runtime as runtime
from test_r07_corporate_output import bundle, window


class StateOnlyRuntimeTests(unittest.TestCase):
    def test_explicit_state_only_bundle_keeps_state_and_unavailable_behavior_status(self):
        models = bundle([2])
        models.update(technique_classifier=None, behavior_claims=runtime.BEHAVIOR_UNAVAILABLE)
        result = runtime.evaluate_windows([window()], models)
        self.assertEqual(result['results'][0]['predicted_state'], 2)
        self.assertEqual(result['results'][0]['detected_behaviors'], [])
        self.assertEqual(result['results'][0]['detected_behaviors_status'], runtime.BEHAVIOR_UNAVAILABLE)
        self.assertEqual(result['behavior_claims'], runtime.BEHAVIOR_UNAVAILABLE)

    def test_implicit_missing_or_conflicting_classifier_refuses_before_features(self):
        for mode in ('missing', 'contradictory'):
            models = bundle([2])
            if mode == 'missing':models['technique_classifier'] = None
            else:models['behavior_claims'] = runtime.BEHAVIOR_UNAVAILABLE
            with self.subTest(mode=mode), patch.object(runtime, 'vectorize_records') as vectorize:
                with self.assertRaisesRegex(ValueError, 'state-only'):
                    runtime.evaluate_windows([window()], models)
                vectorize.assert_not_called()


if __name__ == '__main__':
    unittest.main()
