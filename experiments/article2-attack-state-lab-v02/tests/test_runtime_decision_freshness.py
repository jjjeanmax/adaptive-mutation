"""Explicit decision time expires evidence without changing observations/models."""
import copy
import tempfile
import unittest
from unittest.mock import patch

from enterprise_applicability import assess_applicability
import evaluator_runtime as runtime
import test_q2_support as q2
import test_r07_native_outcomes as native
import test_r07_collection_outcomes as collection
from test_r07_corporate_output import FixedStates, window
from test_r07_runtime_variants import all_tiers


class DecisionFreshnessTests(unittest.TestCase):
    def test_later_decision_expires_native_q3_q4_q5_without_changing_probabilities(self):
        for state in (3, 4, 5):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                profile = collection.profile() if state == 5 else native.profile()
                # This deliberately looser common age budget isolates the
                # native 30-second prerequisite from the common source gate.
                profile['max_observation_age_s'] = 1000.
                facts = (native.q3_facts() if state == 3 else native.q4_facts() if state == 4 else
                         [native.fact('freshness-exec', 'execution_context'),
                          native.fact('freshness-read', 'collection_action', time=.2)])
                helper = native.NativeOutcomeTests()
                with patch.object(native, 'profile', return_value=profile):
                    snapshot, _ = helper.snapshot(directory, facts)
                original = helper.window(facts)
                times = [(event['occurred_s'], event['received_s']) for event in original['events']]
                for tier in ('P1', 'P2', 'P3'):
                    with self.subTest(tier=tier):
                        models = all_tiers();models['state_models'][tier] = FixedStates([state])
                        before = runtime.evaluate_windows([copy.deepcopy(original)], models, variant=tier,
                            enterprise_profile=profile, native_evidence=snapshot)['results'][0]
                        replay = copy.deepcopy(original)
                        after = runtime.evaluate_windows([replay], models, variant=tier,
                            enterprise_profile=profile, native_evidence=snapshot, evaluation_time_s=100.,
                            evaluation_clock_domain='run_relative')['results'][0]
                        self.assertEqual(before['predicted_state'], state)
                        self.assertIsNone(after['predicted_state'])
                        self.assertIn('stale_native_outcome', after['native_outcomes']['reasons'])
                        self.assertNotIn('stale_observations_at_decision_time', after['applicability']['reasons'])
                        self.assertEqual(before['state_distribution'], after['state_distribution'])
                        self.assertEqual(times, [(event['occurred_s'], event['received_s']) for event in replay['events']])

    def test_q2_calibrated_pattern_expires_at_later_decision(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = q2.positive_profile();profile['max_observation_age_s'] = 1000.
            evidence, row, _ = q2.iam_fixture(directory, profile)
            calibration, _ = q2.calibration_fixture(directory, profile)
            for tier in ('P1', 'P2', 'P3'):
                models = all_tiers();models['state_models'][tier] = FixedStates([2])
                common = dict(variant=tier, enterprise_profile=profile, q2_evidence=evidence, q2_calibration=calibration)
                before = runtime.evaluate_windows([copy.deepcopy(row)], models, **common)['results'][0]
                after = runtime.evaluate_windows([copy.deepcopy(row)], models, **common, evaluation_time_s=100.,
                    evaluation_clock_domain='run_relative')['results'][0]
                self.assertEqual(before['predicted_state'], 2)
                self.assertIsNone(after['predicted_state'])
                support = after['applicability']['q2_support']
                self.assertFalse(support['credential_diagnostics']['pattern_match'])
                self.assertIn('missing_q2_current_verified_failed_attempt', support['reasons'])
                self.assertEqual(before['state_distribution'], after['state_distribution'])

    def test_q0_http_also_needs_fresh_observations_at_explicit_decision_time(self):
        for tier in ('P1', 'P2', 'P3'):
            models = all_tiers();models['state_models'][tier] = FixedStates([0])
            original = window(sources=('http',))
            common = dict(variant=tier, enterprise_profile={})
            before = runtime.evaluate_windows([copy.deepcopy(original)], models, **common)['results'][0]
            after = runtime.evaluate_windows([copy.deepcopy(original)], models, **common, evaluation_time_s=100.,
                evaluation_clock_domain='run_relative')['results'][0]
            self.assertEqual(before['predicted_state'], 0)
            self.assertIsNone(after['predicted_state'])
            self.assertIn('stale_observations_at_decision_time', after['applicability']['reasons'])
            self.assertEqual(before['state_distribution'], after['state_distribution'])

    def test_common_age_budget_and_delivery_lag_remain_independent(self):
        row = window(sources=('http',))
        explicit = assess_applicability(row, 0, {'max_delivery_lag_s': 30., 'max_observation_age_s': 1.}, decision_time_s=2.)
        fallback = assess_applicability(row, 0, {'max_delivery_lag_s': 1.}, decision_time_s=2.)
        for result in (explicit, fallback):
            self.assertIn('stale_observations_at_decision_time', result['reasons'])
            self.assertNotIn('stale_observations', result['reasons'])
        delayed = assess_applicability(row, 0, {'max_delivery_lag_s': .01, 'max_observation_age_s': 100.}, decision_time_s=2.)
        self.assertIn('stale_observations', delayed['reasons'])
        self.assertNotIn('stale_observations_at_decision_time', delayed['reasons'])

    def test_no_explicit_decision_time_keeps_default_output_and_sources(self):
        models = all_tiers()
        original = window(sources=('http',))
        implicit = runtime.evaluate_windows([copy.deepcopy(original)], models, enterprise_profile={})
        explicit_none = runtime.evaluate_windows([copy.deepcopy(original)], models, enterprise_profile={}, evaluation_time_s=None)
        self.assertEqual(implicit, explicit_none)
        self.assertTrue(assess_applicability(original, 0, {'max_observation_age_s': 0.})['applicable'])

    def test_invalid_age_budget_or_decision_clock_refuses(self):
        row = window(sources=('http',))
        for budget in (float('nan'), -1., True):
            with self.subTest(budget=budget), self.assertRaisesRegex(ValueError, 'max_observation_age_s'):
                assess_applicability(row, 0, {'max_observation_age_s': budget}, decision_time_s=2.)
        with self.assertRaisesRegex(ValueError, 'precede'):
            assess_applicability(row, 0, {}, decision_time_s=.1)


if __name__ == '__main__':
    unittest.main()
