"""q5 may claim observed collection without claiming remote delivery."""
import copy
import tempfile
import unittest
from unittest.mock import patch

import enterprise_context as context
import evaluator_runtime as runtime
import test_r07_native_outcomes as fixtures
from test_r07_runtime_variants import all_tiers
from test_r07_corporate_output import FixedStates


def profile():
    value = fixtures.profile()
    value['collection_outcome_contract'] = copy.deepcopy(context.COLLECTION_CONTRACT)
    value['state_source_requirements']['q5'] = [['endpoint']]
    return value


class CollectionOutcomesTests(unittest.TestCase):
    def setUp(self):
        self.helper = fixtures.NativeOutcomeTests()
        self.profile = profile()

    def facts(self):
        return [fixtures.fact('exec-for-read', 'execution_context'),
                fixtures.fact('audited-read', 'collection_action', time=.2)]

    def snapshot(self, directory, facts):
        with patch.object(fixtures, 'profile', return_value=self.profile):
            return self.helper.snapshot(directory, facts)[0]

    def test_collection_supports_q5_only_when_the_model_proposes_it(self):
        with tempfile.TemporaryDirectory() as directory:
            facts = self.facts(); snapshot = self.snapshot(directory, facts)
            for tier in ('P1', 'P2', 'P3'):
                for candidate in (0, 5):
                    with self.subTest(tier=tier, candidate=candidate):
                        models = all_tiers(); models['state_models'][tier] = FixedStates([candidate])
                        result = runtime.evaluate_windows([self.helper.window(facts)], models, variant=tier,
                            enterprise_profile=self.profile, native_evidence=snapshot)['results'][0]
                        self.assertEqual(result['predicted_state'], candidate)
                        if candidate == 5:
                            self.assertEqual(len(result['native_outcomes']['evidence_refs']), 2)
                            self.assertIn('no proof of remote delivery', result['native_outcomes']['interpretation'])

    def test_original_profile_cannot_admit_the_new_collection_operation(self):
        with tempfile.TemporaryDirectory() as directory:
            facts = self.facts(); snapshot = self.snapshot(directory, facts)
            with patch.object(runtime, 'vectorize_records') as vectorize, self.assertRaisesRegex(ValueError, 'collection_contract_missing'):
                runtime.evaluate_windows([self.helper.window(facts)], all_tiers(),
                    enterprise_profile=fixtures.profile(), native_evidence=snapshot)
            vectorize.assert_not_called()

    def test_failed_read_and_different_process_boot_or_session_do_not_supply_q5(self):
        for key, value in (('result', 'failure'), ('process_ref', 'different-process'),
                           ('boot_id', 'different-boot'), ('session_id', 'different-session')):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as directory:
                facts = self.facts(); facts[-1][key] = value
                if key == 'session_id':
                    with self.assertRaisesRegex(ValueError, 'conflicting native process/session'):
                        self.snapshot(directory, facts)
                    continue
                snapshot = self.snapshot(directory, facts)
                result = context.assess_native_outcomes(self.helper.window(facts), 5, self.profile, snapshot, set())
                self.assertFalse(result['applicable'])

    def test_received_execution_history_supports_read_but_future_receipt_does_not(self):
        with tempfile.TemporaryDirectory() as directory:
            facts = self.facts(); snapshot = self.snapshot(directory, facts)
            earlier, current = self.helper.window(facts[:1]), self.helper.window(facts[1:], 1)
            history = context.NativeOutcomeHistory(self.profile, snapshot)
            history.observe(earlier); history.observe(current)
            self.assertTrue(context.assess_native_outcomes(current, 5, self.profile, snapshot, set(), history=history)['applicable'])
            empty = context.NativeOutcomeHistory(self.profile, snapshot); empty.observe(current)
            self.assertFalse(context.assess_native_outcomes(current, 5, self.profile, snapshot, set(), history=empty)['applicable'])

    def test_read_anchor_is_single_use_and_expires(self):
        with tempfile.TemporaryDirectory() as directory:
            facts = self.facts(); snapshot = self.snapshot(directory, facts); row = self.helper.window(facts)
            consumed = set()
            self.assertTrue(context.assess_native_outcomes(row, 5, self.profile, snapshot, consumed)['applicable'])
            self.assertFalse(context.assess_native_outcomes(row, 5, self.profile, snapshot, consumed)['applicable'])
            for event in row['events']:event['received_s'] = 40.
            self.assertFalse(context.assess_native_outcomes(row, 5, self.profile, snapshot, set())['applicable'])

    def test_bytes_or_http_success_without_native_read_proof_are_insufficient(self):
        row = self.helper.window([])
        row['events'] = [{'event_id': 'web-only', 'source': 'http', 'operation': 'http_request',
            'occurred_s': .1, 'received_s': .2, 'status': 200, 'bytes': 4096}]
        result = context.assess_native_outcomes(row, 5, self.profile, None, set())
        self.assertFalse(result['applicable'])


if __name__ == '__main__':
    unittest.main()
