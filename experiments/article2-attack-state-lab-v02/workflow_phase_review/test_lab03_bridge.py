import copy
import json
import unittest

from .lab03_bridge import LAB03, consumer, diagnose_lab03
from .relation import ABSENT, CODES, PHASES, Witness, interpret


class PhaseConsumerTests(unittest.TestCase):
    def test_six_candidates_and_singleton_retain_only_their_set_semantics(self):
        key = ['sample-entity', 'sample-sid', 'sample-epoch', 'sample-scope', 'clock/sample-boot']
        witness = Witness(tuple(key), 'benign_exclusive_task', 0, 100, 1, 'sample-assertion')
        for evidence, expected in (([], list(PHASES)), ([witness], ['q0'])):
            row = interpret(key, 5, dict.fromkeys(CODES, 0), dict.fromkeys(CODES, ABSENT), evidence)
            # Even a fitted pair of W probabilities cannot be substituted for a phase distribution.
            row['work_probability'] = dict.fromkeys(CODES, 0.99)
            before = copy.deepcopy(row)
            out = diagnose_lab03(row)
            self.assertEqual(row, before)
            self.assertEqual((out['phases'], out['binding'], out['tick_ns']), (expected, key, 5))
            self.assertIsNone(out['distribution'])
            self.assertIsNone(out['candidate_states'])
            self.assertFalse(out['lab03_admissible'])
            self.assertFalse(out['lab03_set_usable'])
            self.assertIn('distribution_invalid', out['hard_refusals'])
            self.assertEqual(out['policy_actions'], dict.fromkeys(consumer.POLICIES, 'a0'))
            self.assertFalse(out['automatic_defender_action_authorized'])
            self.assertEqual(out['actions_executed'], [])

    def test_absence_of_distribution_is_an_independent_hard_refusal(self):
        # Published Lab03 test fixture with valid identity, source clocks, profile and support.
        data = json.loads((LAB03 / 'config' / 'producer_record_example_v3draft2.json').read_bytes())
        self.assertTrue(data['fixture'])
        row, envelope = data['v4_row'], data['envelope']
        kw = dict(data['consumer'])
        registry = data['registry_expected_by_consumer']
        kw.update(profile=consumer.profile(max_state_age_upper_s=10, max_evidence_age_upper_s=10,
                                           tau=0.8, fixture=True, fixture_note='gate isolation regression'),
                  registry=consumer.native_bridge_v3.registry(**registry))
        kw = {k: kw[k] for k in ('received_s', 'observation_cutoff_s', 'controller_clock_domain', 'profile', 'registry')}
        self.assertTrue(consumer.adapt_v4(row, envelope, **kw)['gate']['admissible'])
        row['distribution'] = envelope['state_distribution'] = envelope['prediction_binding']['distribution'] = None
        record = consumer.adapt_v4(row, envelope, **kw)
        self.assertEqual(record['gate']['hard_refusals'], ['distribution_invalid'])
        self.assertFalse(record['gate']['admissible'])
        self.assertFalse(record['set_usable'])


if __name__ == '__main__':
    unittest.main()
