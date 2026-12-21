from unittest import TestCase

from . import eve_effect as effect
from ..task_delivery import recover


class RetryTest(TestCase):
    def setUp(self):
        self.sent = dict(nonce='abc', sent_ns=10)
        self.queries = []
        for role in ('service', 'exercise'):
            challenge = 'challenge-' + role
            data = dict(nonce='abc') if role == 'service' else None
            self.queries.append(dict(channel=role, asked_ns=20, available_ns=30, challenge=challenge,
                                     reply=dict(lookup='abc', challenge=challenge, role=role, record=data)))

    def test_exactly_one_hit_with_two_distinct_fresh_confirmations(self):
        self.assertEqual(recover(self.sent, self.queries, 31)['channel'], 'service')
        self.assertIsNone(recover(self.sent, self.queries[:1], 31))
        self.assertIsNone(recover(self.sent, self.queries * 2, 31))
        self.assertIsNone(recover(self.sent, self.queries, 30))
        self.queries[1]['reply']['record'] = dict(nonce='abc')
        self.assertIsNone(recover(self.sent, self.queries, 31))

    def test_reject_mismatch(self):
        for k in ('lookup', 'challenge', 'role'):
            bad = dict(self.queries[0], reply=dict(self.queries[0]['reply'], **{k: 'wrong'}))
            self.assertIsNone(recover(self.sent, [bad, self.queries[1]], 31))

    def test_absence_is_required_as_an_explicit_answer(self):
        self.queries[1]['reply'].pop('record')
        self.assertIsNone(recover(self.sent, self.queries, 31))

    def test_use_time(self):
        row = dict(policy='retry', start_ns=0, received_ns=2,
                   result=dict(latest=dict(phase='q0', valid_until_ns=5)))
        self.assertFalse(effect.hold_fixture(row, 4))
        self.assertTrue(effect.hold_fixture(row, 5))
        self.assertTrue(effect.hold_fixture(row, 1))
        row['result']['latest']['phase'] = None
        self.assertTrue(effect.hold_fixture(row, 4))
        self.assertFalse(effect.hold_fixture(dict(row, policy='control'), 4))

    def test_pairs_balanced_and_randomized(self):
        cases = list(effect.schedule())
        self.assertEqual(len(cases), 128)
        self.assertEqual(len(set(cases)), 128)
        self.assertEqual(len(set(x[:-1] for x in cases)), 32)
