"""Small model checks for two jobs sharing a finite pool."""
from itertools import product
import unittest

from .task_capacity import AGE, beneficiaries


class Matching(unittest.TestCase):
    def setUp(self):
        self.keys = [['group', 'session', 'service', str(i), 'p', 'user', 'job'] for i in range(2)]
        self.units = ['a', 'b']
        self.ledger = [dict(attempt=k, revision=2, allowed=self.units[:]) for k in self.keys]
        self.receipts = [dict(attempt=k, revision=2, unit=u)
                         for k, u in zip(self.keys, self.units)]

    def run_model(self, lane=0, tick=10):
        return beneficiaries(self.keys, self.units, self.ledger, self.receipts, lane,
                             stamp=1, tick=tick)

    def test_deadline_and_equal_timestamps(self):
        self.assertIsNotNone(self.run_model(tick=AGE))
        for t in (0, 1, 1+AGE, 2.0, False):
            self.assertIsNone(self.run_model(tick=t))

    def test_single_fault_does_not_cover_a_common_receipt_error(self):
        self.ledger[1]['allowed'] = ['b']
        self.receipts[0]['unit'], self.receipts[1]['unit'] = 'b', 'a'
        actual = self.run_model()
        self.assertEqual(actual['single_fault'], {'b'})
        self.assertEqual(actual['bounded'], {'a','b'})
        self.assertEqual(actual['slots'], {'a'})

    def test_common_fault_beyond_contract(self):
        self.ledger[1]['allowed'] = ['a']
        self.receipts[0]['unit'], self.receipts[1]['unit'] = 'b', 'a'
        self.assertEqual(self.run_model()['bounded'], {'b'})

    def test_missing_and_borrowed_votes(self):
        self.receipts[0] = self.receipts[1]
        self.assertEqual(self.run_model()['local'], set(self.units))
        self.assertEqual(self.run_model()['receipts'], {'a'})
        self.receipts[1] = None
        self.assertTrue(all(v == set(self.units) for v in self.run_model().values()))

    def test_stale_or_invalid_slot_list_cannot_restrict(self):
        for row in (None, {}, dict(self.ledger[1], revision=1, allowed=['a']),
                    dict(self.ledger[1], allowed=['b','b']), dict(self.ledger[1], allowed=['z']),
                    dict(self.ledger[1], revision=2.0, allowed=['a'])):
            self.ledger[1] = row
            self.assertEqual(self.run_model()['bounded'], set(self.units))

    def test_broken_job_group(self):
        self.assertIsNone(self.run_model(lane=True))
        self.keys[1][2] = 'other'
        self.assertIsNone(self.run_model())
        self.keys[1] = self.keys[0]
        self.assertIsNone(self.run_model())

    def test_impossible_reservation(self):
        for row in self.ledger:
            row['allowed'] = ['a']
        self.assertIsNone(self.run_model())

    def test_all_masks_and_missing_receipts(self):
        # If either source family is entirely correct the truth stays in bounded.
        # Missing receipts place no restriction.
        valid = 0
        for a,b,x,y in product(('a','b','ab'), ('a','b','ab'), (None,'a','b'), (None,'a','b')):
            self.ledger[0]['allowed'], self.ledger[1]['allowed'] = list(a), list(b)
            self.receipts[0]['unit'], self.receipts[1]['unit'] = x, y
            r0, r1 = self.run_model(0), self.run_model(1)
            if a == b and len(a) == 1:
                self.assertIsNone(r0)
                self.assertIsNone(r1)
                continue
            valid += 1
            for u,v in ('ab','ba'):
                receipt_ok = x in (None,u) and y in (None,v)
                restriction_ok = u in a and v in b
                self.assertEqual(u in r0['bounded'], receipt_ok or restriction_ok)
                self.assertEqual(v in r1['bounded'], receipt_ok or restriction_ok)
        self.assertEqual(valid, 63)
