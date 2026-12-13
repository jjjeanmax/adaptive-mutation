from unittest import TestCase

from .estimator import CLASSES, estimate
from .score import by_task


class CausalInputs(TestCase):
    def setUp(self):
        self.b = {'session': 's', 'task': 'one'}
        self.claim = {'kind':'agreement', 'target':'one', 'binding':self.b,
                      'source_ns':1, 'available_ns':3, 'expires_ns':10, 'purpose':'exercise'}
        self.work = dict(self.claim, kind='reading')

    def test_different_sources(self):
        self.assertEqual(estimate(self.b, [self.claim], 4, 'queue'), list(CLASSES))
        self.assertEqual(estimate(self.b, [self.claim], 4, 'agreement'), ['exercise'])
        self.assertEqual(estimate(self.b, [self.claim], 4, 'combined'), list(CLASSES))
        self.assertEqual(estimate(self.b, [self.claim,self.work], 4, 'combined'), ['exercise'])

    def test_causality_and_binding(self):
        for invalid in [dict(self.claim, binding=dict(self.b, task='two')),
                        dict(self.claim, binding=dict(self.b, session='z')),
                        dict(self.claim, target='other'), dict(self.claim, available_ns=4),
                        dict(self.claim, source_ns=9), dict(self.claim, expires_ns=4)]:
            self.assertEqual(estimate(self.b, [self.work, invalid], 4, 'combined'), list(CLASSES))

    def test_conflict_and_absence(self):
        for profile in ('agreement', 'combined'):
            self.assertEqual(estimate(self.b, [self.work], 4, profile), list(CLASSES))
            self.assertEqual(estimate(self.b, [self.work, self.claim, dict(self.claim, purpose='maintenance')],
                                      4, profile), list(CLASSES))

    def test_repeated_reference_rejected(self):
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            by_task([{'binding':self.b}, {'binding':self.b}])
