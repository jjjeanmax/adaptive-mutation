"""Audit regression checks, without triggering worker calls."""
from copy import deepcopy
import json
import unittest

import score232b as s


class AuditNested(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = s.load()

    def test_exact_record(self):
        actual = s.audit(self.rows)
        self.assertEqual(actual, json.loads((s.HERE / 'score232b.json').read_bytes()))
        c = actual['counts']
        self.assertEqual(c['all'], dict(n=128, baseline_early=128, early=0, timely=64,
                                        late=0, incomplete=32, unknown=32, observed_250ms=64))
        self.assertEqual(c['mode0']['timely'], 32)
        self.assertEqual(c['mode1']['timely'], 32)
        self.assertEqual(c['mode2']['unknown'], 32)
        self.assertEqual(c['mode3']['incomplete'], 32)
        self.assertEqual(c['check/active']['incomplete'], 32)
        self.assertEqual(c['neighbor']['timely'], 64)
        self.assertIsNone(actual['corporate'])

    def test_premature_withdrawal_loses_credit(self):
        rows = deepcopy(self.rows)
        row = next(r for r in rows if r['plan'][0] == 0)
        row['stages'][0]['active'][:2] = ['completed', 63]
        c = s.audit(rows)['counts']['all']
        self.assertEqual((c['timely'], c['early'], c['n']), (63, 1, 128))

    def test_receipt_identity_and_activity(self):
        for fault in ('generation', 'terminal', 'worker', 'sum', 'ordering'):
            rows = deepcopy(self.rows)
            row = next(r for r in rows if r['plan'][0] == 0)
            stage = row['stages'][0]
            if fault == 'generation':
                stage['terminal'][0] = 1
            elif fault == 'terminal':
                stage['terminal'][4] = stage['final'][2]
            elif fault == 'worker':
                stage['child'][0] = stage['parent'][0]
            elif fault == 'sum':
                stage['child'][3] += 1
            else:
                stage['child'][4] = stage['active'][2]
            with self.assertRaises(ValueError):
                s.audit(rows)
