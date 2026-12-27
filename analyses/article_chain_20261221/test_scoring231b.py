"""Cross-check receipt identity, generation and timing without running workers."""
from copy import deepcopy
import json
import unittest

import score231b as s


class Audit231B(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = s.load()

    def test_exact_record(self):
        doc = s.audit(self.rows)
        self.assertEqual(doc, json.loads((s.HERE / 'score231b.json').read_bytes()))
        self.assertEqual(doc['counts']['all'],
                         dict(n=192, baseline=0, withdrawn=192, timely=192))
        self.assertEqual(doc['counts']['failure']['n'], 64)
        self.assertEqual(doc['counts']['active_reviews'], dict(n=256, withdrawn=0))
        self.assertEqual(doc['counts']['after_receipt'], dict(n=448, retained=0))
        self.assertEqual(doc['counts']['first/delayed']['timely'], 32)
        self.assertEqual(doc['ns']['all']['maximum'], 52_600)
        self.assertIsNone(doc['corporate'])

    def test_identity_and_reference_errors(self):
        for fault in ('rebound', 'receipt', 'value', 'expired', 'status', 'duplicate'):
            rows = deepcopy(self.rows)
            row = rows[0]
            first = row['plan'][0]
            if fault == 'rebound':
                row['workers'][2][0] = row['workers'][1-first][0]
            elif fault == 'receipt':
                row['receipt'][0] = 2
            elif fault == 'value':
                row['workers'][2][3] += 1
            elif fault == 'expired':
                row['receipt'][3] = row['initial'][0][-1]
            elif fault == 'status':
                row['overlap'][0][4:6] = ['completed', 63]
            else:
                row['duplicate'] = 1
            with self.assertRaises(ValueError):
                s.audit(rows)

    def test_deadline_is_strict_without_exclusion_from_denominator(self):
        rows = deepcopy(self.rows)
        row = rows[-1]
        other = 1 - row['plan'][0]
        at = row['workers'][other][5] + s.SLA
        for entry in row['stages'][1][2]:
            entry[3] = entry[6] = at
        row['end'] = at
        for worker in row['workers']:
            worker[-1] = at + 1
        counts = s.audit(rows)['counts']['all']
        self.assertEqual(counts, dict(n=192, baseline=0, withdrawn=192, timely=191))
