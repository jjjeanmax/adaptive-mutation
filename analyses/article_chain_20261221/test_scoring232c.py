from copy import deepcopy
import json
import unittest

import score232c as s


class ConsumerAudit(unittest.TestCase):
    def test_exact_record(self):
        result = s.audit(s.load())
        self.assertEqual(result, json.loads((s.HERE / 'score232c.json').read_bytes()))
        archive = result['archive']
        self.assertEqual(archive['all/literal']['stale'], 32)
        self.assertEqual(archive['all/current']['lost'], 128)
        self.assertEqual(archive['all/current']['occupied'], 0)
        counts = result['counts']
        self.assertEqual(counts['middle/all/current']['preserved'], 16)
        self.assertEqual(counts['middle/all/current']['lost'], 48)
        self.assertEqual(counts['middle/all/snapshot']['false_occupied'], 16)
        self.assertEqual(counts['retry/all/literal']['stale'], 96)
        for key in ('middle', 'retry'):
            self.assertEqual(counts[key+'/mode2/current']['occupied'], 0)
            for name in ('false_occupied', 'completed', 'stale', 'late'):
                self.assertEqual(counts[key+'/all/current'][name], 0)

    def test_reject_inconsistent_work_or_counts(self):
        records = s.load()
        for fault in ('binding', 'bin', 'result'):
            rows = deepcopy(records)
            row = next(r for r in rows if r['plan'][0] == 2)
            if fault == 'binding':
                row['middle'][0][3] = 'occupied'
                row['middle'][0][2][2] = 8
                row['totals'][2] = [1, 3]
            elif fault == 'bin':
                row['totals'][1][0] += 1
            else:
                row['work'][0][-2] += 1
            with self.assertRaises(ValueError):
                s.audit(rows)

    def test_count_stale_claim_and_ties(self):
        out = s.Counter()
        for phase in ('finished', 'boundary'):
            s.assess(out, phase, 8, False, False, True)
        self.assertEqual((out['stale'], out['false_occupied'], out['boundary']), (1, 1, 1))
        self.assertEqual(out['late'], 2)
