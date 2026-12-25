from pathlib import Path
import json
import unittest

import capture149b as cap
from score149 import counts, changes


class SplitTests(unittest.TestCase):
    def test_denominators(self):
        for value in range(1, 64):
            answers = [(value, True, False)] * 6
            c = counts(list(range(6)), answers)
            self.assertEqual(c['excluded'], 6-value.bit_count())
            self.assertEqual(c['ambiguous'], 6 if value.bit_count() > 1 else 0)
            self.assertEqual(c['right'], int(value.bit_count() == 1))

    def test_gains_and_recovered_sets(self):
        rows = lambda *masks: [(m, True, False) for m in masks]
        c = changes([0, 0, 0, 0], rows(1, 2, 63, 2), rows(63, 3, 1, 1))
        self.assertEqual(c, dict(gain=2, loss=1, recovered=2, new_exclusion=0, changed=4))

    def test_fault_footprint(self):
        rows = [(i+1, 0) for i in range(8)] + [(10, 0), (10, 0), (10, 1), (12, 0)]
        self.assertEqual(cap.affected(rows), [False]*8 + [True, True, False, False])
        self.assertEqual(cap.affected(rows, True), [False]*8 + [True, True, False, True])

    def test_sealed_groups(self):
        data = json.loads((Path(__file__).parent / 'score149.json').read_bytes())
        groups = data['groups']
        for mode in cap.a.old.MODES:
            for variant in ('mixed', 'split'):
                stem = 'archive/' + mode + '/' + variant
                for field in ('n', 'right', 'ambiguous', 'excluded', 'wrong_single'):
                    expected = groups[stem][field]
                    self.assertEqual(sum(groups[f'{stem}/q{i}'][field] for i in range(6)), expected)
                    self.assertEqual(sum(groups[f'{stem}/run{i}'][field] for i in range(12)), expected)
        self.assertEqual(sum(row['total'] for row in data['holder'].values()), 6088)
        self.assertFalse(any(row['all_met'] for row in data['holder'].values()))
        self.assertEqual(groups['archive/clean/foreign'], groups['archive/clean/late'])
        self.assertEqual(groups['archive/clean/foreign']['accepted_corruption'], 0)
