"""Small independent checks. No network or data required."""
from itertools import product
from pathlib import Path
import json
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from incident384 import CASES, match_table


class Verify(unittest.TestCase):
    def test_subsets(self):
        for a, b, c in product(range(4), repeat=3):
            bg = [0]*a + [1]*b + [2]*c
            for cases in ([], [0], [1, 0, 0], [1, 1, 2, 0], [2, 2, 2]):
                brute = {}
                for mask in product([0, 1], repeat=3):
                    hits = sum(mask[i] for i in cases)
                    cost = sum(mask[i] for i in bg)
                    brute[hits] = min(brute.get(hits, 999), cost)
                self.assertEqual(match_table(cases, bg), brute)

    def test_report(self):
        data = json.loads((HERE/'results384.json').read_text(encoding='utf8'))
        rows = data['cases']
        self.assertEqual(tuple(r['run'] for r in rows), CASES)
        self.assertEqual([r['step'] for r in rows], ['matched'] * 3)
        self.assertEqual(data['total'], data['history'] + data['other'] +
                         len(rows) + data['creation']['background']['n'])
        self.assertEqual(data['selected'], sum(data['step_counts'].values()))
        self.assertEqual(data['same_step']['background']['n'], data['step_counts']['matched'])
        self.assertEqual([r['created_to_step'] for r in rows], [23, 23, 22])
        self.assertEqual([r.get('removal_to_job_end') for r in rows], [1004, 10, None])
        self.assertEqual([r.get('removal_to_step_end') for r in rows], [1000, 8, None])
        self.assertEqual(rows[0]['signals'], rows[2]['signals'])
        self.assertNotEqual(rows[1]['signals'], rows[0]['signals'])
        for key, counts in [('creation', [1, 2, 13, 41]), ('same_step', [0, 1, 4, 20])]:
            group = data[key]
            self.assertEqual(group['affected']['nominated'],
                             [sum(r['signals'][i] for r in rows) for i in range(4)])
            self.assertEqual(group['background']['nominated'], counts)
            first, second, third = group['same_pattern']
            self.assertEqual(first, third)
            self.assertEqual(group['min_background'],
                             {'0': 0, '1': second, '2': first, '3': first + second})
            self.assertEqual(first + second, counts[1])


if __name__ == '__main__':
    unittest.main()
