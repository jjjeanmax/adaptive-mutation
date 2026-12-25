"""Audit disjoint matching and frozen aggregates without private logs."""
from collections import Counter
import json
import unittest

import score152b as s


def event(t, **patch):
    fields = dict(method='GET', status=200, target='a', path='/object', bytes=17)
    return t, 0, {**fields, **patch}


class Matching(unittest.TestCase):
    def setUp(self):
        self.record = dict(truth=[dict(time_s=t, state=q) for t, q in
                                  [(0, 0), (1, 3), (2, 0), (3, 3)]])

    def pairs(self, rows, phases):
        labels = [None if q is None else (q, {}) for q in phases]
        return list(s.pairs(self.record, rows, labels))

    def test_cells_disjoint_and_no_reuse(self):
        rows = [event(i) for i in [1, 1.1, 1.2, 1.3, 1.4, 3.1]]
        self.assertEqual(self.pairs(rows, [3, 3, 0, 0, 0, 3]), [(3, 2, 0), (3, 3, 1)])

    def test_unmatched_and_unlabelled(self):
        rows = [event(t) for t in (0, 0.1, 1, 1.01, 1.1, 2)]
        self.assertEqual(self.pairs(rows, [0, 0, 3, None, 3, 0]), [])

    def test_same_observations_only(self):
        for key, value in dict(method='POST', status=201, target='b',
                               path='/other', bytes=18).items():
            with self.subTest(key=key):
                self.assertEqual(self.pairs([event(1), event(1.1, **{key: value})], [0, 3]), [])

    def test_inconsistent_phase_and_truncated_stream(self):
        rows = [event(1), event(1.1)]
        with self.assertRaises(ValueError):
            self.pairs(rows, [0])
        with self.assertRaises((ValueError, AssertionError, RuntimeError)):
            self.pairs(rows, [0, 5])

    def test_truth_membership_differs_from_unique_success(self):
        c = Counter()
        for old, new in [(1, 9), (9, 8), (8, 63), (63, 1)]:
            s.change(c, 3, old, new)
        self.assertEqual(c, dict(changed=4, gained=1, lost=1, rescued=1, new_exclusions=1))


class Frozen(unittest.TestCase):
    def test_partition(self):
        d = json.loads((s.HERE / 'score152b.json').read_text(encoding='utf-8'))
        self.assertIsNone(d['receiver_time'])
        self.assertEqual(len(d['runs']), 72 * 4)
        for mode, counts in d['prefix'].items():
            all_rows = d['groups'][mode + '/all']
            self.assertEqual(all_rows['n'] + counts['unlabelled'], counts['n'])
            for k in ('n', 'right', 'excluded', 'ambiguous', 'all_open'):
                self.assertEqual(all_rows[k], sum(d['groups'][f'{mode}/q{i}'][k] for i in range(6)))
                self.assertEqual(all_rows[k], sum(d['runs'][f'{mode}/{i}'][k] for i in range(72)))
            for variant in ('prefix', 'oracle', 'mixed'):
                tag = f'{mode}/{variant}/'
                pair = d['pairs'][tag + 'all']
                self.assertEqual(pair['n'], 832)
                for k, n in pair.items():
                    self.assertEqual(n, sum(d['pairs'].get(tag + f'q{q}', {}).get(k, 0)
                                            for q in range(1, 6)))


if __name__ == '__main__':
    unittest.main()
