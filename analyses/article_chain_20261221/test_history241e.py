"""Synthetic edge cases for passive HCRL metadata review."""
from collections import Counter
from datetime import timedelta
from itertools import product
import unittest

import history241e as h


class HistoryTests(unittest.TestCase):
    def test_early_late_and_ties(self):
        def series(account, stamps):
            return [(account, h.CUT + timedelta(seconds=v), j, j)
                    for j, v in enumerate(stamps)]
        rows = (series(1, [-2, -1]) + series(2, [0, 1, 2]) + series(3, [-1, 0])
                + series(4, [1]) + series(5, [1, 1]) + series(6, [-2, -1, -1]))
        parts, cohort = h.examples(reversed(rows))
        self.assertEqual(parts, dict(train={1: (0, 1, (0, 1))}, test={2: (0, 1, (0, 1))}))
        self.assertEqual(cohort['totals']['crossing'], 1)
        self.assertEqual(cohort['periods']['test']['one_event'], 1)
        self.assertEqual(cohort['periods']['test']['first_tied'], 1)
        self.assertEqual(cohort['periods']['train']['second_tied'], 1)

    def test_future_distinct_stamp_has_no_effect(self):
        x = [('a', h.CUT, 1, 17), ('a', h.CUT + timedelta(milliseconds=1), 2, 18)]
        self.assertEqual(h.examples(x)[0], h.examples(x + [('a', h.CUT + timedelta(days=4), 9, 0)])[0])

    def test_no_picking_later_labeled_event(self):
        rows = [('z', h.CUT + timedelta(seconds=i), i, i) for i in range(3)]
        parts = h.examples(rows)[0]
        labels = {(0, 'z'): 0, (2, 'z'): 0}
        data, info = h.attach(parts, labels, labels, True)
        self.assertEqual(data['test'], [])
        self.assertEqual(info['test']['absent_actor'], 1)

    def test_account_consistency_and_hidden_label(self):
        parts = dict(test={'a': ('e', 'i', (4, 2)), 'b': ('k', 'm', (1, 2))})
        old = {('i', 'a'): 1, ('m', 'b'): 0}
        new = {('i', 'a'): 0, ('m', 'b'): 0}
        data, info = h.attach(parts, old, new, True)
        self.assertEqual(data['test'], [((1, 2), 0)])
        self.assertEqual(info['test']['included_missing_first_label'], 1)
        other, _ = h.attach(parts, old, new, False)
        self.assertEqual(len(other['test']), 2)

    def test_frequencies_not_counts_and_backoff(self):
        model = h.fit([((3, 5), 1)] + [((1, 5), 0)] * 2 + [((9, 9), 0)] * 3)
        self.assertEqual(h.predict(model, (1, 5)), ((1, 'direct'), (0, 'direct')))
        self.assertEqual(h.predict(model, (2, 5)), ((1, 'direct'), (1, 'unseen')))
        self.assertEqual(h.predict(model, (2, 8)), ((0, 'unseen'), (0, 'unseen')))
        model = h.fit([((0, 0), i) for i in (0, 1)])
        self.assertEqual(h.predict(model, (0, 0)), ((0, 'tie'), (0, 'tie')))
        with self.assertRaises(ValueError):
            h.fit([((1, 2), 1)])

    def test_pairing_not_reusing_examples(self):
        for cells in product(range(3), repeat=6):
            table = {(i, 9): Counter({0: cells[i], 1: cells[i+3]}) for i in range(3)}
            n0, n1 = sum(cells[:3]), sum(cells[3:])
            exact = sum(min(cells[i], cells[i+3]) for i in range(3))
            pairs = list(h.matched_codes(table))
            self.assertEqual(len(pairs), min(n0, n1))
            self.assertEqual(sum(a == b for a, b in pairs), exact)
            distinct = list(h.distinct_pairs(table))
            self.assertTrue(all(a != b for a, b in distinct))
            for y in (0, 1):
                for seq in [pairs, distinct]:
                    counts = Counter(pair[y] for pair in seq)
                    self.assertTrue(all(counts[k] <= table[k][y] for k in table))

    def test_no_pairs_and_missing_class(self):
        m = h.fit([((1, 2), 0), ((2, 3), 1)])
        scores = h.evaluate([((1, 2), 0)], m)
        self.assertEqual(scores['paired']['total']['pairs'], 0)
        self.assertIsNone(scores['balanced_accuracy']['baseline'])


if __name__ == '__main__':
    unittest.main()
