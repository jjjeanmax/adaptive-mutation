"""Synthetic histories and boundary cases, without reading the archives."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import order122 as a

MS = 1_000_000


def replies(by_tick):
    return [(i*50*MS, i*50*MS+1, 6, 0, by_tick.get(i, 6)) for i in range(4, 481)]


class Order(unittest.TestCase):
    def setUp(self):
        self.bank = a.vocabulary([(0, 1, 2, 0), (0, 1, 2, 3, 4, 5, 0), (0,)])

    def test_distinct_prefix_and_prior_history(self):
        self.assertEqual(a.strata((0, 1, 2), self.bank), ('seen',))
        # 0 -> 1 is known, but never from this particular history.
        self.assertEqual(a.strata((0, 1, 2, 0, 1), self.bank),
                         ('new_prefix', 'first_departure', 'seen_edge'))
        self.assertEqual(a.strata((0, 1, 2, 0, 1, 2), self.bank),
                         ('new_prefix', 'new_history', 'seen_edge'))

    def test_edge_absent_only_in_train(self):
        word = (0, 1, 2, 3, 4, 1)
        bank = a.vocabulary([word])
        group = {'train': self.bank, 'train_validation': bank, 'all_r05': bank}
        tags = list(a.contexts(word, group))[-1][2]
        self.assertIn('edge/41', tags)
        self.assertIn('train/new_edge', tags)
        self.assertIn('train_validation/seen', tags)
        self.assertNotIn('known_to_q1', tags)
        self.assertEqual(list(a.contexts(word, group)), list(a.contexts(word+(2,), group))[:-1])

    def test_edge_and_unknown_history_can_overlap(self):
        self.assertEqual(a.strata((0, 1, 2, 0, 1, 4), self.bank),
                         ('new_prefix', 'new_history', 'new_edge'))
        with self.assertRaises(ValueError):
            a.strata((0,), self.bank)

    def test_horizon_and_start(self):
        self.assertEqual(a.sequence(([0, a.STOP-1, a.STOP], [0, 1, 2])), (0, 1))
        self.assertEqual(list(a.contexts((0,), {'train': self.bank})), [])
        with self.assertRaises(ValueError):
            a.sequence(([0, 1], [0, 0]))

    def test_old_request_not_a_fresh_hit(self):
        # Request exactly at the boundary can be visible but cannot establish
        # that fresh evidence after the transition has been considered.
        ref = ([0, 200*MS, 225*MS], [0, 1, 2])
        cells, totals = a.outcomes(ref, replies({4: 1, 5: 2}))
        self.assertEqual(cells[1]['missing'], 1)
        self.assertEqual(cells[1]['early_n'], 0)
        self.assertEqual(cells[2]['timely'], 1)
        self.assertEqual(cells[2]['early_wrong'], 1)
        self.assertEqual(cells[2]['early_correct'], 1)
        self.assertEqual(cells[2]['early_uncertain'], 3)
        self.assertEqual(totals.total(), 476)

    def test_deadline(self):
        calls = replies({9: 2})
        ref = ([0, 200*MS+1], [0, 2])
        self.assertEqual(a.outcomes(ref, calls)[0][1]['timely'], 1)
        self.assertEqual(a.outcomes(([0, 200*MS], [0, 2]), calls)[0][1]['late'], 1)


if __name__ == '__main__':
    unittest.main()
