"""Fictional examples only. Run locally with unittest from this directory."""
import unittest
from check import A, D, F, run


class PrefixTests(unittest.TestCase):
    def test_strict_same_second_and_next(self):
        rows = [(1,D,0,0,0), (1,A,0,0,0), (2,F,0,0,0), (2,F,0,0,1),
                (2,D,0,0,2), (2,A,0,0,2), (3,F,0,0,2)]
        sums = run(rows)
        self.assertEqual(sums['same_second']['accepted'], [1,1,0,0,0])
        self.assertEqual(sums['all']['accepted'], [2,1,0,0,0])
        self.assertEqual(sums, run(list(reversed(rows))))

    def test_expiry_ties_and_reversal(self):
        rows = [(1,D,0,1,1), (1,D,0,1,2), (1,A,0,1,2), (1,A,0,1,1),
                (4,F,0,1,1), (5,F,0,1,2)]
        s = run(rows, horizon=3)
        for key in ('assigned','accepted','last','last_here','last_accept','first_of_accepted'):
            self.assertEqual(s['all'][key], [0,0,1,0,1])
        self.assertEqual(s['multiple_accepted']['n'], 1)
        self.assertEqual(s['multiple_here']['n'], 1)

    def test_delayed_only_and_causal_pair_counts(self):
        rows = [(1,D,1,1,3), (2,A,1,1,3), (4,F,1,1,3), (6,F,1,1,4)]
        delayed = run(rows, delay=2)['all']
        self.assertEqual(delayed['loss'], 1)
        self.assertEqual(delayed['accepted'], [0,0,0,0,2])
        self.assertEqual(run(rows)['all']['accepted'], [1,0,0,0,1])

    def test_no_reopening_and_no_backdated_acceptance(self):
        rows = [(1,F,0,1,1), (2,D,0,1,1), (3,A,0,1,1),
                (2,A,0,1,2), (3,D,0,1,2), (7,F,0,1,2)]
        self.assertEqual(run(rows, delay=2)['all']['assigned'], [1,0,0,0,1])
        self.assertEqual(run(rows, delay=2)['all']['accepted'], [0,0,0,0,2])

    def test_apparent_gain_can_increase_exclusions(self):
        rows = [(1,D,1,1,1), (1,D,1,1,2), (1,A,1,1,1),
                (3,A,1,1,2), (4,F,1,1,2)]
        s = run(rows, delay=1)['all']
        self.assertEqual(s['new_excluded'], 1)
        self.assertEqual(s['accepted'], [0,1,0,0,0])
        self.assertFalse(s['criterion'])

    def test_other_actors_and_resources(self):
        rows = [(1,D,1,1,3), (2,D,1,2,4), (3,D,2,1,5), (4,F,1,1,3)]
        s = run(rows)['all']
        self.assertEqual(s['last'], [0,1,0,0,0])
        self.assertEqual(s['last_here'], [1,0,0,0,0])
        self.assertEqual(s['loss'], 1)
