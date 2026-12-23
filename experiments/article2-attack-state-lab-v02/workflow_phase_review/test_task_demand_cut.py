"""Exact interval, binding and use-time checks for passive batch inference."""
from copy import deepcopy
from itertools import permutations, product
import unittest

from .task_capacity import AGE
from .task_demand_cut import exercise_phases, reservation


class Demand(unittest.TestCase):
    def setUp(self):
        self.keys = [['batch', 'session', 'service', i, 'page', 'person', 'op'] for i in 'xy']
        self.units = ['a', 'b']
        self.frame = dict(attempts=deepcopy(self.keys), units=self.units[:], revision=2,
                          complete=True, windows=[[2, 4], [6, 8]], received=10,
                          samples=[[1, [1, 1]], [5, [0, 1]], [9, [0, 0]]],
                          arrivals=[[0, 0], [0, 0]], cancellations=[[0, 0], [0, 0]])

    def read(self, lane=0, tick=11):
        return reservation(self.keys, self.units, lane, self.frame, tick=tick)

    def test_exact_windows_against_independent_enumeration(self):
        # Model latent times on a half-tick grid. No cut ties.
        intervals = [(a, b) for a in range(2, 8) for b in range(a+1, 9) if 5 not in (a, b)]
        for windows in product(intervals, repeat=2):
            self.frame['windows'] = [list(w) for w in windows]
            possible = {k: set() for k in product((0, 1), repeat=2)}
            times = [range(2*a+1, 2*b, 2) for a, b in windows]
            for first, second in product(*times):
                for left, right in permutations((0, 1)):
                    pending = [0, 0]
                    pending[left], pending[right] = int(first > 10), int(second > 10)
                    possible[tuple(pending)].add(self.units[left])
            for middle, choices in possible.items():
                self.frame['samples'][1][1] = list(middle)
                item = self.read()
                self.assertEqual(item.unit, next(iter(choices)) if len(choices)==1 else None)
                if len(choices) != 1:
                    self.assertEqual(item.status, 'ambiguous' if choices else 'inconsistent')

    def test_accounted_arrivals_and_cancellations(self):
        self.frame['arrivals'][0][0] = 3
        self.frame['cancellations'][1][0] = 3
        self.frame['samples'][1][1][0] = 3
        self.assertEqual(self.read().unit, 'a')
        self.assertEqual(self.read(lane=1).unit, 'b')
        self.frame['cancellations'][1][0] = 2
        self.assertEqual(self.read().status, 'imbalance')

    def test_equal_or_stale(self):
        self.assertEqual(self.read(tick=AGE).valid_until, 1+AGE)
        for t in (9, 10, 1+AGE, 11., False, None):
            self.assertIsNone(self.read(tick=t).unit)
        for windows in ([[2, 5], [6, 8]], [[1, 4], [6, 8]], [[2, 4], [5, 8]],
                        [[4, 2], [6, 8]], [[2, 4], [6, 9]]):
            self.frame['windows'] = windows
            self.assertIsNone(self.read().unit)

    def test_cross_task_missing_old_or_malformed(self):
        original = self.frame
        for field in list(original):
            for value in (None, {}, [], False, -1):
                self.frame = {**original, field: value}
                self.assertIsNone(self.read().unit)
        for changes in (dict(revision=1), dict(revision=2.), dict(attempts=self.keys[::-1]),
                        dict(units=self.units[::-1]), dict(attempts=self.keys[:1]*2),
                        dict(phase='q3'), dict(complete=1), dict(received=8),
                        dict(samples=[[1, [True, 1]], *original['samples'][1:]])):
            self.frame = {**original, **changes}
            self.assertIsNone(self.read().unit)
        self.frame = original
        for lane in (-1, 2, 0., False, None):
            self.assertIsNone(self.read(lane).unit)

    def test_mixed_resource_or_generation_even_if_both_feeds_agree(self):
        for field in (4, 6):
            old = self.keys[1][field]
            self.keys[1][field] = self.frame['attempts'][1][field] = 'other'
            self.assertEqual(self.read().status, 'unbound')
            self.keys[1][field] = self.frame['attempts'][1][field] = old

    def test_phase_support_uses_only_registered_candidate_set(self):
        def read(dest, hypotheses, tick=11):
            return exercise_phases(self.keys, self.units, 0, self.frame, dest, hypotheses, tick=tick)
        self.assertEqual(read('a', {'q3'}), {'q0'})
        self.assertEqual(read('b', {'q3', 'q5'}), {'q3', 'q5'})
        self.assertEqual(read('b', {'q5'}, AGE+1), {'q0', 'q5'})
        self.assertEqual(len(read('b', set())), 6)
        self.assertEqual(len(read('z', {'q4'})), 6)
        self.assertEqual(len(read('a', {'q0'})), 6)
        self.frame['complete'] = False
        self.assertEqual(read('a', {'q3'}), {'q0', 'q3'})
