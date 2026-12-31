"""Exhaustive small-set reference using actual erasures on a 32-position ring."""
from itertools import combinations
import unittest

from phase_request_spacing382 import SpacedQuestion, separated


RING = tuple(range(1, 33))
BURSTS = tuple(frozenset((RING + RING)[i:i+4]) for i in range(32))


def minimum_left(offsets):
    observed = set(offsets)
    return min(len(observed - lost) for lost in BURSTS)


def first_robust(offsets):
    return next((four for four in combinations(offsets, 4)
                 if minimum_left(four) == 3), ())


def histories(offsets, depth):
    # Distinct symbols depend on the position, so reversing a read is visible.
    left = tuple(i % 8 for i in range(depth, 0, -1))
    right = tuple(x + 8 if depth-j in offsets else x for j, x in enumerate(left))
    return left, right


class SpacingTest(unittest.TestCase):
    def test_packing_by_enumeration(self):
        population = (1, 2, 4, 5, 9, 13, 16, 29, 30, 32)
        for size in range(len(population)+1):
            for offsets in combinations(population, size):
                self.assertEqual(separated(offsets), first_robust(offsets), offsets)
        self.assertEqual(separated(RING), first_robust(RING))

    def test_boundary_and_alternative_start(self):
        self.assertEqual(separated((1, 5, 9, 29)), (1, 5, 9, 29))
        self.assertEqual(separated((1, 5, 9, 30)), ())
        self.assertEqual(separated((1, 5, 9, 32)), ())
        self.assertEqual(separated((1, 4, 8, 12, 32)), (4, 8, 12, 32))
        self.assertEqual(separated((1, 2, 31, 32)), ())
        self.assertEqual(SpacedQuestion(histories((1, 2, 31, 32), 32),
                                        complete=True).remaining(), 0)

    def test_controls_fallback_and_all_rotations(self):
        for depth, offsets in ((0, ()), (2, (1,)), (5, (1, 5)), (9, (1, 2, 4, 6, 9)),
                               (13, (1, 5, 9, 13)), (32, (1, 4, 8, 12, 32)), (32, RING)):
            pair = histories(offsets, depth)
            for mode, chosen in ((None, first_robust(offsets) or offsets[:4]),
                                 ("all", offsets), ("latest3", offsets[:3]),
                                 ("latest4", offsets[:4])):
                q = SpacedQuestion(pair, complete=True, control=mode)
                self.assertEqual(q.offsets, chosen, (mode, depth))
                self.assertEqual(q.remaining(), minimum_left(chosen), (mode, depth))
                # Check both callers and every corruption toward the other one.
                for lane in (0, 1):
                    robust = True
                    for absent in BURSTS:
                        response = [None if k in absent else pair[lane][-k] for k in chosen]
                        for changed in (None, *(i for i, v in enumerate(response) if v is not None)):
                            transmitted = response.copy()
                            if changed is not None:
                                transmitted[changed] = pair[1-lane][-chosen[changed]]
                            answer = q.decide((1, 4), tuple(transmitted), aligned=True)
                            self.assertIn(answer, ((5, None), ((1, 4)[lane], lane)))
                            robust = robust and answer.lane == lane
                    self.assertEqual(robust, minimum_left(chosen) >= 3, (mode, depth))

    def test_incomplete_or_unaligned_is_not_a_tie(self):
        for pair, complete in [(((0,), (1,)), False), (((0,), ()), True)]:
            for mode in (None, "all", "latest3", "latest4"):
                q = SpacedQuestion(pair, complete=complete, control=mode)
                self.assertEqual((q.offsets, q.remaining()), ((), 0))
                self.assertEqual(q.decide((1, 4), (), aligned=True), (63, None))
        q = SpacedQuestion(((0,), (0,)), complete=True)
        self.assertEqual(q.decide((1, 4), (), aligned=True), (5, None))
        self.assertEqual(q.decide((1, 4), (), aligned=False), (63, None))

    def test_invalid_queries(self):
        for offsets in ([1], (True,), (1.0,), (0,), (-1,), (33,), (3, 1), (1, 1)):
            with self.assertRaises(ValueError):
                separated(offsets)
        for pair in (((),), ((-1,), (0,)), ((16,), (1,)), ((0,)*33, (1,)*33)):
            with self.assertRaises(ValueError):
                SpacedQuestion(pair, complete=True)
        with self.assertRaises(ValueError):
            SpacedQuestion(((), ()), complete=True, control="last")
        with self.assertRaises(ValueError):
            SpacedQuestion(((), ()), complete=1)
