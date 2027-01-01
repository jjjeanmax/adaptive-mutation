import unittest

from phase_joint_history438 import (Completion, JointEstimate, Recent, Training, View,
                                    choices, snapshot)
from phase_request_channel import column
from phase_short_memory424 import ShortMemory


D = column('GET', 'D')
C = column('GET', 'C')
EMPTY = ((), -1)
A = ((((C, 200),), -1), EMPTY)
B = (EMPTY, A[0])


def model():
    return Recent(ShortMemory(3, {((), 'D'): 1, ((('C', 200),), 'D'): 8,
                                  ((('C', None),), 'D'): 16}))


def issue(s, t, op):
    return snapshot(s, t, 'GET', op)


class Histories(unittest.TestCase):
    def setUp(self):
        self.s = Completion(model(), timed=False)

    def test_equal_empty_has_no_orientation(self):
        w = issue(self.s, 1, 'D')
        self.assertIsNone(w.canonical()[1])
        self.assertEqual(w.masks, (1, 1))
        self.assertIsNotNone(w.canonical((1, 0))[1])

    def test_status_appears_only_after_completion(self):
        s = self.s
        issue(s, 1, 'C')
        s.observe(200)
        s.returned(2, 0, None)
        v = issue(s, 3, 'D')
        self.assertEqual(v.states, (A,))
        self.assertEqual(v.masks, (8, 1))

    def test_missing_is_not_a_lost_operation(self):
        s = self.s
        issue(s, 1, 'C')
        s.observe(None)
        s.returned(2, 0, None)
        self.assertEqual(issue(s, 3, 'D').masks, (16, 1))

    def test_no_cartesian_product_of_branches(self):
        s = self.s
        issue(s, 1, 'C')
        s.observe(None)
        issue(s, 2, 'D')
        s.observe(None)
        s.returned(3, 0, 200)
        s.returned(4, 1, 200)
        v = issue(s, 5, 'D')
        self.assertEqual(len(v.states), 2)
        for left, right in v.states:
            self.assertNotEqual(left, right)
        self.assertIsNone(v.canonical()[1])

    def test_in_flight_cannot_start(self):
        s = self.s
        issue(s, 1, 'C')
        s.observe(200)
        issue(s, 2, 'D')
        s.observe(404)
        s.returned(3, 0, 200)
        v = issue(s, 4, 'D')
        self.assertEqual(v.states, ((A[0], ((), D)),))
        self.assertEqual(v.masks, (8, 0))

    def test_depth_and_order(self):
        s = self.s
        for k, op in enumerate('CDDD'):
            issue(s, 2*k, op)
            s.observe(200)
            s.returned(2*k+1, 1, 200)
        self.assertEqual(issue(s, 8, 'D').states[0][1][0], ((D, 200),)*3)
        with self.assertRaises(ValueError):
            issue(s, 9, 'D')

    def test_separate_instances_full_trace(self):
        s = JointEstimate(model(), (frozenset({(C, True, D)}),), model(), {}, timed=True)
        s.issue_at(100, 'GET', 'C')
        s.observe(200, occurred=98, elapsed=4)
        s.returned(110, 0, 200, elapsed=22)
        view, decisions = s.issue_at(120, 'GET', 'D')
        self.assertEqual(view.masks, (8, 1))
        self.assertEqual(decisions[0], decisions[4])


class Rule(unittest.TestCase):
    def setUp(self):
        self.a = View(D, (A,), (8, 1))
        self.b = View(D, (B,), (1, 8))
        self.t = Training()

    def test_tied_orientation_abstains(self):
        x = View(D, tuple(sorted((A, B))), (9, 9))
        for k in (0, 1):
            self.t.add(k, x, 0, 3)
        self.assertFalse(self.t.freeze())

    def test_requires_both_and_consistency(self):
        self.t.add(0, self.a, 0, 3)
        self.assertFalse(self.t.freeze())
        self.t.add(1, self.b, 1, 3)
        frozen = self.t.freeze()
        self.assertTrue(frozen)
        self.t.add(1, self.a, 1, 0)
        self.t.add(1, self.b, 1, 3)
        self.assertFalse(self.t.freeze())
        self.assertTrue(frozen)

    def test_swap_and_protection(self):
        for k in (0, 1):
            self.t.add(k, self.a, 0, 3)
        rules = self.t.freeze()
        a = choices((24, 1), self.a, rules)
        b = choices((1, 24), self.b, rules)
        self.assertEqual(a, ((24, 1), (8, 1), (24, 0), (8, 0), (24, 1)))
        self.assertEqual(b, tuple(v[::-1] for v in a))
        self.assertEqual(choices((24, 16), self.a, rules)[4], (8, 0))

    def test_wrong_phase_does_not_change_owner(self):
        for k in (0, 1):
            self.t.add(k, self.a, 0, 4)
        self.assertEqual(choices((24, 1), self.a, self.t.freeze())[2], (24, 1))
        self.assertEqual(choices((0, 1), self.a, self.t.freeze())[1], (0, 1))
        with self.assertRaises(ValueError):
            self.t.add(True, self.a, 0, 3)
