"""Boundary checks for retrospective timing, with no production reference labels."""
import unittest
from lag117 import assess, intervals, s


class TimingTests(unittest.TestCase):
    ref = ([0, 10, 20, 30], [0, 4, 5, 0])

    def test_exact_observation_uses_new_phase(self):
        self.assertEqual(assess(self.ref, 10, 24, 25, 4), ('earlier', 'already_wrong', 5))

    def test_cut_has_strict_left_and_receiver_has_right(self):
        self.assertEqual(assess(self.ref, 11, 20, 20, 4), ('right', 'changed', 4))

    def test_did_not_match_even_at_observation(self):
        self.assertEqual(assess(self.ref, 5, 21, 22, 4), ('other', 'already_wrong', 5))

    def test_right_at_both_instants(self):
        self.assertEqual(assess(self.ref, 21, 24, 29, 5), ('right', 'right', 5))

    def test_right_only_after_arrival(self):
        self.assertEqual(assess(self.ref, 11, 19, 20, 5), ('other', 'right', 4))

    def test_stop_excluded(self):
        self.assertEqual(assess(self.ref, 31, 32, s.STOP, 0), ('right', 'outside', 0))

    def test_return_to_same_code_is_a_distinct_interval(self):
        self.assertEqual(intervals(self.ref[0], 1, 24, 30), (0, 2, 3))
        self.assertEqual(intervals(self.ref[0], 1, 31, 32), (0, 3, 3))

    def test_boundary_change_belongs_to_delivery(self):
        self.assertEqual(intervals(self.ref[0], 10, 20, 20), (1, 1, 2))

    def test_invalid_times(self):
        for row in ((-1, 4, 5), (11, 11, 12), (10, 20, 19)):
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "clock"):
                assess(self.ref, *row, 4)
