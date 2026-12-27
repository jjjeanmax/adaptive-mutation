import math
import unittest

from measure import measure


class ClockFields(unittest.TestCase):
    def test_reported_time_missing_and_nonfinite(self):
        val = measure([1.0] * 4, [None, math.nan, math.inf, -math.inf])
        self.assertEqual((val['rows'], val['missing'], val['paired']), (4, 4, 0))

    def test_keep_both_sides_of_boundary_and_clock_skew(self):
        val = measure([1.0, 1.0, 1.1, 1.125, 61.0, 61.25],
                      [1.01, 1.0, 1.0, 1.0, 1.0, 1.0])
        self.assertEqual(val['paired'], 6)
        self.assertEqual(val['negative'], 1)
        self.assertEqual(val['zero'], 1)
        self.assertEqual(val['positive'], 4)
        self.assertEqual(val['above_one_minute'], 1)
        self.assertEqual(val['integer_event_second'], 5)

    def test_reject_bad_intake(self):
        for v in (None, math.nan, math.inf):
            with self.assertRaises(ValueError):
                measure([v], [1.0])

    def test_reject_missing_rows(self):
        with self.assertRaises(ValueError):
            measure([1.0], [])
