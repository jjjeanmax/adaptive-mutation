from copy import deepcopy
import unittest

from audit55 import FACTS, audit, offset_bounds, overlaps


class TestTiming(unittest.TestCase):
    def test_exact_common_offset_limits(self):
        for nearest, bounds in [(False, [-999, 26999]), (True, [-30999, -3001])]:
            self.assertEqual(offset_bounds(FACTS, nearest), bounds)
            lo, hi = bounds
            for shift, valid in [(lo-1, False), (lo, True), (hi, True), (hi+1, False)]:
                matrix = overlaps(FACTS, nearest, shift)
                self.assertEqual(all(row[i+1] > 0 for i, row in enumerate(matrix)), valid)

    def test_same_operation_approval_never_reaches_inputs(self):
        other = deepcopy(FACTS)
        for row in other['first_account']:
            row[-1] = None
        self.assertEqual(audit(other), audit(FACTS))
        r = audit(other)
        self.assertEqual((r['best_constant'], r['admissible_singletons']), (5, 0))
        self.assertEqual((r['phase_labels'], r['measured_issue_times']), (0, 0))

    def test_last_pair_and_first_pair_are_sensitive_to_presentation(self):
        self.assertEqual([sum(row) for row in overlaps(FACTS)], [6000]*4+[1000])
        self.assertEqual([sum(row) for row in overlaps(FACTS, True)], [0]+[6000]*4)

    def test_missing_launch_is_not_a_negative_label(self):
        other = deepcopy(FACTS)
        other['launch_times_in_report_order'].pop()
        with self.assertRaises(ValueError):
            audit(other)
