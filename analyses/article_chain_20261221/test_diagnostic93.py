"""Negative-control boundary checks, no network or private archives required."""
from collections import Counter
import unittest

import diagnostic93 as d


def log(calls):
    return [[1, 0, c, 5] for c in calls]


class DiagnosticChecks(unittest.TestCase):
    def test_strictly_forty_intervals_and_no_feedback(self):
        for q in (1, 4):
            rows = log([q] * 44)
            observed = d.masked(rows)
            self.assertEqual(observed[:40], rows[:40])
            self.assertEqual(observed[40:], log([6] * 4))
            self.assertEqual(rows, log([q] * 44))

    def test_change_and_unknown_restart_even_between_anchors(self):
        for separator in (4, 6):
            calls = [1] * 41 + [separator] + [1] * 42
            output = d.masked(log(calls))
            self.assertEqual([x[2] for x in output],
                             [1] * 40 + [6, separator] + [1] * 40 + [6, 6])
        for q in (0, 2, 3, 5, 6):
            self.assertEqual(d.masked(log([q] * 43)), log([q] * 43))

    def test_unknown_does_not_count_as_gain(self):
        for q in (1, 2):
            c = [Counter() for _ in range(6)]
            d.compare(log([1] * 477), [0], [q], c)
            self.assertEqual(c[q]['n'], 120)
            self.assertEqual(c[q]['ambiguous'], 110)
            self.assertEqual(c[q]['timely_gained'], 0)
            if q == 1:
                self.assertEqual(c[q]['timely_lost'], 109)
                self.assertEqual(c[q]['late_hidden'], 1)
            else:
                self.assertEqual(c[q]['errors_hidden'], 110)

    def test_inclusive_thresholds(self):
        self.assertTrue(d.passes(20, 16, 1))
        self.assertFalse(d.passes(20, 15, 0))
        self.assertFalse(d.passes(20, 18, 2))
        self.assertFalse(d.passes(0, 0, 0))

    def test_censor_last_interval_and_merge_equal_labels(self):
        refs = [dict(time_s=i, state=q) for i, q in enumerate([0, 1, 1, 3, 3])]
        self.assertEqual(list(d.bounded_segments(refs)), [(0, 1, 0), (1, 3, 1)])

    def test_released_totals_match_support_baseline(self):
        result = d.read('diagnostic93')
        self.assertEqual(result['status'], 'post_hoc_negative_control_only')
        for mode in d.MODES:
            row = result['archived'][mode]
            base = d.read(mode + '92_result')['r06']['support']
            t = row['total']
            self.assertEqual(t['n'], 25920)
            self.assertEqual(t['timely'] + t['timely_lost'], sum(base['cut']['timely']))
            self.assertEqual(t['excluded'] + t['errors_hidden'], sum(base['cut']['excluded']))
            self.assertEqual(t['timely_gained'], 0)
            self.assertEqual(row['pass_after'], sum(
                c['pass_after'] for g in row['by_profile_q0_to_q5'].values() for c in g))


if __name__ == '__main__':
    unittest.main()
