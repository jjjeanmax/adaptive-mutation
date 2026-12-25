"""Synthetic tests for the time-only assignment comparator."""
import unittest
from decimal import Decimal

from weka159 import groups_of, latest, measure


class AssignmentTest(unittest.TestCase):
    def test_strictly_prior_and_no_tie_break(self):
        self.assertIsNone(latest([1, 2], 1))
        self.assertEqual(latest([1, 2], 2), 0)
        self.assertIsNone(latest([1, 2, 2], 3))
        self.assertEqual(latest([1, 2, 9], 3), 1)

    def test_retrospective_end_does_not_change_prediction(self):
        a = (0, 6000, [(0, 1), (4, 1), (5, 1)])
        b = (2, 3000, [(2, 3)])
        counts, rows = measure([a, b])
        self.assertEqual(rows['onset'], dict(n=2, right=0, unknown=1, wrong=1))
        self.assertEqual(rows['later_parallel']['wrong'], 1)
        self.assertEqual(rows['later_single']['wrong'], 1)
        self.assertEqual(counts['parallel_error_traces'], 1)
        self.assertEqual(measure([a, b]), measure([b, a]))

    def test_simultaneous_start_overlaps_but_is_invisible(self):
        a = (0, 4000, [(0, 1), (2, 2)])
        b = (2, 2000, [(2, 1), (2, 2)])
        counts, rows = measure([a, b])
        self.assertEqual(rows['onset']['n'], 3)
        self.assertEqual(rows['later_parallel']['right'], 1)
        self.assertEqual(counts['repeated_t_extra'], 2)

    def test_in_session_key_uniqueness(self):
        group = dict(type='subagent', agent_id='x', t=10, duration_ms=1000,
                     requests=[dict(t=10, api_time=1)])
        self.assertEqual(list(groups_of([group])), [(10, 1000, [(10, 1)])])
        for bad in (group, dict(group, agent_id=''), dict(group, agent_id='y', t=9)):
            with self.assertRaises(ValueError):
                list(groups_of([group, bad]))

    def test_decimal_boundary(self):
        d = Decimal
        a = (0, 400, [(0, d('0.1')), (d('0.3'), d('0.1'))])
        b = (d('0.1'), 200, [(d('0.1'), d('0.2'))])
        counts, rows = measure([a, b])
        self.assertEqual(counts['duration_diff_at_least_ms'], 0)
        self.assertEqual(rows['later_single']['wrong'], 1)

    def test_session_without_nested_calls(self):
        counts, rows = measure([])
        self.assertEqual(counts['traces'], 1)
        self.assertEqual(counts['with_groups'], 0)
        self.assertEqual(sum(r['n'] for r in rows.values()), 0)
