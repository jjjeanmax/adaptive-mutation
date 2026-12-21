"""Offline checks for attribution with masked source names and true concurrent neighbours."""
import json
import unittest

from . import audit as a


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.jobs = [dict(id=11, start=0, end=4*a.SECOND), dict(id=29, start=2*a.SECOND, end=6*a.SECOND)]
        self.rows = [(3*a.SECOND, 'x', 11), (3*a.SECOND, 'x', 29), (3*a.SECOND, 'host', None)]

    def test_half_open_and_interior(self):
        self.assertEqual(a.candidates(self.jobs, 2*a.SECOND), {11, 29})
        self.assertEqual(a.candidates(self.jobs, 4*a.SECOND), {29})
        self.assertEqual(a.candidates(self.jobs, 3*a.SECOND, a.SECOND), {29})

    def test_swapping_two_real_claims_survives_time_but_not_unique_confirmation(self):
        summary = a.score_iteration(self.jobs, self.rows)
        self.assertEqual(summary['same_tick_pairs'], 1)
        self.assertEqual(summary['same_tick_wrong_ambiguous'], 2)
        self.assertEqual(summary['wrong_unique'], 0)
        self.assertEqual(summary['actual_unique'], 0)
        self.assertEqual(summary['same_tick_wrong_equal_sar'], 2)
        self.assertEqual(summary['time_and_sar_top1_ceiling'], 1)

    def test_order_and_numeric_task_id_do_not_decide(self):
        reference = a.score_iteration(self.jobs, self.rows)
        swapped = [dict(row, id=100-row['id']) for row in reversed(self.jobs)]
        renamed = [(t, v, 100-y if y is not None else None) for t, v, y in reversed(self.rows)]
        self.assertEqual(reference, a.score_iteration(swapped, renamed))

    def test_wrong_unique_is_counted_even_if_true_task_is_missing_from_interval(self):
        rows = [(0, 'x', 29), (3*a.SECOND, 'y', 11)]
        summary = a.score_iteration(self.jobs, rows)
        self.assertEqual((summary['actual_outside'], summary['wrong_unique']), (1, 1))

    def test_reject_duplicate_and_unmatched_jobs(self):
        with self.assertRaisesRegex(ValueError, 'twice'):
            a.score_iteration(self.jobs, self.rows + self.rows)
        with self.assertRaisesRegex(ValueError, 'incomplete link'):
            a.score_iteration(self.jobs, self.rows[:1])
        with self.assertRaisesRegex(ValueError, 'unexpected Zenodo'):
            list(a.collect(b'wrong input'))

    def test_reproduce_whole_projection(self):
        source = json.loads((a.HERE / 'projection.json').read_bytes())
        result = a.analyze(a.expand(source))
        self.assertEqual(result, json.loads((a.HERE / 'result.json').read_bytes()))
        c = result['total']
        self.assertEqual(c['samples'], sum(c['actual_' + state] for state in ('outside', 'unique', 'ambiguous')))
        self.assertEqual(3*c['samples'], sum(c['wrong_' + state] for state in ('outside', 'unique', 'ambiguous')))
        self.assertEqual(c['same_tick_wrong_interior'], c['same_tick_pairs'] * 2)
        self.assertEqual(c['samples'] - c['time_and_sar_top1_ceiling'], c['identical_sar_pairs'])
