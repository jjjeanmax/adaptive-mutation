"""No network in tests, only small fabricated rows and released aggregates."""
import itertools
import json
from pathlib import Path
import unittest

import bari91 as b


def row(t=0, key='x', label=False, status='a', device='A', name=b.START):
    return [device, name, f'2023-01-01 00:00:{t:02}+00:00', status, str(label), key]


def read(*rows):
    return b.collect(iter([b.FIELDS, *rows]))


class TestBari(unittest.TestCase):
    def test_metadata_cannot_change_observations(self):
        data, info = read(row(status='s1'), row(1, status='s2', device='B'),
                          row(key='y', label=True), row(1, key='y', label=True))
        self.assertEqual(info['status_changes'], 1)
        self.assertEqual(info['rows_by_label'], [2, 2])
        self.assertEqual(b.measure(data, 1)['all_cases']['mixed_cases'], 2)

    def test_invalid_input_is_not_silently_counted(self):
        for rows in ([b.FIELDS[::-1], row()], [b.FIELDS, row(), row(1, label=True)],
                     [b.FIELDS, row(key='')], [b.FIELDS, row(label='unknown')],
                     [b.FIELDS, row(5), row(3)]):
            with self.assertRaises(ValueError):
                b.collect(iter(rows))

    def test_group_seconds_without_order_or_empty_gaps(self):
        first = [(30,b.START), (30,'EmailInsertion'), (33,'IncomeInsertion')]
        other = [(6,'EmailInsertion'), (6,b.START), (7,'IncomeInsertion')]
        self.assertEqual(b.prefix(first, 5), b.prefix(other, 5))
        self.assertNotEqual(b.prefix(first, 5), b.prefix(first+[(33,'IncomeInsertion')], 5))
        self.assertNotEqual(b.prefix(first, 5), b.prefix([(3,b.START), (4,'EmailInsertion'),
                                                            (6,'IncomeInsertion')], 5))

    def test_cut_is_strict_and_outcome_second_removed(self):
        events = [(7,b.START), (9,'EmailInsertion'), (9,b.END), (10,b.START)]
        self.assertEqual(b.prefix(events, 2), (((b.START,),), False))
        self.assertEqual(b.prefix(events, 5), (((b.START,),), True))
        self.assertEqual(b.prefix([(7,b.END), (7,b.START)], 5), ((), True))
        self.assertFalse(b.INPUT & b.STOP)

    def test_right_censoring_is_not_a_feature(self):
        data = [([(7,b.START)], 0), ([(7,b.START), (8,b.END)], 1)]
        out = b.measure(data, 1)
        self.assertEqual(out['all_cases']['mixed_cases'], 2)
        self.assertEqual(out['strict_cases']['by_label'], [0, 1])
        self.assertIsNone(out['strict_cases']['max_balanced_fraction'])
        self.assertEqual(b.measure(data, 5)['strict_cases']['n'], 0)

    def test_temporal_split_keeps_tied_starts_together(self):
        data = [([(t,b.START), (12,b.END)], 1) for t in (0,1,2,3,3)]
        early, late, partition = b.split(data)
        self.assertEqual((len(early), len(late)), (3, 2))
        self.assertEqual(partition['earlier_still_recorded'], 3)
        self.assertEqual(partition['tied_at_boundary'], 2)

    def test_oracle_bounds_exhaustive(self):
        rows = [(0, 0), (0, 1), (1, 0), (1, 0), (1, 1), (2, 0), (2, 0), (2, 0)]
        info = b.bounds(rows)
        self.assertEqual(info['opposite_pairs_matching'], 3)
        self.assertEqual(info['opposite_pairs_total'], 12)
        self.assertEqual(info['matching_pairs'], 7)
        self.assertEqual(info['mixed_by_label'], [3, 2])
        counts = [[sum(y == q == guess[k] for k, y in rows) for q in (0, 1)]
                  for guess in itertools.product((0, 1), repeat=3)]
        self.assertEqual(info['max_correct'], max(map(sum, counts)))
        self.assertEqual(info['max_balanced_fraction'], [max(x*2+y*6 for x,y in counts), 24])

    def test_selective_limit_against_exhaustive_search(self):
        groups = [(20, 1), (10, 0), (5, 1), (0, 18), (2, 1), (1, 0), (2, 0)]
        totals = list(map(sum, zip(*groups)))
        decisions = itertools.product((0, 1, 2), repeat=len(groups))
        valid = []
        for policy in decisions:
            correct = [sum(pair[j] for d, pair in zip(policy, groups) if d == j)
                       for j in (0, 1)]
            wrong = [sum(pair[j] for d, pair in zip(policy, groups) if d == 1-j)
                     for j in (0, 1)]
            if all(wrong[j]*20 <= totals[j] for j in (0, 1)):
                valid.append(correct)
        self.assertEqual(b.per_label_bounds(groups, totals), list(map(max, zip(*valid))))

    def test_selective_limit_mixed_pure_and_zero_budgets(self):
        examples = list(itertools.product((0, 1, 19, 20, 21), repeat=2))
        for g, h in itertools.product(examples, repeat=2):
            groups = [g, h]
            totals = [g[0]+h[0], g[1]+h[1]]
            target = []
            for j in (0, 1):
                target.append(max(v[j] for v in [(0, 0), g, h, totals]
                                  if 20*v[1-j] <= totals[1-j]))
            self.assertEqual(b.per_label_bounds(groups, totals), target)

    def test_report_conservation(self):
        report = json.loads(Path(b.__file__).with_suffix('.json').read_bytes())
        self.assertEqual(report['sha256'], b.SHA)
        for group in ('whole', 'late'):
            part = report[group]
            for horizon in part['horizons'].values():
                self.assertEqual(horizon['all_cases']['n'], part['n'])
                for view in ('all_cases', 'strict_cases'):
                    metrics = horizon[view]
                    self.assertEqual(metrics['max_correct']+metrics['min_errors'], metrics['n'])
                    self.assertLessEqual(metrics['opposite_pairs_matching'], metrics['opposite_pairs_total'])
                    self.assertEqual(sum(metrics['mixed_by_label']), metrics['mixed_cases'])
                    self.assertGreaterEqual(metrics['max_correct'], metrics['majority_count'])
                    for j, count in enumerate(metrics['by_label']):
                        self.assertLessEqual(metrics['separate_max_correct_at_5pct'][j], count)
                        self.assertEqual(metrics['allowed_errors_by_true_label'][j], count//20)


if __name__ == '__main__':
    unittest.main()
