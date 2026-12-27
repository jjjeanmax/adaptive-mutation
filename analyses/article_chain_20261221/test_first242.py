"""Only synthetic local examples and pinned aggregate counts."""
from datetime import timedelta
import json
import unittest

import first242 as f


class FirstEvent(unittest.TestCase):
    def test_strictly_prior_not_simultaneous_or_future(self):
        day = f.CUT
        rows = [(b'a', day, b'one', 5), (b'a', day, b'two', 3),
                (b'a', day+timedelta(seconds=1), b'three', 2),
                (b'a', day+timedelta(days=1), b'four', 0)]
        result, _ = f.select(reversed(rows))
        flags = {r[1][0]: r[4:] for r in f.inputs(result['test'], False)}
        self.assertEqual(flags, {b'one': (False, False), b'two': (False, False),
                                 b'three': (True, False), b'four': (True, True)})
        self.assertEqual(f.inputs(f.select(rows)[0]['test'], True),
                         f.inputs(result['test'], True))
        self.assertEqual(len(f.inputs(result['test'], True)), 1)

    def test_tied_conflict_counts_for_history_but_not_for_classification(self):
        t = f.CUT
        rows = [(b'p', t, b'first', 1), (b'p', t, b'first', 0),
                (b'p', t+timedelta(days=1), b'second', 2)]
        result, counts = f.select(rows)
        self.assertEqual(counts['ambiguous'], 1)
        selected, = f.inputs(result['test'], False)
        self.assertEqual(selected[4:], (True, True))

    def test_keep_training_actors_and_accounts_out(self):
        past = f.CUT - timedelta(days=1)
        rows = [(b'old', past, b'x', 3), (b'old', f.CUT, b'other', 3),
                (b'fresh', f.CUT, b'x', 4), (b'ok', f.CUT, b'new', 4)]
        parts, counts = f.select(rows)
        self.assertEqual((counts['old_actor'], counts['old_account_later_actor']), (1, 1))
        self.assertEqual(list(parts['test']), [b'ok'])

    def test_test_label_change_cannot_change_predictions(self):
        old = {(b'x', b'a'): 0, (b'y', b'b'): 1, (b'z', b'c'): 1}
        events = [(b'a', f.CUT-timedelta(days=1), b'x', 3),
                  (b'b', f.CUT-timedelta(days=1), b'y', 4), (b'c', f.CUT, b'z', 3)]
        parts, _ = f.select(events)
        a = f.comparison(parts, old, old, True)
        b = f.comparison(parts, old, {**old, (b'z', b'c'): 0}, True)
        self.assertEqual(a['consistent']['forecasts'], b['consistent']['forecasts'])
        self.assertEqual(a['consistent']['test']['totals']['retained'], 1)
        self.assertEqual(b['consistent']['test']['totals']['retained'], 0)

    def test_no_repeated_pair_and_no_other_day(self):
        rows = [((k, (), day, 3, 0, 0), y, (0, 0, 0))
                for k, day, y in [(1, 0, 1), (2, 0, 1), (3, 0, 0), (4, 1, 0)]]
        self.assertEqual(f.paired(rows)['counts']['pairs'], 1)

    def test_stored_counts(self):
        report = json.loads(f.OUT.read_bytes())
        self.assertEqual(report['plan'], f.PLAN)
        self.assertEqual(report['stable'], dict(earlier=False, prior_day=False))
        self.assertIsNone(report['phase'])
        for group in ('one', 'all_actors'):
            for grade in report[group].values():
                test = grade['test']
                n = test['totals']['retained']
                for result in test['methods'].values():
                    self.assertLessEqual(result['maximum'], n)
                    for name, counts in result['by_class'].items():
                        self.assertEqual(counts['right']+counts['wrong'], test['totals'][name])
                        base = test['methods']['code']['by_class'][name]['right']
                        self.assertEqual(base+counts['gained']-counts['lost'], counts['right'])
        match = report['one']['consistent']['test']['matched']
        self.assertEqual(match['counts']['pairs'], 300)
        self.assertEqual(match['methods']['earlier'], dict(both=34, neither=11, same=255))


if __name__ == '__main__':
    unittest.main()
