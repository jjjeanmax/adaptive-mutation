"""Regression checks for the sealed replay. No external traces required."""
import json
import unittest

import score242 as score


class ResumeReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sealed = score.load()
        cls.report = json.loads(score.OUT.read_bytes())

    def test_scope_and_pins(self):
        r = self.report
        self.assertEqual(r['forecasts'], score.LOCK)
        self.assertEqual(r['program'], score.c.a.c.digest(score.Path(score.__file__)))
        self.assertEqual(r['clock'], 'replay')
        self.assertIsNone(r['corporate'])
        self.assertIsNone(r['delivery'])
        self.assertEqual(len(self.sealed['records']), 120)

    def test_reconstruct_all_summaries(self):
        r = self.report
        self.assertEqual(len(r['runs']), 10)
        for key, runs in r['runs'].items():
            with self.subTest(key=key):
                self.assertEqual(len(runs), 12)
                rows = [dict(run, phases=list(map(score.Counter, run['phases'])))
                        for run in runs]
                result = score.old.summarize(rows)
                self.assertEqual(result, r['summary'][key])
                for name in ('linked', 'n', 'excluded', 'mismatch'):
                    self.assertEqual(sum(p[name] for p in result['phases']),
                                     r['strata'][key]['all'][name])

    def test_pause_and_cold_start(self):
        r = self.report['strata']
        for mode, gain, harms in [('clean', 8, 17), ('both_bursts', 6, 14)]:
            control, union, full = (r[mode + '/' + a] for a in ('control','union','full'))
            for case in (control, union, full):
                self.assertEqual(case['first']['n'], 23)
                self.assertEqual(case['first']['unknown'], 23)
                self.assertEqual(case['pause']['n'], 120)
                self.assertEqual(case['pause/q1']['n'], 17)
                self.assertEqual(case['pause/q1']['linked'], 0)
            self.assertEqual(union['pause/q0']['gained'], gain)
            self.assertEqual(union['all']['gained'], gain)
            self.assertEqual(union['all']['added'], 0)
            self.assertEqual(full['pause/q1']['added'], harms)

    def test_no_slack_before_timing(self):
        for mode, expected in [('clean', {(5,3)}),
                               ('both_bursts', {(4,3),(4,4),(5,3)})]:
            key = mode + '/control'
            result = self.report['summary'][key]
            self.assertEqual(result['linked_runs'], [4,5,10,11])
            critical = set()
            for i in result['full']:
                for q, row in enumerate(self.report['runs'][key][i]['phases']):
                    needed = (4 * row['n'] + 4) // 5
                    self.assertGreaterEqual(row['linked'], needed)
                    self.assertLessEqual(20 * row['excluded'], row['n'])
                    if row['linked'] == needed:
                        critical.add((i,q))
            self.assertEqual(critical, expected)

    def test_source_disagreement(self):
        for mode in ('clean', 'both_bursts'):
            for arm, assigned, mismatch in [('control',6088,0), ('independent',4872,0),
                                             ('common',84,12)]:
                t = self.report['summary'][mode + '/' + arm]['total']
                self.assertEqual((t['assigned'], t['mismatch']), (assigned, mismatch))

    def test_routine_transfer_counterexample(self):
        r = self.report['sqlite']
        for version in ('same','different'):
            for arm in ('union','full','unknown_kind'):
                t = r[version + '/' + arm]
                self.assertEqual(t['n'], 64)
                self.assertEqual(t['correct'], 0)
                bad = version == 'same' and arm != 'unknown_kind'
                self.assertEqual(t['excluded'], 64 if bad else 0)
                self.assertEqual(t['unknown'], 0 if bad else 64)


if __name__ == '__main__':
    unittest.main()
