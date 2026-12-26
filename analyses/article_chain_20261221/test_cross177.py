"""Audit public forecast masks and counts without accessing task logs or labels."""
from collections import Counter
import unittest

import crossscore177 as s

MODES = ('clean', 'single', 'bursts')
ARMS = ('base', 'both', 'repeat')
PHASES = tuple(f'q{i}' for i in range(6))
COUNTS = ('total', 'right', 'excluded', 'unknown', 'quiet', 'false_quiet')


class Transfer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = s.forecasts()
        cls.results = s.c.read('crossscore177')
        cls.old = s.prior.forecasts()
        cls.original = s.c.read('score176')

    def test_seals_and_shift_denominators(self):
        self.assertEqual(self.results['seal'], '8e53c29050b8f447a10ab8ff22c3327df2d5ca66f8bf1eae96fca6ea73674ee6')
        self.assertEqual(self.results['seal'], s.PIN)
        self.assertEqual(self.original['seal'], self.raw['source'])
        self.assertEqual(tuple(self.raw['names']), ARMS)
        self.assertIsNone(self.results['receipt_times'])
        self.assertIsNone(self.results['corporate_validation'])
        self.assertEqual(self.raw['shift'], s.digest(s.HERE/'shifts176.json'))
        previous = s.c.read('shifts176')['entries']
        counts = self.raw['shift_counts']
        self.assertEqual(counts, {key: trace[0][0] for key, trace in previous.items()})
        self.assertEqual((len(counts), sum(counts.values())), (720, 365280))

    def test_sealed_positions_and_added_singletons(self):
        self.assertEqual(self.results['unbound'], {'test': 314, 'r06': 1950})
        self.assertEqual(len(self.raw['entries']), 252)
        for part, runs, bound in (('test', 36, 24355), ('r06', 216, 168686)):
            for mode in MODES:
                count = Counter()
                for i in range(runs):
                    key = f'{part}/{i}'
                    missing, rows = self.raw['entries'][key]
                    prior_missing, prior = self.old['entries'][key]
                    self.assertEqual(missing, prior_missing)
                    n, *trace = rows[mode]
                    base, both, repeat = s.c.recover(trace, 3)
                    old = s.c.recover(prior[mode][1:], 8)
                    hidden = tuple(s.c.r.losses(len(base), mode, i))
                    self.assertEqual((n, n), (sum(hidden), prior[mode][0]))
                    self.assertEqual(base, old[0])
                    expected = tuple(63 if lost and v.bit_count() != 1 else v
                                     for v, lost in zip(old[4], hidden, strict=True))
                    self.assertEqual(both, expected)
                    self.assertTrue(all(b == r or (lost and b == 63 and r.bit_count() == 1)
                                        for b, r, lost in zip(both, repeat, hidden, strict=True)))
                    count.update(total=len(base), unbound=missing, hidden=n,
                                 changed=sum(x != y for x, y in zip(both, repeat)),
                                 quiet=repeat.count(1), singletons=sum(v.bit_count() == 1 for v in repeat))
                key = f'{part}/{mode}'
                totals = self.results['scores'][key+'/repeat']['all']
                self.assertEqual(count['total'], bound)
                self.assertEqual(count['unbound'], self.results['unbound'][part])
                self.assertEqual(count['hidden'], self.original['missing'][key])
                self.assertEqual(count['quiet'], totals['quiet'])
                self.assertEqual(count['changed'], totals['gain']+totals['introduced'])
                self.assertGreaterEqual(count['singletons'], totals['right'])

    def test_phase_totals_and_baseline(self):
        for table in ('scores', 'gaps'):
            for key, rows in self.results[table].items():
                part, mode, arm = key.split('/')
                tag = f'{part}/{mode}'
                self.assertEqual(set(rows), {'all', *PHASES})
                for field, value in rows['all'].items():
                    self.assertEqual(value, sum(rows[q][field] for q in PHASES))
                if table == 'gaps':
                    self.assertEqual(rows['all']['total'], self.original['missing'][tag])
                for q, cell in rows.items():
                    self.assertEqual(cell['total'], cell['right']+cell['excluded']+cell['unknown'])
                    if arm != 'repeat':
                        old = self.original[table][key][q]
                        self.assertEqual([cell[k] for k in COUNTS], [old[k] for k in COUNTS])
                    else:
                        ref = self.results[table][tag+'/both'][q]
                        self.assertEqual(cell['right'], ref['right']+cell['gain'])
                        self.assertEqual(cell['excluded'], ref['excluded']+cell['introduced'])
                        self.assertEqual(cell['false_quiet'], ref['false_quiet']+cell['new_false_quiet'])
                        self.assertEqual(cell['loss']+cell['rescued'], 0)
                        if table == 'gaps':
                            for k in ('gain', 'introduced', 'new_false_quiet'):
                                self.assertEqual(cell[k], self.results['scores'][key][q][k])

    def test_run_and_request_counts_are_distinct(self):
        for (part, mode), ref in {
            ('test', 'single'): (337, 0, 0, 35, 0),
            ('test', 'bursts'): (298, 2, 1, 30, 1),
            ('r06', 'single'): (1942, 6, 2, 213, 6),
            ('r06', 'bursts'): (1628, 3, 2, 184, 3),
        }.items():
            key = f'{part}/{mode}/repeat'
            rows = self.results['scores'][key]
            changes = self.results['changes'][key]
            cell = rows['all']
            self.assertEqual(changes['n'], 36 if part == 'test' else 216)
            self.assertEqual((cell['gain'], cell['introduced'], cell['new_false_quiet'],
                              changes['gain'], changes['introduced']), ref)
            decision = self.results['checks'][key]
            self.assertEqual(decision, s.compare(rows))
            self.assertEqual(decision['phase_gains'], [rows[q]['gain'] for q in PHASES])
            self.assertTrue(all(v > 0 for v in decision['phase_gains']))
            for q in PHASES:
                self.assertGreaterEqual(5*rows[q]['right'], 4*rows[q]['total'])
                self.assertLessEqual(20*rows[q]['excluded'], rows[q]['total'])
            self.assertEqual(decision['before_time'], [True]*6)
            self.assertEqual(decision['relative'], ref[1] == 0)

    def test_thresholds_require_all_six_phases_and_preserve_no_new_error_gate(self):
        rows = {q: dict(total=20, right=16, excluded=1, gain=1) for q in PHASES}
        rows['all'] = dict(loss=0, introduced=0, new_false_quiet=0)
        self.assertEqual(s.compare(rows)['before_time'], [True]*6)
        self.assertTrue(s.compare(rows)['relative'])
        for field in rows['all']:
            rows['all'][field] = 1
            self.assertFalse(s.compare(rows)['relative'])
            rows['all'][field] = 0
        rows['q0']['right'] = 15
        rows['q2']['excluded'] = 2
        rows['q3'].update(total=0, right=0, excluded=0, gain=0)
        self.assertEqual(s.compare(rows)['before_time'], [False, True, False, False, True, True])
        self.assertFalse(s.compare(rows)['relative'])

    def test_routine_controls_count_unknowns(self):
        for source, (tasks, calls, quiet) in {
            'agent': (18, 349, (0, 0, 0)), 'agent_tie': (18, 349, (0, 0, 0)),
            'azure': (654, 3458, (211, 185, 191)),
        }.items():
            for mode, positives in zip(MODES, quiet, strict=True):
                traces = [s.c.recover(t[mode][1:], 3) for t in self.raw['external'][source]]
                for i, arm in enumerate(ARMS):
                    values = [v for trace in traces for v in trace[i]]
                    data = self.results['controls'][mode][source][arm]
                    self.assertEqual((len(traces), len(values)), (tasks, calls))
                    self.assertEqual((data['tasks'], data['total']), (tasks, calls))
                    self.assertEqual(data['quiet'], values.count(1))
                    self.assertTrue(all(v & 1 for v in values))
                    for field in ('active', 'excluded', 'flagged', 'touched'):
                        self.assertEqual(data[field], 0)
                    self.assertLess(5*data['quiet'], 4*calls)
                    self.assertFalse(data['passed'])
                    if arm == 'repeat':
                        self.assertEqual(data['quiet'], positives)
                    else:
                        self.assertEqual(data, self.original['controls'][mode][source][arm])


if __name__ == '__main__':
    unittest.main()
