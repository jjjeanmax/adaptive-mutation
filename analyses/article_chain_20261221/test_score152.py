"""Independent arithmetic checks on sealed artifacts and synthetic event sequences.

No private archive, online service, native extension or statistical package required.
"""
from collections import Counter
import unittest

import score152 as s
import score152r as r
from capture152 import Client, WIDTH, AGE


class ConsumerTotals(unittest.TestCase):
    def test_strict_delivery_and_lag(self):
        # Returned after the window ended. Count by the original admission.
        c = Client([(WIDTH+7, 'b', 'p', 'q', 404), (24, 'a', 'p', 'q', 201)], 3)
        c.register(11, [(9, 'a', 'p', 'q'), (9, 'b', 'p', 'q')])
        for t in (24, WIDTH, WIDTH+7, WIDTH+10):
            self.assertEqual(list(c.ready(t)), [])
        row, = c.ready(WIDTH+11)
        self.assertEqual(tuple(row.window), ('9', 0, WIDTH))
        self.assertEqual((set(row.keys), row.successes, row.received),
                         ({'a', 'b'}, 1, WIDTH+10))
        self.assertEqual(list(c.ready(WIDTH+12)), [])

    def test_no_read_of_future_outcome(self):
        for future in (202, 503):
            c = Client([(WIDTH+10, 'b', 'p', 'q', future),
                        (22, 'a', 'p', 'q', 200)], 0)
            c.register(10, [(3, 'a', 'p', 'q'), (4, 'b', 'p', 'q')])
            self.assertEqual(list(c.ready(WIDTH)), [])
            a, = c.ready(WIDTH+10)
            self.assertEqual((a.window[0], a.keys, a.successes), ('3', ('a',), 1))
            self.assertNotIn('b', c.by_id)
            b, = c.ready(WIDTH+11)
            self.assertEqual((b.window[0], b.keys, b.successes), ('4', ('b',), int(future == 202)))

    def test_binding_errors_invalidate_the_whole_window(self):
        good = (24, 'a', 'p', 'q', 200)
        for bad in ((26, 'b', 'other', 'q', 200), (26, 'b', 'p', 'other', 200),
                    (9, 'b', 'p', 'q', 200), good):
            c = Client([good, bad, (25, 'b', 'p', 'q', 200)], 0)
            c.register(10, [(4, 'a', 'p', 'q'), (4, 'b', 'p', 'q')])
            self.assertEqual(list(c.ready(WIDTH+1)), [])
            self.assertGreaterEqual(c.stats['broken_key'], 1)

    def test_unregistered_receipt_and_duplicate_admission(self):
        c = Client([(2, 'x', 'p', 'q', 200), (9, 'x', 'p', 'q', 200)], 0)
        self.assertEqual(list(c.ready(3)), [])
        c.register(5, [(3, 'x', 'p', 'q')])
        with self.assertRaises(ValueError):
            c.register(6, [(4, 'x', 'p', 'q')])
        self.assertEqual(list(c.ready(WIDTH+1)), [])
        self.assertEqual(c.stats['broken_key'], 1)

    def test_expired_incomplete_window_cannot_be_revived(self):
        c = Client([(WIDTH+AGE+1, 'a', 'p', 'q', 200)], 0)
        c.register(0, [(3, 'a', 'p', 'q')])
        self.assertEqual(list(c.ready(WIDTH+AGE-1)), [])
        self.assertEqual(c.stats['incomplete'], 0)
        self.assertEqual(list(c.ready(WIDTH+AGE)), [])
        self.assertEqual(c.stats['incomplete'], 1)
        self.assertEqual(list(c.ready(WIDTH+AGE+2)), [])


def fixture(first_return=.3, change=.8, second_status=404):
    return dict(observation_end_s=1, events=[
        dict(source='http', target='a', received_s=.1, status=200),
        dict(source='http', target='a', received_s=.2, status=second_status)],
        clients=[dict(actor='legit', time_s=first_return, status=200),
                 dict(actor='agent', time_s=.7, status=second_status)],
        truth=[dict(time_s=0, state=0), dict(time_s=.2, state=3),
               dict(time_s=change, state=4)])


class RoleTiming(unittest.TestCase):
    def test_only_second_role_known_before_return(self):
        (first, a), (second, b) = r.labels(fixture())
        self.assertEqual((first, second), (0, 3))
        self.assertTrue(a['at_return'] and not a['within'])
        self.assertTrue(b['before_return'] and b['within'] and b['edge'])
        self.assertFalse(a['at'] or b['at'])

    def test_strict_reference_change_and_250ms(self):
        for stamp, change in ((.3, .3), (.45, .8)):
            _, (_, b) = r.labels(fixture(first_return=stamp, change=change))
            self.assertTrue(b['before_return'])
            self.assertFalse(b['within'])
        _, (_, b) = r.labels(fixture(first_return=.449999999))
        self.assertTrue(b['within'])

    def test_unknown_roles_have_no_phase(self):
        self.assertEqual(list(r.labels(fixture(second_status=200))), [None, None])
        with self.assertRaises(ValueError):
            list(r.labels(fixture(change=.2)))


class SealedRolePass(unittest.TestCase):
    def test_reconstruct_selection_and_differences(self):
        data, seal = r.read('score152r'), r.read('sealed152r')
        self.assertEqual(data['pin'], r.digest(r.HERE/'sealed152r.json'))
        self.assertEqual(data['pin'], r.PIN)
        self.assertEqual(seal['pins'], r.a.pins())
        self.assertEqual(data['verified']['shared_seeds'], 0)
        self.assertEqual(data['verified']['identical_raw_events'], 0)
        self.assertEqual(data['verified']['unique_seeds'], 36)
        self.assertFalse(data['validation_on_real_incidents'])
        self.assertIsNone(data['receiver_time'])
        for mode in r.a.MODES:
            total = Counter()
            for i in range(72):
                mixed, oracle = (r.a.masks(seal, variant, mode, i) for variant in ('mixed', 'oracle'))
                self.assertEqual(len(mixed), len(oracle))
                n = len(oracle) - oracle.count(0)
                total.update(n=len(oracle), unknown=oracle.count(0),
                             changed=sum(bool(y) and x != y for x, y in zip(mixed, oracle)))
                if mode == 'empty':
                    self.assertEqual(set(mixed), {63})
                    self.assertLessEqual(set(oracle), {0, 63})
                for variant in r.a.VARIANTS:
                    self.assertEqual(data['runs'][f'{mode}/{variant}/{i}']['n'], n)
            self.assertEqual(total.pop('changed'), data['delta'][mode]['changed'])
            self.assertEqual(total, data['total'])
            self.assertEqual(total, {'n':27857, 'unknown':168})

    def test_phase_and_role_margins(self):
        data = r.read('score152r')
        times = data['role']
        self.assertEqual(sum((Counter(times[f'q{i}']) for i in range(6)), Counter()),
                         Counter(times['all']))
        self.assertEqual((times['all']['at'], times['all']['before_return'],
                          times['all']['at_return'], times['all']['within']), (0, 56, 27633, 56))
        for mode in r.a.MODES:
            a, b = (data['groups'][f'{mode}/{variant}/all'] for variant in ('mixed', 'oracle'))
            diff = data['delta'][mode]
            self.assertEqual(b['right']-a['right'], diff['gained']-diff['lost'])
            self.assertEqual(b['excluded']-a['excluded'], diff['new_exclusion']-diff['rescued'])
            for variant in r.a.VARIANTS:
                root = f'{mode}/{variant}/'
                runs = [data['runs'][root+str(i)] for i in range(72)]
                phases = [data['groups'][root+f'q{i}'] for i in range(6)]
                for key, n in data['groups'][root+'all'].items():
                    self.assertEqual(n, sum(row[key] for row in runs))
                    self.assertEqual(n, sum(row[key] for row in phases))
                self.assertEqual([row['n'] for row in phases], [times[f'q{i}']['n'] for i in range(6)])


class SealedPairPass(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = s.p.read('score152')
        cls.forecast, cls.times, cls.old = s.locked()

    def test_observed_changes_and_unchanged_controls(self):
        self.assertEqual(self.data['pins'], [s.FORECAST, s.TIMES, s.trial.PRIOR])
        for mode in s.trial.MODES:
            for variant in s.trial.OPTIONS:
                name = f'{mode}/{variant}'
                changes = Counter()
                for i in range(12):
                    code, stats = self.forecast[f'{variant}/{mode}/{i}']
                    before = s.p.unpack(self.old[f'off/{mode}/{i}'][0])
                    after = s.p.unpack(code)
                    self.assertEqual(len(after), len(before))
                    if variant in ('wrong_service', 'wrong_client', 'misbound', 'silent') or mode == 'clean':
                        self.assertEqual(before, after)
                    changes.update(changed=sum(x != y for x,y in zip(before, after)),
                                   false_recovery=stats.get('false_recovery', 0))
                self.assertEqual(changes['false_recovery'], self.data['stats'][name].get('false_recovery', 0))
                if variant != 'wrong_both':
                    self.assertEqual(changes['false_recovery'], 0)
                elif mode != 'clean':
                    self.assertGreater(changes['false_recovery'], 0)
                for view in ('primary', 'ordered'):
                    self.assertEqual(self.data['groups'][f'{name}/{view}/all']['changed'], changes['changed'])

    def test_primary_and_alternate_order(self):
        groups = self.data['groups']
        for mode in s.trial.MODES:
            for variant in ('base', 'service', 'fault', *s.trial.OPTIONS):
                prefix = f'{mode}/{variant}/'
                self.assertEqual(self.data['pairs'][prefix+'all']['n'], 328)
                for view in ('primary', 'ordered'):
                    stem = prefix+view+'/'
                    all_rows = groups[stem+'all']
                    self.assertEqual(all_rows['n'], 6088)
                    for field in ('n', 'right', 'excluded', 'ambiguous', 'incorrect_single'):
                        self.assertEqual(all_rows[field], sum(groups[stem+f'q{q}'][field] for q in range(6)))
                        self.assertEqual(all_rows[field], sum(self.data['runs'][stem+str(i)][field] for i in range(12)))
                    for q in range(6):
                        record = groups[stem+f'q{q}']
                        self.assertEqual(record['logical'], (record['right']*5 >= 4*record['n']
                                                              and record['excluded']*20 <= record['n']))
        for mode, right, clean in (('single', 318, True), ('bursts', 286, False)):
            self.assertEqual(groups[f'{mode}/both/primary/q3']['right'], right)
            for view in ('primary', 'ordered'):
                self.assertEqual(self.data['criteria'][f'{mode}/{view}'],
                                 {'q3_increase': True, 'no_new_exclusions': clean})

    def test_reconstruct_clock_checks_from_tapes(self):
        for mode in ('single', 'bursts'):
            for n in (256, 2048):
                prefix = f'{n}/{mode}/'
                rows = [row for i in range(12) for row in s.p.unpack(self.times[prefix+str(i)])]
                self.assertEqual(len(rows), 6088)
                for cost in ('base', 'normal', 'charged'):
                    key = prefix+cost
                    checks = Counter()
                    for setup, _, base, both in rows:
                        t = base if cost == 'base' else both
                        elapsed = t[6] + (setup if cost == 'charged' else 0)
                        ok = t[6] > 0 and elapsed < min(250000000, t[7])
                        checks.update(late=int(elapsed >= t[7]), timeout=int(elapsed >= 250000000),
                                      before_end_eligible=int(ok), strict_eligible=int(ok and t[2]+elapsed<t[1]))
                    for field in ('timeout','late'):
                        self.assertEqual(checks[field], self.data['timings'][key][field])
                    for view in ('primary', 'ordered'):
                        total = self.data['timed'][f'{key}/{view}/all']
                        for field in ('strict_eligible','before_end_eligible'):
                            self.assertEqual(checks[field], total[field])
                        for q in range(6):
                            part = self.data['timed'][f'{key}/{view}/q{q}']
                            self.assertLessEqual(part['strict'], part['before_end'])
                            self.assertLessEqual(part['before_end'], part['right'])
                            self.assertEqual(part['passed'], (5*part['strict'] >= 4*part['n']
                                                               and 20*part['excluded'] <= part['n']))
