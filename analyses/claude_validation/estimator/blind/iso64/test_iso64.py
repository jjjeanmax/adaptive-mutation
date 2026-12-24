"""Unit tests of the generator gen64 and the comparison compare64. Standard library only; no estimator is run.

Run: python -I -B test_iso64.py
"""
import json
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import compare64  # noqa: E402
import gen64  # noqa: E402

PROHIBITED = ('phase', 'role', 'label', 'task_type', 'profile', 'mandate', 'truth', 'kind', 'composition', 'case')


class Generator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = gen64.plan()

    def test_deterministic(self):
        self.assertEqual(json.dumps(gen64.plan(), sort_keys=True), json.dumps(self.plan, sort_keys=True))
        self.assertNotEqual(json.dumps(gen64.plan(65), sort_keys=True), json.dumps(self.plan, sort_keys=True))

    def test_pseudonyms(self):
        for c in self.plan['cases']:
            ids = (c['session'], c['key_a'], c['key_b'])
            self.assertEqual(len(set(ids)), 3)
            for s in ids:
                self.assertRegex(s, r'^[a-z0-9]{12,64}$')

    def test_last_window_identical_relative_to_end(self):
        for c in self.plan['cases']:
            a, b = c['hist']['a'], c['hist']['b']
            ea, eb = len(a) * gen64.CUT, len(b) * gen64.CUT

            def rel(w, end):
                return [{k: (end - v if k in ('received_ns', 'occurred_ns') else v) for k, v in e.items()}
                        for e in w['events']]
            self.assertEqual(rel(a[-1], ea), rel(b[-1], eb))
            self.assertEqual(a[-1]['sources'], b[-1]['sources'])
            last = a[-1]['events'][-1]
            self.assertEqual((last['source'], last['method'], last['status']), ('http', 'GET', 200))
            self.assertEqual(ea - last['received_ns'], eb - b[-1]['events'][-1]['received_ns'])

    def test_prefixes_differ(self):
        for c in self.plan['cases']:
            a, b = c['hist']['a'][:-1], c['hist']['b'][:-1]
            self.assertNotEqual(c['composition']['a'], c['composition']['b'])
            self.assertNotEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_events_inside_windows_and_off_tick_boundaries(self):
        for c in self.plan['cases']:
            for h in c['hist'].values():
                for k, w in enumerate(h, 1):
                    last = (k - 1) * gen64.CUT
                    for e in w['events']:
                        self.assertTrue(w['sources'][e['source']])
                        self.assertTrue(last <= e['received_ns'] < k * gen64.CUT)
                        self.assertTrue(0 <= e['occurred_ns'] <= e['received_ns'])
                        self.assertNotEqual(e['received_ns'] % gen64.STEP, 0)
                        last = e['received_ns']

    def test_requests_carry_events_and_pseudonyms_only(self):
        c = self.plan['cases'][0]
        for rows, keys in ((gen64.rows92(c['session'], c['key_a'], c['hist']['a']),
                            {'session', 'task', 'window', 'sources', 'events'}),
                           (gen64.rows96(c['session'], c['key_a'], c['hist']['a']),
                            {'session', 'task', 'tick', 'sources', 'events', 'final'})):
            for r in rows:
                self.assertEqual(set(r), keys)
                blob = json.dumps(r)
                for word in PROHIBITED:
                    self.assertNotIn('"%s"' % word, blob)
                for e in r['events']:
                    self.assertLessEqual(set(e), {'source', 'received_ns', 'occurred_ns', 'received_s', 'occurred_s',
                                                  'method', 'status', 'bytes', 'success', 'local_ref'})

    def test_rows96_ticks(self):
        for c in self.plan['cases']:
            h = c['hist']['b']
            rows = gen64.rows96(c['session'], c['key_b'], h)
            self.assertEqual([r['tick'] for r in rows], list(range(4, 4 * len(h) + 1)))
            self.assertEqual([r['final'] for r in rows], [False] * (len(rows) - 1) + [True])
            self.assertEqual(sum(len(r['events']) for r in rows), sum(len(w['events']) for w in h))
            for r in rows:
                lo = 0 if r['tick'] == 4 else (r['tick'] - 1) * .05
                for e in r['events']:
                    self.assertTrue(lo <= e['received_s'] < r['tick'] * .05)

    def test_tick_of_boundaries(self):
        self.assertEqual(gen64.tick_of(0.0), 4)
        self.assertEqual(gen64.tick_of(0.1999), 4)
        self.assertEqual(gen64.tick_of(0.2), 5)
        self.assertEqual(gen64.tick_of(0.2499), 5)

    def test_orders(self):
        for na, nb in ((3, 5), (4, 4), (6, 2)):
            for kind in gen64.ORDERS:
                for est in ('live92', 'live96'):
                    o = gen64.orders((na, nb), kind, est, seed=1)
                    self.assertEqual((o.count(0), o.count(1)), (na, nb), kind)
        self.assertEqual(gen64.orders((3, 3), 'alt_ab'), [0, 1, 0, 1, 0, 1])
        self.assertEqual(gen64.orders((3, 3), 'alt_ba'), [1, 0, 1, 0, 1, 0])
        self.assertEqual(gen64.orders((3, 3), 'swing'), [0, 1, 1, 0, 0, 1])
        self.assertEqual(gen64.orders((2, 3), 'block_ab'), [0, 0, 1, 1, 1])
        self.assertEqual(gen64.orders((2, 3), 'block_ba'), [1, 1, 1, 0, 0])
        # time_end: the two last units arrive one after the other, A first
        o = gen64.orders((5, 3), 'time_end')
        self.assertEqual(o[-2:], [0, 1])
        self.assertNotEqual(gen64.orders((5, 5), 'rnd1'), gen64.orders((5, 5), 'rnd2'))

    def test_interleave_keeps_task_order(self):
        a = [dict(task='a', window=k) for k in range(1, 5)]
        b = [dict(task='b', window=k) for k in range(1, 4)]
        out = gen64.interleave(a, b, gen64.orders((4, 3), 'rnd2'))
        self.assertEqual([r for r in out if r['task'] == 'a'], a)
        self.assertEqual([r for r in out if r['task'] == 'b'], b)

    def test_variants(self):
        c = self.plan['cases'][0]
        self.assertEqual(gen64.variant_tasks(c, 'V1'), [(c['key_a'], 'a'), (c['key_b'], 'b')])
        self.assertEqual(gen64.variant_tasks(c, 'V2'), [(c['key_a'], 'b'), (c['key_b'], 'a')])
        self.assertEqual(gen64.variant_tasks(c, 'V3'), [(c['key_a'], 'a'), (c['key_b'], 'a')])


S = 's' * 12      # session pseudonym of the requests in these tests


def reply92(task, k, possible, reason='supported', prob=None, session=S):
    ans = dict(possible=possible, reason=reason, probabilities=prob or [1, 0, 0, 0, 0, 0])
    return json.dumps(dict(session=session, task=task, window=k, answers=dict(ordered=ans, background=ans)))


class Comparison(unittest.TestCase):
    def run_log(self, items, est='live92'):
        return dict(estimator=est, sent=[[t, k] for t, k, _ in items], replies=[r for _, _, r in items])

    def dec(self, run, session=S):
        return compare64.decisions(run, session)

    def test_equal_runs_have_no_mismatch(self):
        a = self.run_log([('t1', 1, reply92('t1', 1, [0])), ('t1', 2, reply92('t1', 2, [0, 1]))])
        d = self.dec(a)['t1']
        r = compare64.compare(d, d, [1, 2], ('ordered', 'background'))
        self.assertEqual((r['denominator'], r['possible'], r['single'], r['full'], r['missing']), (4, 0, 0, 0, 0))

    def test_detects_each_kind(self):
        ref = self.dec(self.run_log([('t', 1, reply92('t', 1, [0])), ('t', 2, reply92('t', 2, [3])),
                                                ('t', 3, reply92('t', 3, [2]))]))['t']
        got = self.dec(self.run_log([('t', 1, reply92('t', 1, [0, 1])),           # set and single
                                                ('t', 2, reply92('t', 2, [3], 'other')),     # full only
                                                ('t', 3, None)]))['t']                       # missing
        r = compare64.compare(got, ref, [1, 2, 3], ('ordered',))
        self.assertEqual((r['denominator'], r['possible'], r['single'], r['full'], r['missing']), (3, 1, 1, 2, 1))
        self.assertEqual(r['content'], 2)

    def test_reply_for_another_scope_is_missing(self):
        d = self.dec(self.run_log([('t', 1, reply92('u', 1, [0]))]))
        self.assertEqual(d.get('t', {}), {})

    def test_reply_for_another_session_is_missing(self):
        """Scope is (session, task, unit): a reply carrying another session is dropped for both protocols."""
        d = self.dec(self.run_log([('t', 1, reply92('t', 1, [0], session='z' * 12)),
                                   ('t', 2, reply92('t', 2, [0]))]))
        self.assertEqual(sorted(d['t']), [2])
        self.assertEqual(self.dec(self.run_log([('t', 1, reply92('t', 1, [0], session=None))])).get('t', {}), {})
        base = dict(tick=4, request_ns=1, cut_ns=2, deadline_ns=3, reason='pending', source_status='observed',
                    possible=[0, 1, 2, 3, 4, 5], current=6, interval=6, task='t')
        x = self.run_log([('t', 4, json.dumps(dict(base, session='z' * 12)))], 'live96')
        self.assertEqual(self.dec(x).get('t', {}), {})
        self.assertEqual(sorted(self.dec(x, 'z' * 12)['t']), [4])
        r = compare64.compare(self.dec(x).get('t', {}), self.dec(x, 'z' * 12)['t'], [4], ('policy',))
        self.assertEqual((r['denominator'], r['missing']), (1, 1))

    def test_live96_full_ignores_pseudonyms_only(self):
        base = dict(tick=4, request_ns=1, cut_ns=2, deadline_ns=3, reason='pending', source_status='observed',
                    possible=[0, 1, 2, 3, 4, 5], current=6, interval=6)
        x = self.run_log([('t', 4, json.dumps(dict(base, session='s' * 12, task='t')))], 'live96')
        y = self.run_log([('t', 4, json.dumps(dict(base, session='z' * 12, task='t')))], 'live96')
        z = self.run_log([('t', 4, json.dumps(dict(base, session='s' * 12, task='t', interval=2)))], 'live96')
        dx, dy, dz = (self.dec(v, s)['t'] for v, s in ((x, S), (y, 'z' * 12), (z, S)))
        self.assertEqual(compare64.compare(dx, dy, [4], ('policy',))['full'], 0)
        r = compare64.compare(dx, dz, [4], ('policy',))
        self.assertEqual((r['possible'], r['full'], r['content']), (0, 1, 1))
        # a different absolute tick (task of another length) changes full, not content
        w = self.run_log([('t', 8, json.dumps(dict(base, session='s' * 12, task='t', tick=8, request_ns=5,
                                                     cut_ns=6, deadline_ns=7)))], 'live96')
        dw = self.dec(w)['t']
        r = compare64.compare(dw, dx, [8], ('policy',), {8: 4}.__getitem__)
        self.assertEqual((r['full'], r['content']), (1, 0))

    def test_from_end_alignment(self):
        units, al = compare64.from_end([1, 2, 3, 4, 5], [1, 2, 3])
        self.assertEqual(units, [3, 4, 5])
        self.assertEqual([al(u) for u in units], [1, 2, 3])

    def test_injected_dependence_is_seen(self):
        """A task whose answer at one window depends on the other task (as with the merged control) is counted."""
        ref = self.dec(self.run_log([('a', k, reply92('a', k, [0])) for k in (1, 2, 3)]))['a']
        got = self.dec(self.run_log([('a', 1, reply92('a', 1, [0])), ('a', 2, reply92('a', 2, [0, 4])),
                                                ('a', 3, reply92('a', 3, [0]))]))['a']
        r = compare64.compare(got, ref, [1, 2, 3], ('ordered', 'background'))
        self.assertEqual((r['denominator'], r['possible']), (6, 2))
        self.assertEqual([w[0] for w in r['where']], [2, 2])


if __name__ == '__main__':
    unittest.main()
