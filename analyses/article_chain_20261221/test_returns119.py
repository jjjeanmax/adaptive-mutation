"""Fictitious intervals and cross-checks on local aggregate output only."""
from decimal import Decimal
import json
import unittest

import returns119 as s


def event(t, role='legit'):
    return dict(actor=role, time_s=t, status=200, latency_ms=3)


def pair(t1, t2, ts, qs):
    role, a, b, d, p = next(s.adjacent([event(t1),event(t2)]))
    return s.inspect(([s.exact(t) for t in ts], qs), a, b, d, p)


class Returns(unittest.TestCase):
    def test_strict_cut_and_terminal_query(self):
        for lag in s.LAGS:
            at = 300*s.MS
            self.assertEqual(s.strict_cut(at-lag*s.MS, lag), (at, at+s.STEP))
            self.assertEqual(s.strict_cut(at-lag*s.MS-1, lag), (at-1, at))
            self.assertEqual(s.strict_cut(s.STOP-lag*s.MS-1, lag), (s.STOP-1, s.STOP))
            self.assertEqual(s.strict_cut(s.STOP-lag*s.MS, lag), (s.STOP, None))
        self.assertEqual(s.strict_cut(0,0), (0, 200*s.MS))

    def test_each_successor_per_caller_and_no_round_trip(self):
        rows = [event(.2),event(.3),event(.21,'agent'),event(.31,'agent'),event(.4)]
        out = list(s.adjacent(rows))
        self.assertEqual([(a, b, c) for a,b,c,*_ in out], [
            ('legit',200*s.MS,300*s.MS),('legit',300*s.MS,400*s.MS),
            ('legit',400*s.MS,None),('agent',210*s.MS,310*s.MS),('agent',310*s.MS,None)])
        self.assertEqual(list(s.adjacent(rows[::-1])), out)

    def test_boundary_after_reentry_excluded(self):
        _, rel, d = pair(.11, .26, [0,.16,.19],[2,3,2])
        self.assertEqual(rel, 'reentry')
        self.assertEqual(d[0], ('crossed_before_second','reentry',False,False))

    def test_boundary_at_second_and_original_left_limit(self):
        q, rel, d = pair(.1,.2,[0,.1,.2],[0,2,3])
        self.assertEqual((q,rel), (2,'different'))
        self.assertEqual(d[0][1], 'different')
        q, rel, d = pair(.101,.199,[0,.1,.2],[0,2,3])
        self.assertEqual(d[0], ('at_transition','same_interval',True,True))

    def test_delayed_in_transit_or_waiting(self):
        _, rel, d = pair(.1,.18,[0,.22],[1,0])
        self.assertEqual(rel, 'same')
        self.assertEqual(d[0][0], 'ready')
        self.assertEqual(d[50][0], 'crossed_in_transit')
        _, _, d = pair(.1,.18,[0,.24],[1,0])
        self.assertEqual(d[50][0], 'crossed_waiting_grid')

    def test_tail_and_no_more_are_separate(self):
        rows = [event(23.99),event(24.0),event(23.7,'agent')]
        seq = list(s.adjacent(rows))
        self.assertEqual([x[-1] for x in seq], ['tail','none'])
        self.assertTrue(all(x[2] is None for x in seq))
        _,_,d = pair(23.88,23.96,[0],[2])
        self.assertEqual(d[0][0], 'at_horizon')
        self.assertEqual(d[50][0], 'outside')

    def test_wire_quantization_does_not_change_truth(self):
        _, rel, d = pair(.12, Decimal('0.1999999999'), [0,.2],[4,2])
        self.assertEqual(rel, 'same')
        self.assertEqual(d[0][0], 'crossed_in_transit')
        self.assertEqual(d[0][1], 'different')

    def test_ambiguous_line_and_missing_reference(self):
        with self.assertRaises(ValueError):
            list(s.adjacent([event(.1),event(.1)]))
        with self.assertRaises(ValueError):
            pair(.1,.2,[.11],[0])
        with self.assertRaises(ValueError):
            s.reference([dict(time_s=t,state=1,reason='same') for t in (0,1)])

    def test_same_or_later_packet(self):
        _, _, d = pair(.165,.173,[0],[3])
        self.assertTrue(d[0][3])
        _, _, d = pair(.1,.201,[0],[3])
        self.assertFalse(d[0][3])

    def test_saved_balances(self):
        saved = json.loads(s.OUTPUT.read_text(encoding='utf8'))
        for name, result in saved.items():
            n = result['coverage']
            self.assertEqual(n['raw'], n['tail']+n['until_stop'])
            self.assertEqual(n['streams'], s.source.ARCHIVES[name][2])
            for i, cell in enumerate(result['all']['phases']):
                roles = [result[k]['phases'][i] for k in s.ROLES]
                self.assertEqual(cell['n'], sum(z['n'] for z in roles))
                for lag in s.LAGS:
                    v = str(lag)
                    count = cell['lag'][v]['status'].get('ready',0)
                    self.assertEqual(count,sum(z['lag'][v]['status'].get('ready',0) for z in roles))
                    self.assertEqual(count,sum(cell['lag'][v]['ready_by_packet'].values()))
                    self.assertEqual(sum(cell['lag'][v]['cut'].values()),cell['gap_ns']['n'])


if __name__ == '__main__':
    unittest.main()
