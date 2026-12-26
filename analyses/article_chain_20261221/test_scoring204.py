"""Cross-check scoring against the frozen public controls without the private archive."""
import unittest
from unittest.mock import patch

import score204 as a
import score204b as b
import score204c as c


class Scoring204(unittest.TestCase):
    def test_forecast_digests_and_bindings(self):
        for suffix,expected,producer in [('',a.SEAL,a.p),('b',b.CAPTURE,b.trial),('c',c.SEAL,c.trial)]:
            file = 'sealed204'+suffix
            self.assertEqual(a.digest(a.HERE/(file+'.json')),expected)
            self.assertEqual(a.c.read(file)['pins'],producer.pins())

    def test_clock_is_not_a_positive_decision(self):
        result = a.local()
        self.assertEqual(result,a.c.read('score204')['local'])
        rows = result['counts']
        self.assertEqual([rows[k]['strict'] for k in ('1','4096')],[0,255])
        self.assertEqual(rows['all']['within'],512)
        self.assertEqual(rows['intact/failed']['ambiguous'],512)
        self.assertEqual(rows['intact/failed']['timely_correct'],0)
        self.assertEqual(rows['intact/agree']['timely_wrong'],95)

    def test_measured_keys(self):
        self.assertEqual(b.measured_keys(),list(b.limits.controls(True)))

    def test_context_corruption_does_not_pass_sum_check(self):
        original = a.c.read
        log = original('live204')
        log['records'][0][0][3][2] += 1
        with patch.object(a.c,'read',side_effect=lambda name: log if name=='live204' else original(name)):
            with self.assertRaises((ValueError, AssertionError, RuntimeError)):
                a.local()

    def test_confirmed_previous_only(self):
        x = b.trial.Completed(('a','b',1),'x','s','t',200,10)
        accept = b.trial.accepted
        self.assertEqual(accept(x,x,11,'pair',False),200)
        for field in [dict(arrived=11),dict(arrived=12),dict(request='y'),
                      dict(after='q'),dict(scope=('a','b',2)),dict(before='r')]:
            self.assertIsNone(accept(x,x._replace(**field),11,'pair',False))
        self.assertIsNone(accept(x,x,11,'checked',True))
        self.assertEqual(accept(x,x,11,'shared',True),401)

    def test_shared_error_and_single_error_are_different(self):
        rows = b.local(a.c.read('sealed204b')['local'])
        self.assertEqual(rows,a.c.read('score204b')['local'])
        for j,n in enumerate([0,192,64,0]):
            for name in ('shared','wrong'):
                self.assertEqual(rows[f'{name}/{j}/failed']['wrong'],n)
            self.assertEqual(rows[f'checked/{j}/failed']['wrong'],0)

    def test_full_archive_counts_and_limits(self):
        latest = a.c.read('score204c')
        self.assertEqual(latest['prefixes'],dict(trials=96,forecasts=24656))
        self.assertIsNone(latest['live_delivery'])
        self.assertIsNone(latest['external_incidents'])
        for label,table in latest['counts'].items():
            phases = [table[f'q{i}'] for i in range(6)]
            for key in ('n','excluded','correct','changed','extra','restored'):
                self.assertEqual(sum(r[key] for r in phases),table['all'][key],label)
            self.assertEqual(table['all']['n'],6088)
            self.assertEqual(table['gates'],[int(5*r['correct']>=4*r['n'] and
                20*r['excluded']<=r['n']) for r in phases])
        for mode,normal,issue in [('single',612,597),('bursts',620,608)]:
            cells = latest['counts']
            line = cells[mode+'/pair/failed']
            self.assertEqual(line['gates'],[1]*6)
            self.assertEqual(line['q1']['correct'],normal)
            self.assertEqual(line['first_q1']['n'],28)
            self.assertEqual(line['first_q1']['correct'],0)
            self.assertEqual(cells[mode+'/checked/failed']['q1']['correct'],issue)
            self.assertEqual(latest['channels'][mode+'/checked']['incorrect'],0)
            self.assertGreater(latest['channels'][mode+'/shared']['incorrect'],0)
