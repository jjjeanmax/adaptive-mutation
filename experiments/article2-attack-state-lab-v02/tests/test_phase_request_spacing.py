"""Boundary and causality tests for the passive registered-gap rule."""
from random import Random
import unittest

from phase_request_spacing import stable, Observer, Forecast, UNKNOWN
from phase_request_corroboration import Observer as Parent, Trace, support
from phase_request_series import Link
from phase_request_recovery import Missing
from test_phase_request_continuity import tables
from test_phase_request_recurrence import item


LIMITS = (1000,)*5


def supported():
    obs = Observer(*tables(),LIMITS)
    obs.traces['a'] = frozenset([Trace('GET',10,30,8,3)])
    obs.windows171['a'] = support(obs.traces['a'],LIMITS,0)
    obs.times['a'] = (10,20,30)
    return obs


class Spacing(unittest.TestCase):
    def test_strict_spacing(self):
        for t in ((),(10,),(10,20),(10,10,20),(10,20,20),(20,10,30)):
            self.assertFalse(stable(t,35,0))
        for tick in range(25,60):
            self.assertEqual(stable((10,20,30),tick,0),35<tick<50)
            self.assertEqual(stable((10,20,30),tick,2),38<tick<44)
        self.assertTrue(stable((0,100,200),300,32))
        self.assertFalse(stable((0,100,200),300,34))

    def test_every_gap_matters(self):
        for sample in ((0,20,30),(0,10,30),(0,10,20)):
            self.assertFalse(stable(sample,40,0))
        for shift in (0,10**18):
            self.assertTrue(stable(tuple(shift+n for n in (1,12,23)),35+shift,0))

    def test_visible_baseline_never_sharpened(self):
        rng = Random(173)
        for prepared in (False,True):
            a,b = (k(*tables(),LIMITS,prepared=prepared) for k in (Observer,Parent))
            for j in range(1,111):
                key = 'x'+str(j//5)
                after = 'x'+str((j+1)//5)
                v = item(j,rng.randrange(2),rng.randrange(4),rng.choice(('GET','POST')),key)
                missing = j%6==0
                calls = (Missing(str(j),key) if missing else v,)
                x,y = (o.begin(j*20,calls,complete=True)[0] for o in (a,b))
                self.assertEqual(x.base,y.base)
                self.assertEqual(x.missing_only,y.chosen if missing else y.base)
                self.assertIn(x.chosen,(x.base,x.missing_only))
                for o in (a,b):
                    self.assertTrue(o.finish((Link(str(j),after),)))
                self.assertEqual(a.traces,b.traces)
                self.assertEqual(a.times,{after:tuple(t*20 for t in range(max(1,j-2),j+1))})

    def test_reject_drift_no_feedback(self):
        for tick,answer in ((40,8),(50,63)):
            o = supported()
            self.assertEqual(o.begin(tick,(Missing('b','a'),),complete=True),
                             (Forecast(63,8,answer),))
            self.assertTrue(o.finish((Link('b','k'),)))
            self.assertEqual(o.times,{'k':(20,30,tick)})
            self.assertEqual(o.begin(tick+10,(Missing('c','k'),),complete=True),(UNKNOWN,))

    def test_same_group_no_future_knowledge(self):
        for reverse in (False,True):
            o = supported()
            o.times['d']=(5,15,20)
            data = (Missing('1','a'),Missing('2','k'),Missing('3','d'),Missing('4','a'))
            links = (Link('1','k'),Link('2','m'),Link('3','d'),Link('4','a'))
            step = -1 if reverse else 1
            observed = o.begin(40,data[::step],complete=True)[::step]
            self.assertEqual(observed,(Forecast(63,8,8),UNKNOWN,UNKNOWN,Forecast(63,8,8)))
            self.assertTrue(o.finish(links[::-step]))
            self.assertEqual(o.times,{'m':(40,40,40),'d':(15,20,40)})

    def test_failure_is_sticky(self):
        o = supported()
        self.assertEqual(o.begin(40,(Missing('t','a'),),complete=False),(UNKNOWN,))
        self.assertFalse(o.valid or o.times)
        o = supported()
        o.begin(40,(Missing('x','a'),),complete=True)
        self.assertFalse(o.finish((Link('wrong','a'),)))
        self.assertFalse(o.times or o.traces)
        self.assertEqual(o.begin(50,(Missing('t','a'),),complete=True),(UNKNOWN,))
        with self.assertRaises(ValueError):
            Observer(*tables(),LIMITS,uncertainty_ns=-1)


if __name__ == '__main__':
    unittest.main()
