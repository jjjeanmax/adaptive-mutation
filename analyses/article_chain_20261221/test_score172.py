"""Falsification tests for the fixed-clock comparison."""
from collections import Counter
import unittest

import audit172 as audit
import control172 as control
import score172 as scorer
from capture172 import NAMES, MODES, digest, read, HERE, PIN, masks, forecasts


def raw(start, returned, use):
    return [start,None,None,None,None,returned,returned,use,use,use,0,0]


class Time(unittest.TestCase):
    def test_strict_separation(self):
        x = [0,100,200,200,300,300,300,400,400,500,4,1]
        y = raw(0,200,300)
        bins = Counter()
        self.assertTrue(scorer.room(x,y,2,4,bins))
        self.assertEqual(audit.step(x,y,2,4),'met')
        for use, reason in ((100,'entry'),(200,'resolution')):
            z = raw(0,100,use)
            self.assertFalse(scorer.room(x,z,2,4,bins))
            self.assertEqual(audit.step(x,z,2,4),reason)
        self.assertEqual(bins,Counter(entry_after_limit=1,one_tick_or_less=2,
                         room=1,room_correct=1,room_delivered_correct=1))
        x[2] = 100
        self.assertEqual(audit.step(x,y,2,4),'tie')
        x[2] = 300
        self.assertEqual(audit.step(x,y,2,4),'late')
        x[10:] = [63,0]
        self.assertEqual(audit.step(x,y,2,4),'absent')
        self.assertEqual(audit.step(x,y,2,63),'label')
        x[1] = 99
        with self.assertRaises(ValueError):
            scorer.room(x,y,2,4,bins)

    def test_opportunity_is_not_a_hit(self):
        x = raw(0,300,400)
        for t, possible in ((0,False),(100,False),(200,True)):
            y = raw(0,0,t)
            self.assertEqual(control.opportunity(x,y),(possible,t==0))
        self.assertEqual(control.opportunity(raw(0,100,500),raw(0,700,700)),(False,False))
        x[1] = 0
        with self.assertRaises(ValueError):
            control.opportunity(x,raw(0,200,200))

    def test_both_sides(self):
        order = ('label','entry','resolution','absent','tie','late','met')
        for i,k in enumerate(order):
            for j,u in enumerate(order):
                self.assertEqual(audit.stages(k,u),order[min(i,j)])

    def test_parity_and_approvals(self):
        self.assertEqual(MODES,(0,2,2,2,3))
        self.assertEqual(read('parity172')['comparison'],PIN)
        doc = forecasts()
        expected = masks(doc['entries']['r08b/4'][1]['bursts'][1:])
        scorer.check_parity(expected)
        self.assertNotEqual(expected[2],expected[3])
        with self.assertRaises(ValueError):
            scorer.check_parity((*expected[:2],expected[3],*expected[3:]))
        self.assertEqual(sum(r['positions'] for r in read('parity172')['sizes'].values()),597387)
        self.assertEqual(digest(HERE/'times172.json'),scorer.TIME)

    def test_totals_and_clock_dependence(self):
        d, a, b = [read(k) for k in ('score172','audit172','control172')]
        self.assertEqual(d['n'],182640)
        self.assertIsNone(d['corporate_validation'])
        self.assertEqual(a['clocks'],b['clocks'])
        self.assertEqual(a['source'],digest(HERE/'score172.json'))
        for label in ('clean','single','bursts'):
            for length in (256,1):
                tag = f'{label}/{length}/'
                ctrl = b['bound'][tag+'all']
                self.assertLessEqual(ctrl['both_possible'],min(ctrl['first_possible'],ctrl['second_possible']))
                for k in ('first','second'):
                    self.assertLessEqual(ctrl[k+'_possible']+ctrl[k+'_begin_late'],6088)
                for name in NAMES[1:4]:
                    key = tag+name
                    score = d['scores'][key+'/all']
                    events = Counter()
                    for i in range(3):
                        events.update(a['positions'][key+f'/{i}'])
                    self.assertEqual(sum(events.values()),6088)
                    self.assertEqual(events['met'],score['primary'])
                    self.assertEqual(events['entry']+events['resolution']+score['room_correct'],score['issue_right'])
                    pairs = a['pairs'][key+'/all']
                    self.assertEqual(sum(pairs.values()),328)
                    self.assertEqual(b['pairs'][key]['first'],pairs['met'])
                    self.assertEqual(b['pairs'][key]['both'],d['pairs'][key+'/all']['both'])
                for q in range(6):
                    old,new = [d['scores'][tag+m+f'/q{q}'] for m in NAMES[1:3]]
                    for v in ('n','issue_right','issue_excluded'):
                        self.assertEqual(old[v],new[v])
        main = d['gains']['single/256/compiled']
        self.assertTrue(main['faster'])
        self.assertFalse(main['improved'])
        self.assertEqual(main['pairs'],-7)
        self.assertEqual(main['by_phase'],[95,-1,20,5,-5,0])
        self.assertFalse(any(d['criteria'].values()))


if __name__=='__main__':
    unittest.main()
