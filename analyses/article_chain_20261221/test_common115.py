"""Paired exposure, committed event traces and non-leaking reference calculation."""
from collections import Counter
from decimal import Decimal
from random import Random
import unittest
from common115 import change, intersection,s,read
from score115 import association,gate,RULES
from phase_linked_return import signal
from test_linked115 import records


class Timeline(unittest.TestCase):
    def test_change_during_earlier_hold(self):
        t=4*s.STEP
        rows=intersection(([0,t+30],[0,3]),[(t+70,0,3)],[(t,0,3)],t+100)
        self.assertEqual(rows[0],{'absent/absent':t,'absent/wrong':30})
        self.assertEqual(rows[3],{'absent/correct':40,'correct/correct':30})
        self.assertEqual(change(sum(rows,Counter()),'wrong'),30)

    def test_two_different_deadlines_and_reentry(self):
        t=4*s.STEP
        x=t+s.DUE
        rows=intersection(([0,t,x],[3,0,3]),[(t,0,3)],[(t+s.STEP,1,3)],x+s.STEP+1)
        self.assertEqual(rows[0],{'wrong/absent':s.STEP,'wrong/wrong':s.DUE-s.STEP})
        self.assertEqual(rows[3],{'absent/absent':t+1,'absent/correct':s.STEP})

    def test_no_decision_after_expiry(self):
        t=4*s.STEP
        rows=intersection(([0],[3]),[],[(t+s.DUE,0,6)],t+2*s.DUE)
        self.assertEqual(rows[3],{'absent/absent':t+2*s.DUE})

    def test_same_time_boundaries(self):
        t=4*s.STEP
        rows=intersection(([0,t],[1,2]),[(t,0,2)],[(t,0,6)],t+1)
        self.assertEqual(rows[2],{'correct/uncertain':1})

    def test_mutual_join_matches_different_formulation(self):
        rnd=Random(115)
        for i in range(500):
            h,c=records('GET' if i%2 else 'POST')
            h.extend((rnd.randrange(200000000),'GET',200,(10,1)) for _ in range(i%4))
            c.extend((rnd.randrange(200000000),3,200) for _ in range(i%3))
            rnd.shuffle(c)
            for blind in (True,False):
                a=association([(t,z,m,r) for t,m,z,r in h],[(t,t,l,z) for t,l,z in c],
                              100000000,blind)
                self.assertEqual(a,signal(h,c,200000000,linked=not blind))

    def test_registered_comparison(self):
        def row(n=40,w=2):
            a=[Counter() for _ in range(6)]
            a[3]['hit']=n
            a[2]['use_wrong']=w
            return dict(phase=a,totals=Counter(use_wrong=w),failed=[])
        origin=row()
        trial=row(41,1)
        self.assertTrue(gate('confirm',trial,origin,0)['passed'])
        self.assertFalse(gate('confirm',trial,origin,1)['passed'])
        self.assertFalse(gate('confirm',row(41),origin,0)['passed'])
        self.assertFalse(gate('separate',row(39,1),origin,0)['passed'])
        trial['phase'][0]['wrong']=1
        self.assertFalse(gate('confirm',trial,origin,0)['passed'])

    def test_equal_observation_horizon_and_all_schedules(self):
        for mode in ('single','bursts'):
            main=read(mode+'115_result')
            checked=read('verify115_result')[mode]
            elapsed=read('common115_result')[mode]
            joins=read('join115_result')[mode]
            for r in (checked,elapsed,joins):
                self.assertEqual(r['trace'],main['trace'])
            self.assertEqual(checked['ticks'],103032)
            self.assertEqual(set(main['results']),set(RULES))
            self.assertEqual(len(RULES),12)
            self.assertEqual(joins['counts']['advanced'],
                             main['comparisons']['confirm']['edits']['total'])
            for m,table in elapsed['comparison'].items():
                self.assertEqual(sum(table['streams_wrong'].values()),216)
                self.assertEqual(len(table['phases']),6)
                self.assertEqual(sum(Decimal(x) for x in table['total']['delta_ns'].values()),0)
                for phase in table['phases']:
                    self.assertEqual(sum(Decimal(x) for x in phase['delta_ns'].values()),0)


if __name__=='__main__':
    unittest.main()
