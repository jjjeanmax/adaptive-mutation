from dataclasses import replace
from decimal import Decimal
from itertools import permutations,combinations,combinations_with_replacement
import unittest
import time123 as t


def make(index,age,side='previous',profile='nominal',lag=25,status='no_reply',window='zero_50'):
    return t.View((str(index),1),(profile,'static',1,lag),Decimal(age),side,status,window,True,'neither')


class Pairing(unittest.TestCase):
    def test_equal_limit_and_tie(self):
        old=make(5,1)
        first=make(1,2,'correct')
        second=make(2,2,'correct')
        self.assertEqual(t.paired([second,old,first],1),[(old,first)])
        self.assertEqual(t.paired([old,second,first],0),[])

    def test_cut_bound_exact(self):
        v=make(1,'0.00000000001')
        w=make(2,'1000000.00000000002','correct')
        self.assertEqual(t.paired([v,w],1000000),[])

    def test_exhaustive_optimum(self):
        # Independent oracle enumerates crossing and uncrossed assignments.
        for aa in combinations_with_replacement(range(4),3):
            for bb in combinations_with_replacement(range(4),2):
                for cap in (0,1,3):
                    a=[make(i,v) for i,v in enumerate(aa)]
                    b=[make(5+i,v,'correct') for i,v in enumerate(bb)]
                    pairs=t.optimal(a,b,cap)
                    candidates=[(0,0)]
                    for n in (1,2):
                        for left in combinations(aa,n):
                            for right in permutations(bb,n):
                                d=[abs(x-y) for x,y in zip(left,right)]
                                if max(d)<=cap:
                                    candidates.append((n,-sum(d)))
                    self.assertEqual((len(pairs),-sum(abs(x.age-y.age) for x,y in pairs)),
                                     max(candidates))

    def test_deduplicate_before_pairing(self):
        old=make(1,27)
        later=replace(old,stratum=('nominal','static',1,75))
        new=make(2,27,'correct',lag=75)
        pool=t.retained([old,later,new])
        self.assertEqual(pool,[old,new])
        self.assertEqual(t.paired(pool,1),[])
        with self.assertRaises(ValueError):
            t.retained([later,old])

    def test_no_crossing_strata_or_reuse(self):
        old=make(1,1)
        new=make(2,1,'correct')
        for s in [('slow','static',1,25),('nominal','mutated',1,25),('nominal','static',4,25),
                  ('nominal','static',1,75)]:
            self.assertEqual(t.paired([old,replace(new,stratum=s)],5),[])
        with self.assertRaises(ValueError):
            t.paired([old,new,old],10)

    def test_status_not_used_in_matching(self):
        old=make(1,1)
        x=make(2,1,'correct')
        y=make(3,1,'correct',status='in_snapshot',window='both_50')
        pairs=t.paired([old,y,x],5)
        self.assertEqual(pairs,[(old,x)])
        changed=t.paired([old,replace(x,status='in_snapshot',window='both_50'),y],5)
        self.assertEqual([v.key for v in pairs[0]],[v.key for v in changed[0]])
        counts=t.summarize([old,x,y],pairs,5)
        self.assertEqual(counts['correct']['unpaired'],1)
        self.assertEqual(counts['no_reply']['both'],1)

    def test_window_permutation_cutoff_and_loss(self):
        start=dict(tail=[[50000000,200]])
        stale=dict(tail=[[49999999,200]])
        for part,expected in [(None,'incomplete_50'),(start,'both_50'),(stale,'one_50'),
                              (dict(tail=[]),'one_50')]:
            for order in ([part,start],[start,part]):
                self.assertEqual(t.window(dict(parts=order,until=100000000)),expected)

    def test_audit_and_empty(self):
        with self.assertRaises(ValueError):
            t.audit([make(0,1)],dict(correct={},previous={}))
        out=t.describe([],dict(correct={},previous={}))
        self.assertEqual(out['by_microseconds']['1000']['n'],0)
