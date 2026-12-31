from unittest import TestCase
from collections import Counter
from random import Random
from phase_stage412 import (fit, decide, Task, Receipt, Band, Result, WAIT,
                            LIVE, DONE, UNKNOWN, ALL, STATES)


def reference(rows, fixed=False):
    vals={0}|{x for y,x in rows if type(x) is int}
    options=[]
    if {y for y,x in rows}!=set(STATES):
        return None
    for a in vals:
        for b in vals:
            if a>b or (fixed and a):
                continue
            n,e,h=Counter(),Counter(),Counter()
            for y,x in rows:
                pred=(DONE if x=='answer' else WAIT if x=='absent' or x<=a
                      else LIVE if x>b else UNKNOWN)
                n[y]+=1
                e[y]+=int(pred!=y and pred!=UNKNOWN)
                h[y]+=int(pred==y)
            if all(e[k]*20<=n[k] and h[k]*5>=4*n[k] for k in STATES):
                options.append((-sum(h.values()),b,a))
    if options:
        _,high,low=min(options)
        return Band(low,high)


class StageTest(TestCase):
    def setUp(self):
        self.t=Task('svc','session','v','s','clock','p')
        self.start=Receipt(self.t,10,10)
        self.end=Receipt(self.t,80,90)

    def test_strict_boundaries(self):
        def at(t):
            return decide(Band(5,20),self.t,t,self.start,self.end,
                          phases=8,verified_scope=True,complete_answers=True)
        for t,state in [(10,UNKNOWN),(15,WAIT),(16,UNKNOWN),(30,UNKNOWN),
                        (31,LIVE),(90,LIVE),(91,DONE)]:
            self.assertEqual(at(t),Result(state,8 if state==LIVE else ALL))

    def test_unknown(self):
        self.assertEqual(decide(Band(0,0),self.t,25,None,None,
                                verified_scope=True,complete_answers=True,complete_start=True).states,WAIT)
        self.assertEqual(decide(Band(0,0),self.t,25,None,None,verified_scope=True,complete_answers=True).states,UNKNOWN)
        for bad in (Band(-1,5),Band(5,4),Band(0,True),0,None):
            self.assertEqual(decide(bad,self.t,25,self.start,None,verified_scope=True,complete_answers=True).states,UNKNOWN)
        self.assertEqual(decide(Band(0,0),self.t,100,self.start,self.end).states,UNKNOWN)

    def test_missing_answer_channel(self):
        def read(at):
            return decide(Band(0,0),self.t,at,self.start,self.end,
                          verified_scope=True,complete_answers=False)
        self.assertEqual(read(60).states,UNKNOWN)
        self.assertEqual(read(91).states,DONE)

    def test_no_assumption_about_delivery(self):
        self.assertEqual(decide(Band(0,0),self.t,25,self.start,None,
                                verified_scope=True).states,UNKNOWN)

    def test_unmatched(self):
        other=self.start._replace(task=self.t._replace(operation='other'))
        self.assertEqual(decide(Band(0,0),self.t,25,other,None,verified_scope=True,complete_answers=True).states,UNKNOWN)
        self.assertEqual(decide(Band(0,0),self.t,100,self.end,self.start,verified_scope=True,complete_answers=True).states,UNKNOWN)

    def test_missing_and_impossible(self):
        self.assertIsNone(fit([]))
        self.assertIsNone(fit([(y,7) for y in STATES]))
        with self.assertRaises(ValueError):
            fit([(LIVE,False)])

    def test_search_against_all_pairs(self):
        rng=Random(412)
        base=[(WAIT,'absent'),(LIVE,7),(DONE,'answer')]
        found=0
        for _ in range(250):
            rows=base*rng.randrange(10,61)
            rows.extend((rng.choice(STATES),rng.choice(['absent','answer',1,2,4,7]))
                        for _ in range(rng.randrange(2,20)))
            self.assertEqual(fit(rows),reference(rows))
            self.assertEqual(fit(rows,abstain_after_notice=True),reference(rows,True))
            found+=fit(rows) is not None
        self.assertTrue(0<found<250)
