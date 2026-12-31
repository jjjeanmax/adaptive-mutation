from itertools import product
from random import Random
import unittest

from phase_dispatch_automaton import Language, Fallback, Observer
from phase_response_context import ResponseModel, Counts, symbol
from phase_dispatch_language import Learner, extend, ALL


def model():
    data=Counts()
    for _ in range(500):
        data.update([symbol(0,200)]*4,0,1)
        data.update([symbol(0,401)]*4,0,2)
        data.update([symbol(1,404)]*8,1,3)
    return ResponseModel(data.export())


class Tests(unittest.TestCase):
    def setUp(self):
        learn=Learner(collapse=True)
        self.long=tuple((j%2,200) for j in range(32))
        for i in range(2):
            for h,q in (((),0),(((0,200),),2), (self.long,3)):
                learn.add(i,h,0,q)
            learn.add(i,((0,401),),0,1)
        self.table=learn.freeze()
        self.a=Language(self.table)

    def test_exact_short(self):
        for seq in product(((0,200),(0,None),(0,401),(1,None)),repeat=5):
            states=self.a.begin
            prefixes={()}
            for m,s in seq:
                states=self.a.advance(states,m,s)
                prefixes={extend(p,m,c,True) for p in prefixes
                          for c in ((200,401,404) if s is None else (s,))}
            for m in (0,1):
                expected=0
                for p in prefixes:
                    expected |= self.table.answers(p)[m]
                self.assertEqual(self.a.project(states)[m],expected)

    def test_anchor_must_not_restart(self):
        s=self.a.advance(self.a.begin,1,200)
        s=self.a.advance(s,0,200)
        self.assertEqual(self.a.project(s),(ALL,ALL))

    def test_long_suffix_can_recover(self):
        states=self.a.advance(self.a.begin,0,None)
        for m,v in self.long*2:
            states=self.a.advance(states,m,v)
        self.assertEqual(self.a.project(states),(8,ALL))
        states=self.a.advance(states,1,200)
        self.assertEqual(self.a.project(states),(8,ALL))

    def test_suffix_reference_with_short_support(self):
        for n in (0,1):
            table=Counts()
            for _ in range(500):
                table.update([4]*n,0,1)
            fallback=Fallback(ResponseModel(table.export()))
            self.assertEqual(fallback.answers(((0,200),))[0],ALL)
            self.assertEqual(fallback.answers(((0,200),)*2)[0],2)

    def test_direct_and_merged(self):
        base=model()
        fallback=Fallback(base)
        rng=Random(385)
        for _ in range(120):
            n=rng.randrange(1,41)
            trail=[(rng.randrange(2),rng.choice((200,401,404))) for i in range(n)]
            for i in rng.sample(range(n), min(3,n)):
                trail[i]=(trail[i][0],None)
            result=fallback.answers(tuple(trail))
            for method in (0,1):
                union=0
                for codes in product(*[(200,401,404,409) if s is None else (s,) for m,s in trail]):
                    history=[symbol(m,c) for (m,_),c in zip(trail,codes)]
                    q,_=base.predict(history[-16:],method)
                    union |= ALL if q==6 else 1<<q
                self.assertEqual(result[method],union)

    def test_abort(self):
        o=Observer(self.a,Fallback(model()))
        o.take(0,0)
        with self.assertRaises(ValueError):
            o.returned(0,True)
        with self.assertRaises(ValueError):
            o.returned(0,200)
