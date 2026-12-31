import unittest
from itertools import product
from phase_dispatch_resume import OpenLanguage, OpenFallback, Resumed
from phase_dispatch_automaton import CoverObserver
from phase_dispatch_language import ALL, Learner
from phase_response_context import Counts, ResponseModel, symbol


class Tests(unittest.TestCase):
    def setUp(self):
        learn=Learner(collapse=True)
        for record in range(2):
            learn.add(record,((0,200),),0,1)
            learn.add(record,((1,200),(0,200)),0,3)
            learn.add(record,tuple((i%2,200) for i in range(32)),1,4)
        counts=Counts()
        for _ in range(512):
            for _ in range(24):
                counts.update([symbol(0,200)]*4,0,1)
            counts.update([symbol(1,401)]*4+[symbol(0,200)]*2,0,4)
        self.base=OpenLanguage(learn.freeze())
        self.fallback=OpenFallback(ResponseModel(counts.export()))
        self.resume=Resumed(self.base,self.fallback)

    def test_not_a_new_session(self):
        self.assertEqual(self.resume.predict(((0,200),),0,bound=True),ALL)
        self.assertEqual(self.resume.predict((),0,bound=True),ALL)
        self.assertEqual(self.resume.predict(((0,200),)*32,0,bound=False),ALL)

    def test_coverage_with_all_short_prefixes(self):
        letters=((0,200),(1,401),(1,200),(0,404))
        for n in range(4):
            for seq in product(letters,repeat=n):
                for tail in product(letters,repeat=2):
                    o=CoverObserver(self.base,self.fallback)
                    for i,(m,c) in enumerate(seq+tail):
                        o.take(i,m)
                        o.returned(i,c)
                    actual=o.take(n+2,0)[0]
                    for prior in (tail,((tail[0][0],None),tail[1])):
                        pred=self.resume.predict(prior,0,bound=True)
                        self.assertEqual(pred|actual,pred)

    def test_old_suffix_evidence(self):
        h=((0,200),)*2
        self.assertNotEqual(self.fallback.answers(h)[0],ALL)
        self.assertEqual(self.fallback.resumed(h)[0]&16,16)
        self.assertEqual(self.fallback.resumed(h)[0]&2,2)
        self.assertEqual(self.fallback.resumed(h*8),self.fallback.answers(h*8))

    def test_long_suffix_can_converge(self):
        h=tuple((i%2,200) for i in range(32))
        self.assertEqual(self.resume.predict(h,1,bound=True),16)
        for m in (0,1):
            self.assertTrue(self.base.advance(self.base.any_start,m,None)<=self.base.any_start)

    def test_coverage_of_every_length(self):
        observed=((0,200),)*8
        mask=self.resume.predict(observed,0,bound=True)
        self.assertNotEqual(mask,ALL)
        for n in range(80):
            added=tuple((i%2,409) for i in range(n))
            b=self.resume.predict(added+observed,0,bound=True)
            self.assertEqual(mask|b,mask)

    def test_malformed_does_not_match_cache(self):
        self.resume.predict(((0,200),),0,bound=True)
        for data in (((False,200),),((0,True),),((1,-1),),((0,200,0),),[(0,200)]):
            with self.assertRaises(ValueError):
                self.resume.predict(data,0,bound=True)
        with self.assertRaises(ValueError):
            self.resume.predict((),1,bound=1)
