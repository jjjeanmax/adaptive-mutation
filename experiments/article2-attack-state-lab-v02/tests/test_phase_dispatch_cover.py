from itertools import product
import unittest

from phase_dispatch_automaton import CoverObserver, CoverLanguage, Fallback, Observer
from phase_response_context import ResponseModel, Counts, symbol
from phase_dispatch_language import Learner, ALL


def reply(cls, language, fallback, history, m=0):
    cursor=cls(language,fallback)
    for i,(method,status) in enumerate(history):
        cursor.take(i,method)
        cursor.returned(i,status)
    return cursor.take(len(history),m)


class CoverTests(unittest.TestCase):
    def setUp(self):
        learn=Learner(collapse=True)
        for i in range(2):
            learn.add(i,((0,200),(1,401)),0,3)
            learn.add(i,((0,200),),0,1)
            learn.add(i,((1,200),),0,5)
            learn.add(i,((1,401),(1,200)),0,5)
        self.lang=CoverLanguage(learn.freeze())
        data=Counts()
        for _ in range(512):
            data.update([symbol(0,200),symbol(1,401)],0,0)
        self.fallback=Fallback(ResponseModel(data.export()))

    def test_selective_fallback_counterexample(self):
        h=((0,200),(1,None))
        self.assertEqual(reply(Observer,self.lang,self.fallback,h)[2],1)
        self.assertEqual(reply(CoverObserver,self.lang,self.fallback,h)[0],9)

    def test_opening_and_reads(self):
        self.assertEqual(reply(CoverObserver,self.lang,self.fallback,((1,401),(1,200))),(32,41))
        self.assertEqual(reply(CoverObserver,self.lang,self.fallback,((0,200),)*2),(2,3))
        self.assertEqual(reply(CoverObserver,self.lang,self.fallback,((1,401),(1,None)))[1]&9,9)
        self.assertEqual(reply(CoverObserver,self.lang,self.fallback,((0,200),(0,None)))[1]&1,1)

    def test_oracle_inclusion_and_clean_equality(self):
        possible=(200,401,404,409)
        for h in product(((0,200),(0,None),(1,None),(1,401),(1,200)),repeat=3):
            for m in (0,1):
                cover=reply(CoverObserver,self.lang,self.fallback,h,m)
                for codes in product(*(possible if s is None else (s,) for _,s in h)):
                    x=tuple((a,c) for (a,_),c in zip(h,codes))
                    clean=reply(Observer,self.lang,self.fallback,x,m)[2:]
                    self.assertEqual(reply(CoverObserver,self.lang,self.fallback,x,m),clean)
                    self.assertEqual(tuple(a|b for a,b in zip(cover,clean)),cover)

    def test_invalid_is_terminal(self):
        o=CoverObserver(self.lang,self.fallback)
        o.take(0,0)
        with self.assertRaises(ValueError):
            o.returned(0,True)
        with self.assertRaises(ValueError):
            o.take(1,0)
