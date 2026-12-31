from itertools import product
import unittest

from phase_dispatch_counted import Counted, CountedFallback, CountedLanguage
from phase_dispatch_automaton import CoverObserver
from phase_dispatch_language import Learner, ALL
from phase_response_context import Counts, ResponseModel


class CountTests(unittest.TestCase):
    def setUp(self):
        learn=Learner(collapse=True)
        for k in range(2):
            learn.add(k,((0,200),),0,1)
            learn.add(k,((1,200),(0,200)),0,3)
            learn.add(k,((1,200),(0,200),(1,401)),0,4)
        counts=Counts()
        for _ in range(512):
            counts.update([4,4],0,0)
        self.a=CountedLanguage(learn.freeze())
        self.b=CountedFallback(ResponseModel(counts.export()))
        self.c=Counted(self.a,self.b)

    def test_extreme_count_and_binding(self):
        self.assertEqual(self.c.compare(((0,200),),0,1,bound=True),(2,2))
        self.assertEqual(self.c.compare(((0,200),),0,1,bound=False),(ALL,ALL))
        self.assertEqual(self.c.compare(((0,200),),0,0,bound=True),(ALL,ALL))
        self.assertEqual(self.c.compare(((0,200),),0,None,bound=True),(ALL,ALL))
        self.assertEqual(self.c.compare(((0,200),),0,10**40,bound=True),
                         self.c.compare(((0,200),),0,100,bound=True))
        for v in (-1,True,'3',3.0):
            with self.assertRaises(ValueError):
                self.c.compare((),1,v,bound=True)

    def test_every_prefix(self):
        letters=((0,200),(0,401),(0,409),(0,404),(1,200),(1,401),(1,409),(1,404))
        for n in range(3):
            for h in product(letters,repeat=n):
                for tail in ((),((0,200),),((0,None),),((1,401),(0,200))):
                    obs=CoverObserver(self.a,self.b)
                    for i,(m,status) in enumerate(h+tail):
                        obs.take(i,m)
                        obs.returned(i,status)
                    mask=obs.take(n+len(tail),0)[0]
                    simple,full=self.c.compare(tail,0,n+len(tail),bound=True)
                    self.assertEqual(full|simple,simple)
                    self.assertEqual(mask|full,full)
                    if n==0:
                        self.assertEqual(full,mask)

    def test_count_adds_information(self):
        h=((0,200),(1,401))
        a,b=self.c.compare(h,0,3,bound=True)
        self.assertEqual(b&16,16)
        self.assertNotEqual(b,ALL)
        self.assertEqual(self.c.compare(((0,200),),0,2,bound=True),(ALL,11))
