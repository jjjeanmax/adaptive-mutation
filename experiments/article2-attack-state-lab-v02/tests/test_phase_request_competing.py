from unittest import TestCase
from phase_request_competing import (
    CompetingPhase, ABSTAIN, EMPTY, TREES, canonical, inputs, ALL, SCALE, WIDTH)
from phase_request_handler_history import signature, UNKNOWN, COUNT, CATALOG, OPEN


def leaf(index):
    return [-1]+[SCALE*int(i==index) for i in range(6)]


def record(kind=CATALOG, count=0):
    return signature(((0,1,COUNT+OPEN),)*count, 'GET', 1, kind)


class CompetingPhaseTest(TestCase):
    def setUp(self):
        self.x, self.y = record(),record(count=1)
        self.a = CompetingPhase([[[1,0,1,2],leaf(0),leaf(4)]]*TREES,False)
        self.b = CompetingPhase([[[1,-4,1,2],leaf(3),leaf(5)]]*TREES,True)

    def test_symmetric(self):
        for model in (self.a,self.b):
            for x in (self.x,None):
                self.assertEqual(model.evidence([(x,self.y)],CATALOG),
                                 model.evidence([(self.y,x)],CATALOG))

    def test_deduplicate(self):
        self.assertEqual(len(canonical([(self.x,self.y),(self.y,self.x)])),1)
        self.assertEqual(len(canonical([(None,self.y),(self.y,None)])),1)

    def test_pending(self):
        pair = canonical([(self.y,None)])[0]
        self.assertEqual(inputs(pair,True),(EMPTY+self.y,))
        self.assertEqual(inputs(pair,False),(self.y,))
        self.assertEqual(self.b.estimate([(self.x,None)],CATALOG),8)
        self.assertEqual(self.a.estimate([(self.y,None)],CATALOG),16)

    def test_competing(self):
        self.assertEqual(self.b.estimate([(self.x,self.y)],CATALOG),32)
        self.assertEqual(self.a.evidence([(self.x,self.y)],CATALOG),ABSTAIN)

    def test_union(self):
        histories = [(self.x,self.y),(self.y,None)]
        self.assertEqual(self.b.evidence(histories,CATALOG),(40,SCALE))
        self.assertEqual(self.b.estimate(histories,CATALOG),40)

    def test_all_pending(self):
        for options in ([],[(None,None)],[(self.x,None),(None,None)]):
            self.assertEqual(self.b.evidence(options,CATALOG),ABSTAIN)

    def test_unknown(self):
        v = record(UNKNOWN,1)
        self.assertEqual(self.b.evidence([(record(UNKNOWN),v)],UNKNOWN),ABSTAIN)
        self.assertEqual(self.b.estimate([(v,None)],UNKNOWN),8)

    def test_mismatch(self):
        for kind in (OPEN,-1,True,COUNT):
            with self.assertRaises(ValueError):
                self.b.estimate([(self.x,None)],kind)

    def test_wrong_input(self):
        for pair in ((EMPTY,None),((1,),None),(self.x,),((0.,)*WIDTH,None)):
            with self.assertRaises(ValueError):
                self.b.estimate([pair],CATALOG)

    def test_threshold(self):
        for n in (19,20):
            model = CompetingPhase([[leaf(1)]]*n+[[leaf(2)]]*(TREES-n),True)
            self.assertEqual(model.estimate([(self.x,None)],CATALOG),2 if n==20 else ALL)
            self.assertEqual(model.estimate([(self.x,None)],CATALOG,50),2)

    def test_tree_checks(self):
        for tables in ([],[[leaf(0)]]*(TREES-1),[[[2*WIDTH,0,1,2],leaf(0),leaf(1)]]*TREES):
            with self.assertRaises(ValueError):
                CompetingPhase(tables,True)

    def test_independent_models(self):
        options = [(self.x,None)]
        for i in range(6):
            model = CompetingPhase([[leaf(i)]]*TREES,True)
            self.assertEqual(model.estimate(options,CATALOG),1<<i)
            self.assertEqual(self.b.estimate(options,CATALOG),8)
