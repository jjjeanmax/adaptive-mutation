from fractions import Fraction
import unittest

from phase_request_adjacent import (History, Intake, Adjacent, calibrate, reconcile,
                                    ALL, WINDOW_NS)


class AdjacentTests(unittest.TestCase):
    def setUp(self):
        self.x = Intake('alpha','one','a','read')
        self.y = Intake('alpha','two','a','write')
        self.h = History()

    def test_equal_times(self):
        self.h.begin(1,[self.x])
        at_once = self.h.begin(2,[self.x,self.y])
        self.assertEqual(at_once,(('read','read',True,True,1),('write','read',False,False,1)))
        self.assertEqual(self.h.begin(3,[self.y])[0][-1],0)
        self.assertRaises(ValueError,self.h.begin,3,[self.x])

    def test_gaps_and_missing_session(self):
        self.h.begin(0,[self.x])
        self.assertEqual(self.h.begin(WINDOW_NS,[self.x])[0][-1],1)
        self.assertEqual(self.h.begin(2*WINDOW_NS+1,[self.x])[0][-1],0)
        self.assertEqual(self.h.begin(2*WINDOW_NS+2,[self.x],reset=True)[0][-1],0)
        for t in (3,4):
            self.assertEqual(self.h.begin(t*WINDOW_NS,[self.x._replace(session=None)])[0][-1],0)

    def test_hide_and_cap(self):
        self.h.begin(0,[self.x._replace(resource=None)])
        self.assertIsNone(self.h.begin(1,[self.x])[0][3])
        for i in range(2,10):
            self.assertEqual(self.h.begin(i,[self.x])[0][-1],min(i,6))
        self.assertEqual(self.h.begin(10,[self.x._replace(session='beta')])[0][-1],0)

    def test_classwise_evidence(self):
        table = Adjacent([('known',0)]*6+[('other',j) for j in range(1,6)])
        self.assertEqual(table.error('known',0),Fraction(5,12))
        self.assertEqual(table.error('known',1),Fraction(11,12))
        self.assertEqual(table.error('missing',0),Fraction(5,6))
        def fit(n):
            return calibrate(table,((i,'other',j) for i in range(n) for j in range(1,6)))
        self.assertEqual(table.predict(fit(18),'known'),ALL)
        self.assertEqual(table.predict(fit(19),'known'),1)
        self.assertEqual(table.predict(fit(19),'missing'),ALL)

    def test_conflict(self):
        self.assertEqual(reconcile(3,6),2)
        self.assertEqual(reconcile(1,2),ALL)
        self.assertEqual(reconcile(1,64),ALL)
        self.assertEqual(reconcile(True,1),ALL)
        self.assertRaises(ValueError,Adjacent,[('x',7)])
