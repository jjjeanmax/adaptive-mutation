from unittest import TestCase
from phase_case_repeat450 import Repetition, extend

A = ("7",4,frozenset({(1,8)}))
B = ("8",4,A[2])
C = ("7",4,frozenset({(0,8)}))
D = ("7",4,C[2] | A[2])


class Repeat(TestCase):
    def test_strictly_prior(self):
        r = Repetition()
        self.assertEqual(r.before(9,(A,A,B)),((0,0),)*3)
        with self.assertRaises(ValueError):
            r.before(9,(C,))
        self.assertEqual(r.before(10,(B,C,D)),((2,2),(0,0),(1,1)))

    def test_coupling(self):
        r = Repetition()
        r.before(22,(A,("8",3,A[2])))
        self.assertEqual(r.before(24,(B,)),((2,0),))
        self.assertEqual(r.before(25,(B,)),((2,2),))

    def test_loss_and_lag(self):
        r = Repetition(omit_period=2,lag=2)
        r.before(1,(A,))
        self.assertEqual(r.before(5,(B,)),((0,0),))
        self.assertEqual(r.before(7,(B,)),((0,0),))
        self.assertEqual(r.before(8,(A,)),((2,0),))

    def test_no_assignment(self):
        r = Repetition()
        self.assertEqual(r.before(12,(("7",None,A[2]),("8",4,frozenset()))),((),()))
        self.assertEqual(r.before(16,(A,)),((0,0),))
        self.assertEqual(extend((1,2,3),(2,2)),(1,2,3))
        self.assertEqual(extend((1,2,3,4,5),(2,2)),(1,2,3,4,5,2,2))
