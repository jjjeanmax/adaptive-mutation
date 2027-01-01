from unittest import TestCase
from phase_case_frontier457 import Frontier, HOUR, DAY, prior_index, target


class TestFrontier(TestCase):
    def test_strict_window(self):
        for lag in (0,1,HOUR,HOUR+1):
            self.assertEqual(target(10,[10+lag]),int(1<=lag<=HOUR))
            self.assertEqual(prior_index([10],10+lag),0 if 1<=lag<=HOUR else None)
        self.assertEqual(target(10,[8,10,10,11]),1)
        self.assertEqual(prior_index([10,12,25],12),0)
        self.assertEqual(prior_index([10,12,25],DAY,None),2)
        self.assertIsNone(prior_index([],10))

    def test_same_second_and_order(self):
        a,b = Frontier(),Frontier()
        rows = [(0,'A','D'),(0,'C','B'),(7,'C','Y')]
        self.assertEqual(a.publish(8,rows),b.publish(8,rows[::-1]))
        self.assertEqual(a.publish(9,rows)[0][-1],1)
        self.assertEqual(b.publish(9,[rows[0]])[0][-1],2)
        with self.assertRaises(ValueError):
            a.publish(9,rows)

    def test_independent_and_empty(self):
        m = Frontier()
        z = [(1,'X','Y')]
        first = m.publish(10,z)[1]
        self.assertEqual(m.publish(11,[]),{})
        self.assertEqual(m.publish(12,[(9,'X','Y')])[9],first)
        self.assertEqual(Frontier().publish(9,z)[1],first)
        self.assertEqual(m.publish(10+HOUR,z)[1][0],(2,1,1))
        self.assertEqual(m.publish(11+2*HOUR,z)[1][0],(3,0,1))
        self.assertEqual(m.publish(12+2*HOUR+DAY,z)[1][0],(4,0,1))

    def test_broken_rows(self):
        for bad in ((None,'X','D'),(0,None,'D'),(0,'X',''),(False,'A','C')):
            with self.assertRaises(ValueError):
                Frontier().publish(1,[bad])
