from itertools import product
from random import Random
import unittest

from score211c import ceiling, project


class FiniteLimit(unittest.TestCase):
    def test_compare_to_exhaustive_search(self):
        rng = Random(211)
        for _ in range(50):
            rows = [(0,rng.randrange(40,200),rng.randrange(40,200))]
            rows += [(rng.randrange(10),rng.randrange(8),rng.randrange(8)) for _ in range(7)]
            limits = [sum(x[i] for x in rows)//20 for i in (1,2)]
            best = 0
            for pick in product((False,True),repeat=len(rows)):
                values = [sum(r[i] for r,b in zip(rows,pick,strict=True) if b)
                          for i in range(3)]
                if values[1]<=limits[0] and values[2]<=limits[1]:
                    best = max(best,values[0])
            self.assertEqual(ceiling(rows)['maximum'],best)

    def test_group_order_not_used(self):
        first = (('POST',0,1,False,200),('GET',1,0,False,204))
        second = (('GET',1,2,False,200),)
        current = (('POST',0,1,False,None),)
        a = project(((first,second),current))
        b = project(((first[::-1],second),current))
        self.assertEqual(a[:3],b[:3])

    def test_older_event_preserved_only_in_full(self):
        def data(method):
            head = ((method,0,0,False,200),)
            tail = ((('GET',0,1,False,200),),)*6
            return project(((head,*tail),(('POST',0,0,False,None),)))
        a,b = data('GET'),data('POST')
        self.assertEqual(a[0],b[0])
        self.assertNotEqual(a[1],b[1])

    def test_separate_budgets(self):
        x = ceiling([(5,0,6),(4,5,0),(1,0,0),(0,95,94)])
        self.assertEqual(x['maximum'],5)
        self.assertEqual(x['one_optimal_cost'],(5,0))


if __name__=='__main__':
    unittest.main()
