"""Арифметические контрольные задачи для независимой проверки 248."""
from itertools import permutations, product
import unittest

from reference248 import infer_used, recover

ONE = (1, 1, 1, 1, 1)
TWO = (2, 2, 2, 2, 2)


class Reference(unittest.TestCase):
    def test_rank_one(self):
        for k in range(1, 17):
            self.assertEqual(recover([list(ONE), TWO], [k]*5), (0, 0))

    def test_rank_two_after_redundant_prior(self):
        for i in range(5):
            row = list(TWO)
            row[i] = 3
            # x_i = новая сумма − вторая сумма.
            self.assertEqual(recover((ONE, TWO), row), (0, 1 << i))
            self.assertEqual(recover((row, ONE), TWO), (1 << i, 1 << i))

    def test_may_need_division(self):
        for i, j in permutations(range(5), 2):
            a = [4]*5
            b = [13]*5
            a[i] = 16
            b[j] = 1
            self.assertEqual(recover([ONE,a], b), (1 << i,(1 << i) | (1 << j)))

    def test_sum_not_individuals(self):
        # Известны сумма первой пары, сумма второй и последняя позиция.
        a = (2,2,1,1,1)
        b = (1,1,2,2,1)
        self.assertEqual(recover((ONE, a), b), (0,16))
        # Новое наблюдение не помогает, если это сумма прежних.
        self.assertEqual(recover((ONE, a), (3,3,2,2,2)), (0,0))

    def test_no_individual_even_at_full_rank(self):
        # Для пяти разных t любая тройка столбцов (1,t,t²+1)
        # независима. Значения уменьшаем заменой t²+1 на (t−3)²+1.
        for r in permutations(range(1,6)):
            self.assertEqual(recover((ONE,r), tuple((t-3)**2+1 for t in r)),(0,0))

    def test_independent_partition_check(self):
        # Для двух разбиений на категории возможны четыре типа столбцов
        # (1,1+a,1+b). Любые три типа независимы. При наличии всех четырёх
        # сумма противоположных углов равна сумме двух других. В остальных
        # случаях различимы ровно те категории, где остался один объект.
        for p in product((1,2),repeat=5):
            for q in product((1,2),repeat=5):
                categories=list(zip(p,q))
                before=sum(1 << i for i,v in enumerate(p) if p.count(v)==1)
                after=0 if len(set(categories))==4 else sum(
                    1 << i for i,v in enumerate(categories) if categories.count(v)==1)
                self.assertEqual(recover((ONE,p),q),(before,after))

    def test_mutation_after_normalization(self):
        row=list(ONE)
        prior=[row,ONE]
        self.assertEqual(recover(prior,TWO),(0,0))
        row[-1]=16
        self.assertEqual(recover(prior,TWO),(16,16))

    def test_reject_invalid_coefficients(self):
        for bad in (True, False, 0, -1, 17, 1.0, '1', None):
            row = [1,1,bad,1,1]
            for a,b,c in ((row,ONE,ONE),(ONE,row,ONE),(ONE,ONE,row)):
                with self.assertRaises(ValueError):
                    recover((a,b),c)

    def test_reject_shapes(self):
        for bad in (None, 0, ONE, [ONE], (ONE,ONE,ONE), iter([ONE,ONE])):
            with self.assertRaises(ValueError):
                recover(bad,ONE)
        for bad in (None, '11111', ONE[:-1], [1]*6, range(1,6), iter(ONE)):
            with self.assertRaises(ValueError):
                recover((ONE,ONE),bad)

    def test_influence(self):
        self.assertEqual(infer_used(0,[(0,0)]*5),0)
        self.assertEqual(infer_used(0,[(0,1),(0,0),(-1,0),(0,0),(1,1)]),21)
        n=-(10**100)
        self.assertEqual(infer_used(n,tuple([n-1,n+1] for _ in range(5))),31)

    def test_reject_bad_outputs(self):
        for x in (None,True,False,0.0,'0'):
            with self.assertRaises(ValueError):
                infer_used(x,[(0,0)]*5)
            for pair in ((x,0),(0,x)):
                with self.assertRaises(ValueError):
                    infer_used(0,[(0,1)]*4+[pair])
        for bad in ([],[(1,2)]*4,[(1,2)]*6,[1]*5,[(1,2,3)]*5,
                    [(1,)]*5,iter([(0,0)]*5)):
            with self.assertRaises(ValueError):
                infer_used(0,bad)


if __name__=='__main__':
    unittest.main()
