from fractions import Fraction as Q
from itertools import combinations, product
from random import Random
from unittest import TestCase

from phase_case_limits455 import ceiling


def direct(rows):
    # Independent reference, all intersections of actual group boundaries
    # (as opposed to aggregate supporting planes).
    b, f = (sum(r[j] for r in rows) for j in (1, 2))
    estimates = []
    for (s,x,y),(t,h,k) in combinations([*rows,(0,1,0),(0,0,1)],2):
        det = x*k-y*h
        if not det:
            continue
        u,v = Q(s*k-y*t,det), Q(x*t-s*h,det)
        if min(u,v) >= 0:
            estimates.append((b*u+f*v)/20 + sum(max(0,a-bb*u-ff*v) for a,bb,ff in rows))
    return min(estimates)


class TestLimits(TestCase):
    def test_pure(self):
        for rows, value in (([(3,0,0)],3), ([(0,1,1)],0), ([(8,0,0),(0,2,2)],8),
                            ([(1,1,1)],Q(1,20)), ([(50,1,0),(20,0,1)],Q(7,2))):
            self.assertEqual(Q(ceiling(rows)['bound']), value)

    def test_integer_distinction(self):
        info = ceiling([(20,1,1)])
        self.assertEqual(info['deterministic_upper'],1)
        self.assertEqual(info['shortfall'],15)
        self.assertFalse(info['expected_80_possible'])

    def test_exhaustive(self):
        rng = Random(455)
        for n in range(1,9):
            for _ in range(18):
                rows = [(rng.randrange(12),rng.randrange(26),rng.randrange(26)) for i in range(n)]
                value = Q(ceiling(rows)['bound'])
                self.assertEqual(value,direct(rows))
                self.assertEqual(value,Q(ceiling([(i,k,j) for i,j,k in rows])['bound']))
                for bits in product(range(2),repeat=n):
                    chosen = [sum(b*r[j] for b,r in zip(bits,rows)) for j in range(3)]
                    if all(chosen[j]*20 <= sum(r[j] for r in rows) for j in (1,2)):
                        self.assertLessEqual(chosen[0],value)

    def test_invalid_input(self):
        for bad in ([],[(0,0,0)],[(1,0)],[(True,1,1)],[(-1,1,2)],[(1,0.1,2)]):
            with self.assertRaises(ValueError):
                ceiling(bad)
