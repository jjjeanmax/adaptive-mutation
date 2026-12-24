from itertools import product
import unittest
from limits86 import diagnose,limits,assess


class BoundTests(unittest.TestCase):
    def test_compare_to_exhaustive_threshold_search(self):
        # Five windows per class, at least four required, no exclusion allowed.
        rest = [(i,i,.95,True) for i in range(2,6) for _ in range(5)]
        high = [(0,0,.95,True)]*4 + [(0,1,.75,True)] + [(1,1,.95,True)]*5 + rest
        low = [(0,0,.95,True)]*5 + [(1,1,.65,True)]*5 + rest
        for groups in ({'a':high},{'b':low},{'a':high,'b':low}):
            feasible = False
            for x,y in product([.5,.65,.75,.95,1.],repeat=2):
                t = [x,y]+[.95]*4
                good = True
                for rows in groups.values():
                    for i in range(6):
                        chosen = [k for q,k,p,_ in rows if q==i and p>=t[k]]
                        good &= chosen.count(i)>=4 and all(k==i for k in chosen)
                feasible |= good
            self.assertEqual(diagnose(groups,False)['feasible'],feasible)
        self.assertFalse(diagnose({'a':high,'b':low},False)['feasible'])

    def test_equal_probabilities_and_exact_error_limit(self):
        rows = [(i,i,.75,True) for i in range(6) for _ in range(19)]
        rows += [(q,(q+1)%6,.75,True) for q in range(6)]
        caps,gaps = limits(rows,False)
        self.assertFalse(gaps)
        self.assertEqual(assess(rows,caps,False)['excluded'],[1]*6)
        self.assertTrue(diagnose({'p':rows},False)['feasible_uniform'])

    def test_delivery_unavailable_and_rounding(self):
        rows = [(i,i,.8,True) for i in range(6) for _ in range(4)]
        rows += [(0,6,.99,True),(1,1,.8,False),(1,1,.8,False)]
        self.assertTrue(diagnose({'a':rows},False)['feasible'])
        out = diagnose({'a':rows},True)
        self.assertFalse(out['feasible'])
        self.assertEqual(out['per_profile']['a']['deficits'],
                         [dict(phase=1,n=6,needed=5,available=4)])
