"""Oracle lower bound. No deployment parameter is chosen from this test."""
from itertools import product
import unittest
from feasibility96 import Evidence, certificate


class Limits(unittest.TestCase):
    def test_integer_rounding_and_expiry(self):
        c = Evidence()
        for i in range(6):
            c.see(0,[620000,380000],i<4)
        self.assertEqual(c.limit(),dict(n=6,required=5,possible=4,last=None,allowed=0))

    def test_rounded_ties_not_forced(self):
        c = Evidence()
        for p in ([510000,490000],[510001,489999],[500000,500000],[-1,-1]):
            c.see(1,p,True)
        self.assertEqual(c.forced({0:510000}),{0:1})
        self.assertEqual(c.correct,[500000])
        self.assertEqual(c.forced({}),{})

    def test_global_conflict_but_feasible_with_known_regime(self):
        cells = {}
        for mode,peak in [('a',600000),('b',900000)]:
            for q in (0,1):
                c = cells[mode,'profile','cut',q] = Evidence()
                for i in range(5):
                    p = [peak,1000000-peak] if q==0 else [50000,950000]
                    c.see(q,[800000,200000] if mode=='b' and q and not i else p,True)
        result = certificate(cells)
        self.assertEqual(result['insufficient'],0)
        self.assertEqual(result['local_incompatible'],0)
        self.assertEqual(result['incompatible'],1)

    def test_all_threshold_pairs_preserving_hits_force_at_least_the_count(self):
        # Exhaustive two-class, two-score problem. The last event may be late.
        cases = ([620000,380000],[750000,250000],[850000,150000],[410000,590000])
        for extra in product(cases,repeat=2):
            rows = {0:[[620000,380000]]*4+[extra[0]],1:[[200000,800000]]*4+[extra[1]]}
            cells = {}
            for q,vectors in rows.items():
                c = cells[q] = Evidence()
                for i,p in enumerate(vectors):
                    c.see(q,p,i<4)
            limits = {q:c.limit()['last'] for q,c in cells.items()}
            for thresholds in product([0,590000,620000,620001,750000,800000,850000,1000001],repeat=2):
                correct,errors = [0,0],[0,0]
                for q,vectors in rows.items():
                    for i,p in enumerate(vectors):
                        k = p.index(max(p))
                        if p[k]>=thresholds[k]:
                            correct[q] += int(q==k and i<4)
                            errors[q] += int(q!=k)
                if min(correct)>=4:
                    for q,c in cells.items():
                        self.assertGreaterEqual(errors[q],sum(c.forced(limits).values()))


if __name__=='__main__':
    unittest.main()
