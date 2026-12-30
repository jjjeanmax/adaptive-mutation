"""Small independent oracles. All inputs are invented."""
from itertools import product
from fractions import Fraction
from random import Random
import unittest

from capture374 import FEATURES, crossfit, key
from score374 import maximum, measures, rank


class Checks(unittest.TestCase):
    def test_cells(self):
        rng = Random(31)
        for _ in range(45):
            g = [(rng.randint(0,6),rng.randint(0,6)) for _ in range(6)]
            for y in (0,1):
                for b in (0,2,7):
                    answer = max(sum(x[y]*a for x,a in zip(g,c))
                                 for c in product(range(2),repeat=len(g))
                                 if sum(x[1-y]*a for x,a in zip(g,c))<=b)
                    self.assertEqual(maximum(g,y,b),answer)

    def test_independent_split(self):
        rng = Random(77)
        x = [tuple(rng.randrange(n) for n in (2,2,2,2,18,22)) for _ in range(125)]
        y = [rng.randrange(2) for _ in x]
        pred,groups = crossfit(x,y)
        for i,r in enumerate(x):
            excluded = {a[5] for a in x if a[4]==r[4]}
            allowed = [j for j,t in enumerate(x) if t[4]!=r[4] and t[5] not in excluded]
            p = Fraction(1+sum(y[j] for j in allowed),2+len(allowed))
            for k,cols in FEATURES.items():
                ids = [j for j in allowed if key(x[j],cols)==key(r,cols)]
                q = (sum(y[j] for j in ids)+10*p)/(len(ids)+10) if cols else p
                self.assertEqual(q,Fraction(*pred[i][k]))

    def test_empty_training(self):
        x=[("","","","","T","X"),("","","","","U","X")]
        pred,sizes=crossfit(x,[0,1])
        self.assertEqual(sizes,[(1,1,0)]*2)
        self.assertEqual(Fraction(*pred[1]["R"]),Fraction(1,2))

    def test_boundaries(self):
        pred = [{"R":(i,20)} for i in (1,19,10,10)]
        m = measures([("",)*6]*4,[0,1,0,1],pred,"R")
        self.assertEqual(m["negative"]["exact"],1)
        self.assertEqual(m["positive"]["exact"],1)
        self.assertEqual(m["positive"]["ambiguous"],1)
        self.assertEqual(m["bins"][5][:2],[2,1])
        r = rank({"k":([0,2],[1,3])},pred,"R")
        self.assertEqual([r[k] for k in ("wins","ties","nonoverlap","all_pairs")],[3,1,2,4])


if __name__=="__main__":
    unittest.main()
