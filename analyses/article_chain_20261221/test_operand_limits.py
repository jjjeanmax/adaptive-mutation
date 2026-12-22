"""Compare the three-budget dynamic program with exhaustive assignments."""
import unittest
from collections import Counter
import itertools
import random

if __package__:
    from . import operand_limits as v
else:
    import operand_limits as v

P = v.PHASES


class BudgetTests(unittest.TestCase):
    def test_exact_optima(self):
        rng=random.Random(96893)
        for n,_ in itertools.product(range(1,7),range(14)):
            hist={k:Counter({p:x for p in P if (x:=rng.choice([0,1,2,7,35,67]))}) for k in range(n)}
            hist={k:w for k,w in hist.items() if w}
            total=sum(hist.values(),Counter())
            best=[0]*4
            for assignments in itertools.product((*P,None),repeat=len(hist)):
                hits=Counter()
                errors=Counter()
                for row,answer in zip(hist.values(),assignments):
                    if answer is None:
                        continue
                    for label,count in row.items():
                        (hits if label==answer else errors)[label]+=count
                if all(errors[p]*20<=total[p] for p in P):
                    best=list(map(max,best,[sum(hits.values()),*[hits[p] for p in P]]))
            d=v.exact_budget(hist)
            self.assertEqual(best, [d['most_total'],*d['separately'].values()])
            self.assertTrue(all(best[i+1]<=v.caps(hist)['bounds'][p]['cap'] for i,p in enumerate(P)))


if __name__ == '__main__':
    unittest.main()
