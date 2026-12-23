"""Cross-check the per-pair upper bounds on all small histograms."""
from collections import Counter
from itertools import combinations_with_replacement, product
import unittest

from ceiling66 import two_classes


class BoundTest(unittest.TestCase):
    def test_integer_budget(self):
        for rows in combinations_with_replacement(product(range(3),repeat=2),3):
            cells={n:Counter(x=x,y=y) for n,(x,y) in enumerate(rows)}
            choices=[]
            for rule in product('-xy',repeat=3):
                lost_x=sum(x for (x,y),z in zip(rows,rule) if z=='y')
                lost_y=sum(y for (x,y),z in zip(rows,rule) if z=='x')
                hit=sum(x if z=='x' else y if z=='y' else 0 for (x,y),z in zip(rows,rule))
                choices.append((lost_x,lost_y,hit))
            for a,b in product(range(3),repeat=2):
                direct=max(h for x,y,h in choices if x<=a and y<=b)
                self.assertEqual(direct,two_classes(cells,'x','y',a,b))

    def test_impossible_split(self):
        self.assertEqual(two_classes({1:Counter(x=12,y=12)},'x','y',2,2),0)
        self.assertEqual(two_classes({1:Counter(x=12,y=12)},'x','y',2,12),12)


if __name__=='__main__':
    unittest.main()
