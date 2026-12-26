"""Cross-check post hoc ceilings by enumerating every possible small rule."""
from collections import Counter
from fractions import Fraction
from itertools import product
from random import Random
import unittest

from limits208 import oracle, threshold


class Limits(unittest.TestCase):
    def test_exact(self):
        rng = Random(208)
        for _ in range(60):
            pairs = [(27,0),(0,25)] + [(rng.randrange(6),rng.randrange(6)) for _ in range(4)]
            T,B = map(sum,zip(*pairs))
            possible = []
            for rules in product([-1,0,1],repeat=len(pairs)):
                totals = lambda v,i: sum(pair[i] for d,pair in zip(rules,pairs) if d==v)
                if 20*totals(1,1)<=B and 20*totals(-1,0)<=T:
                    possible.append((totals(1,0),totals(-1,1)))
            got = oracle({i:Counter(TP=x,BP=y) for i,(x,y) in enumerate(pairs)})
            best = max(min(Fraction(x,T),Fraction(y,B)) for x,y in possible)
            self.assertEqual(Fraction(*got['max_min']),best)
            self.assertEqual(got['meets_both'],best>=Fraction(4,5))
            self.assertEqual((got['best_tp'],got['best_bp']),tuple(map(max,zip(*possible))))

    def test_threshold_cannot_split_or_skip_ties(self):
        d = {3:Counter(TP=19,BP=1),2:Counter(TP=5,BP=5),1:Counter(TP=1,BP=19)}
        self.assertEqual(threshold(d,'TP'),19)
        self.assertEqual(threshold(d,'BP'),19)
        d[3]['BP'] += 1
        self.assertEqual(threshold(d,'TP'),0)
