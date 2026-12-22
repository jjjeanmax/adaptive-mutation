from collections import Counter
from fractions import Fraction
import unittest

from authority_bound import INDEX, limits, minimum_splits, ordinary_ceiling, projections


class AuthorityBound(unittest.TestCase):
    def test_partial_cell_after_exhausting_best_rate(self):
        cells = {('q1',0):Counter(q0=5,q1=1), ('q1',1):Counter(q0=6,q1=3),
                 ('q1',2):Counter(q1=26), ('q2',0):Counter(q0=3)}
        # Budget 30/20: take all 5 then 1/6 of 6, plus three pure q0 rows.
        self.assertEqual(ordinary_ceiling(cells),(3,9,Fraction(56,5)))
        self.assertEqual(ordinary_ceiling(dict(reversed(list(cells.items())))),
                         ordinary_ceiling(cells))

    def test_invalid_support(self):
        for c in (Counter(q0=0),Counter(q0=1,q2=1),Counter(q1=True)):
            with self.assertRaises(ValueError):
                ordinary_ceiling({('q1',):c})

    def test_isolate_ordinary_or_incident(self):
        cells = {('q1',0):Counter(q0=1,q1=4), ('q1',1):Counter(q1=16)}
        self.assertEqual(minimum_splits(cells),1)
        cells[('q1',0)]['q0'] = 6
        self.assertEqual(minimum_splits(cells),3)
        cells[('q1',2)] = Counter(q0=24)
        self.assertEqual(minimum_splits(cells),0)
        cells[('q1',3)] = Counter(q0=1,q1=1)
        with self.assertRaises(ValueError):
            minimum_splits(cells)

    def test_all_issued_pairs(self):
        expected = {'observed':Fraction(2249813,2380),'observed_mtd':Fraction(72745,76)}
        for node in INDEX:
            groups = projections(node)
            self.assertEqual(ordinary_ceiling(groups['received']),(400,520,960))
            for name in ('original','both'):
                cells = groups[name]
                self.assertEqual(limits(cells)[2:],(2200,1800))
                self.assertEqual(ordinary_ceiling(cells),(800,920,960))
                self.assertEqual(minimum_splits(cells),56)
                self.assertCountEqual([c for c in cells.values() if len(c)>1],
                                      [Counter({'q0':80,'q'+str(j):40}) for j in range(1,6)])
            self.assertEqual(ordinary_ceiling(groups['with_marker']),(800,expected[node],960))
            self.assertLess(expected[node],960)
