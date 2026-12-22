"""Cross-check the dynamic program with subset enumeration and a dual inequality."""
from fractions import Fraction
from itertools import product
import json
from pathlib import Path
import unittest

from limits import upper_bound


class Bounds(unittest.TestCase):
    def test_archived_tables(self):
        tables = json.loads(Path(__file__).with_name('limits.json').read_bytes())
        for archive in tables.values():
            for kind in ('absolute','relative'):
                for row in archive[kind]['by_action'].values():
                    cells = list(row['cells'].values())
                    m = row['exclusion_budget']
                    self.assertEqual(sum(pair[0] for pair in cells),240)
                    self.assertEqual(sum(pair[1] for pair in cells),240)
                    self.assertEqual(m,12)
                    chosen = ([(b,e) for flag,(b,e) in zip(flags,cells) if flag]
                              for flags in product((False,True),repeat=len(cells)))
                    best = max(sum(b for b,e in sub) for sub in chosen if sum(e for b,e in sub)<=m)
                    prices = [Fraction(0)]+[Fraction(b,e) for b,e in cells if e]
                    dual = min(price*m+sum(max(0,b-price*e) for b,e in cells) for price in prices)
                    self.assertEqual((best,dual),upper_bound(cells,m))
                    self.assertEqual(best,row['max_q0'])
                    self.assertEqual(str(dual),row['fractional_max_q0'])

    def test_empty_and_zero_cost(self):
        self.assertEqual(upper_bound([],0),(0,0))
        self.assertEqual(upper_bound([(4,0),(1,3),(7,4)],2),(4,Fraction(15,2)))
