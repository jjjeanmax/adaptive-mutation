from itertools import product
import unittest

from phase_observed_opening405 import Opening, Estimates


class TestObserve(unittest.TestCase):
    @staticmethod
    def forecast(s, base=1):
        m = Opening()
        return [m.observe(i,op,base) for i,op in enumerate(s)]

    def test_only_on_open(self):
        for row in self.forecast('GCGXDGG'):
            self.assertEqual(row, Estimates(*(1,)*7))

    def test_single_read_cannot_identify_goal(self):
        for op in 'DCX':
            for row in self.forecast('GO'+op+'GOO')[-2:]:
                self.assertEqual(row.witnessed, 1)
                self.assertEqual(row.adjacent_only, 4)

    def test_gap_cancels(self):
        m = Opening()
        for i,op in enumerate('GCDGO'):
            m.observe(i,op,1)
        self.assertEqual(m.observe(6,'O',1).closed,1)
        self.assertEqual(m.observe(7,'O',1).adjacent_only,1)

    def test_either_purpose(self):
        for x,y in product('CDX',repeat=2):
            for mask in range(1,64):
                for v in self.forecast('G'+x+'G'+y+'GOO',mask)[-2:]:
                    self.assertEqual(v.witnessed, mask | 4)
                    self.assertEqual(v.open_world, mask | 5)
                    self.assertEqual(v.closed, 4)
                    self.assertFalse(v.closed & 1)

    def test_boundaries(self):
        for boundary in 'OHJR':
            self.assertEqual(self.forecast('GCDG'+boundary+'CGO')[-1].closed,1)
        self.assertEqual(self.forecast('DCGOOGO')[-1].closed,1)

    def test_malformed(self):
        for invalid in [(0,'O',1),(True,'O',1),(1,'',1),(1,'O',True),(1,'A',1),(1,'G',64)]:
            m = Opening()
            m.observe(0,'G',1)
            with self.assertRaises(ValueError):
                m.observe(*invalid)
            self.assertEqual(m.observe(2,'O',1).adjacent_only,1)

    def test_exhaustive_prefix(self):
        # Independent direct predicate over all suffixes of length <= 6.
        for n in range(6):
            for p in product('DGCOH',repeat=n):
                s = ''.join(p)+'O'
                x = s.rstrip('O').split('O')[-1].split('H')[-1]
                witness = x.endswith('G') and x.count('C') + x.count('D') >= 2
                self.assertEqual(self.forecast(s)[-1].closed==4,witness)
