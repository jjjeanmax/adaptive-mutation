"""Cross-check the exclusion budget with complete enumeration on small inputs."""
from collections import Counter
from itertools import product
import unittest

from limit54 import bounds, capacity


class Bounds(unittest.TestCase):
    def test_exact_capacity(self):
        items = [(5,0),(6,2),(4,1),(4,1),(7,3),(1,0)]
        for budget in range(9):
            expected = max(sum(b*x for (b,c),x in zip(items,bits))
                           for bits in product((0,1), repeat=len(items))
                           if sum(c*x for (b,c),x in zip(items,bits))<=budget)
            self.assertEqual(expected,capacity(items,budget))

    def test_no_pooling_for_separate_phases(self):
        # q1 permits zero errors at n=19. q2 permits one at n=20.
        result = bounds({
            ('q1',0):Counter(q0=100,q1=1), ('q1',1):Counter(q1=18),
            ('q2',0):Counter(q0=2,q2=1), ('q2',1):Counter(q2=19)})
        self.assertEqual(result['best_zero'], 2)
        self.assertEqual(result['best_others'], 38)
        self.assertEqual(result['best_total_no_exclusion_cap'],139)
        self.assertEqual(result['required_others'], 32)

    def test_full_tie(self):
        r = bounds({('q3',0):Counter(q0=20,q3=20)})
        self.assertEqual((r['best_zero'],r['best_others'],r['mixed_rows']), (0,0,40))

    def test_invalid_partition(self):
        with self.assertRaises((ValueError, AssertionError, RuntimeError)):
            bounds({('q3',0):Counter(q5=2)})

if __name__ == '__main__':
    unittest.main()
