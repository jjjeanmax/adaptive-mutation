from itertools import product
import unittest

from randomization424 import exact


def enumerate_swaps(deltas):
    """Direct check: swapping a subset subtracts twice its original sum."""
    observed = sum(deltas)
    count = total = 0
    for switches in product((False, True), repeat=len(deltas)):
        total += 1
        swapped = sum(d for d, flip in zip(deltas, switches) if flip)
        count += observed - 2*swapped >= observed
    return dict(observed=observed, greater_equal=count, assignments=total, p=count/total)


class TestExact(unittest.TestCase):
    def test_inclusive_tail_and_direction(self):
        self.assertEqual(exact([3]), dict(observed=3, greater_equal=1, assignments=2, p=.5))
        self.assertEqual(exact([-3]), dict(observed=-3, greater_equal=2, assignments=2, p=1.))
        self.assertEqual(exact([2, -2]), dict(observed=0, greater_equal=3, assignments=4, p=.75))

    def test_zeros_are_real_assignments(self):
        self.assertEqual(exact([0]*16), dict(observed=0, greater_equal=65536, assignments=65536, p=1.))
        self.assertEqual(exact([1, 0, 0]), dict(observed=1, greater_equal=4, assignments=8, p=.5))

    def test_reference_enumeration(self):
        for n in range(1, 5):
            for values in product((-2, -1, 0, 1, 2), repeat=n):
                self.assertEqual(exact(values), enumerate_swaps(values))
        values = [5, -2, 0, 2, 1, 2, -3, 0, 1, 8, 3, 0, -4, 2, -5, 0]
        self.assertEqual(exact(reversed(values)), enumerate_swaps(values))

    def test_large_integers_and_limit(self):
        values = (2**80, -(2**80) + 1, 1, -3)
        self.assertEqual(exact(values), enumerate_swaps(values))
        self.assertEqual(exact(range(1, 21)), dict(observed=210, greater_equal=1,
                                                  assignments=2**20, p=2**-20))

    def test_invalid_input(self):
        for values in ([], [0]*21, [True], [-1, 0.0], ['2'], [None]):
            with self.assertRaises(ValueError):
                exact(values)


if __name__ == '__main__':
    unittest.main()
