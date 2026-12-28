"""Exhaustive agreement and missing-channel controls."""
import unittest
import capture256  # establishes the same local import path as passive replay
from phase_request_zone_agreement import variants


class Agreement(unittest.TestCase):
    def test_domain(self):
        for bad in (None, True, 0, 64, 16.0, '16', -1):
            with self.assertRaises(ValueError):
                variants(bad, 16, 16)
            if bad is not None:
                with self.assertRaises(ValueError):
                    variants(1, bad, 16)
                with self.assertRaises(ValueError):
                    variants(63, 16, bad)

    def test_exact_domain(self):
        possible = [None, *range(1, 64)]
        for old in range(1, 64):
            for x in possible:
                for y in possible:
                    expected = (old,)*4
                    if x == y == 16:
                        expected = {1:(1, 1, 17, 17), 63:(63, 16, 63, 16)}.get(old, expected)
                    self.assertEqual(variants(old, x, y), expected)
