from itertools import product
import unittest

from horizon55 import joint_bounds, put


class Outcomes(unittest.TestCase):
    def test_all_completions_including_two_missing_results(self):
        for r, e in product((0, 1, None), repeat=2):
            possible = [a*(1-b) for a, b in product((0, 1), repeat=2)
                        if r in (None, a) and e in (None, b)]
            self.assertEqual(joint_bounds(r, e), (min(possible), max(possible)))

    def test_duplicate_key_cannot_replace_the_first_receipt(self):
        first = {'slot': 1}
        with self.assertRaises(ValueError):
            put(first, 'slot', 2)
        self.assertEqual(first, {'slot': 1})
