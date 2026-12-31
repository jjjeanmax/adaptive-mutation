import math
import unittest

from phase_destination_profile import profile


class ProfileTests(unittest.TestCase):
    def test_denominator(self):
        # The 1/2 recipient frequency alone would allow zero prior
        # occurrences. A common denominator also fitting 1/5 cannot.
        result = profile(1/5, 1, 1/2, 1)
        self.assertAlmostEqual(result.lower, 4/9)
        self.assertEqual(result.upper, 1/2)
        self.assertEqual(result.correction[1], 0)
        self.assertAlmostEqual(result.raw[3], math.log(2))

    def test_all_completions_in_range(self):
        for size in range(2, 101):
            for count in range(1, size+1):
                for device in (1, size//2, size):
                    result = profile(device/size, 1, count/size, 1)
                    actual = (count - 1)/(size - 1)
                    self.assertLessEqual(result.lower, actual)
                    self.assertLessEqual(actual, result.upper)

    def test_not_evidence_of_novelty(self):
        r = profile(1, 1, 1, 1)
        self.assertEqual((r.lower, r.upper), (0, 1))
        self.assertEqual(profile(.2, 1, .2, 1).lower, 0)
        self.assertIsNone(profile(1, 1, None, 1))

    def test_invalid_frequency(self):
        for bad in (-1, 0, 1.1, math.nan, math.inf):
            self.assertRaises(ValueError, profile, 1, 1, bad, 1)
