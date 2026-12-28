"""Independent checks for the threshold calculations in EXTERNAL295.md."""
from itertools import product
from unittest import TestCase

import external295 as source


class DurationThreshold(TestCase):
    def test_published_results(self):
        self.assertEqual(source.summary(), {
            "nominal": {"at_least": [1, 1], "at_most": [2, 2]},
            "half_unit": {"at_least": [1, 1], "at_most": [2, 2]},
            "full_unit": {"at_least": [1, 1], "at_most": [1, 2]},
        })

    def test_equal_values_cannot_be_split(self):
        for longer in (True, False):
            self.assertEqual(source.minimum_errors([(1, False), (1, True)], longer), 1)
            for label in (True, False):
                self.assertEqual(source.minimum_errors([(1, label)], longer), 0)

    def test_independent_combinations(self):
        for width in (0.5, 1):
            choices = [[(d + delta * width * unit, bad) for delta in (-1, 0, 1)]
                       for d, unit, bad in source.OBSERVATIONS]
            for longer in (True, False):
                counts = []
                for sample in product(*choices):
                    cuts = {0, 1000, *(d for d, _ in sample)}
                    counts.append(min(
                        sum((d >= t if longer else d <= t) != bad for d, bad in sample)
                        for t in cuts))
                self.assertEqual([min(counts), max(counts)], source.error_range(width, longer))
