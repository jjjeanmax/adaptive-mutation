import unittest

from workflow_queue_equivalence.audit import census


class EquivalenceTests(unittest.TestCase):
    def test_equal_observations_with_conflicting_reference(self):
        examples = [('mixed', 0), ('mixed', 1), ('mixed', 1), ('tie', 0), ('tie', 1),
                    ('pure', 0), ('pure', None), ('unlabeled', None)]
        result = census(examples)
        self.assertEqual(result['minimum_known_errors'], 2)
        self.assertEqual(result['inputs_with_both_labels'], 2)
        self.assertEqual(result['known_ticks_in_mixed_groups'], 5)
        self.assertEqual(result['distinct_inputs_with_known_reference'], 3)
        self.assertEqual(result['unknown_ticks'], 2)

    def test_absence_of_measurement_is_distinct_from_observed_zero(self):
        result = census([(None, 1), (None, 1), ((0, 0), 0)])
        self.assertEqual(result['minimum_known_errors'], 0)
        self.assertEqual(result['distinct_inputs_with_known_reference'], 2)
