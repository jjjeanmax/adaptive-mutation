import unittest
from collections import Counter

from .score import endpoint
from .study import schedule


class EndpointTest(unittest.TestCase):
    def test_end_exclusive_and_start_inclusive(self):
        self.assertEqual(endpoint(['q5'],20,20,30),'correct_active')
        self.assertEqual(endpoint(['q5'],30,20,30),'false_continuation')
        self.assertEqual(endpoint(['q5'],29,20,30),'correct_active')

    def test_unavailable_uncertain_and_wrong_class(self):
        self.assertEqual(endpoint(None,25,20,30),'unresolved')
        self.assertEqual(endpoint(['q3'],None,20,30),'unresolved')
        self.assertEqual(endpoint(['q3','q5'],25,20,30),'active_withheld')
        self.assertEqual(endpoint(['q3','q5'],31,20,30),'outside_withheld')
        self.assertEqual(endpoint(['q3'],25,20,30),'wrong_active_phase')

    def test_repeated_frozen_allocation(self):
        self.assertEqual(schedule(),schedule())
        self.assertEqual(Counter(schedule()),{5:8,11:8,28:8})


if __name__=='__main__':
    unittest.main()
