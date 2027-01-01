import unittest
from phase_consent457b import conclude


class Consent(unittest.TestCase):
    def test_equal_counts(self):
        history = ((4, 17), (9, 18))
        shared = ((4, 17), (9, 17))
        self.assertEqual(conclude(history, shared, shared[::-1]), (9,))
        self.assertEqual(conclude(history, shared, shared, links=True), (4,9))
        self.assertEqual(conclude(history, history, history), ())
        fresh = ((4, 19), (9, 19))
        self.assertEqual(conclude(history, fresh, fresh), (4,9))

    def test_partial_and_disagreement(self):
        x = ((4, 17),)
        y = ((4, 18),)
        self.assertIsNone(conclude(x, y, None))
        self.assertIsNone(conclude(x, y, x))
        self.assertEqual(conclude(x, y, x, single=True), (4,))
        self.assertEqual(conclude(x, (), ()), ())
        self.assertIsNone(conclude(x, ((8,19),), ((8,19),)))
        self.assertIsNone(conclude(x+x, y, y))
        self.assertIsNone(conclude(x, y+y, y+y))
