import unittest

from phase_line_guards407b import guarded


class TestGuards(unittest.TestCase):
    def test_preserve_disagreement_instead_of_guessing(self):
        for lane in (0, 1):
            pair = (1, 3)[::1-2*lane]
            pick = (1, 0)[::1-2*lane]
            self.assertEqual(guarded(pair, pick), (pair, pair, pair))
            self.assertEqual(guarded(pick, pair), (pair, pair, pair))
            self.assertEqual(guarded(pick, pick), (pick, pick, pick))

    def test_overlap_with_and_without_zero(self):
        self.assertEqual(guarded((2, 6), (2, 0)), ((2, 0), (2, 6), (2, 0)))
        self.assertEqual(guarded((2, 1), (0, 1)), ((0, 1), (0, 1), (2, 1)))
        self.assertEqual(guarded((2, 1), (2, 0)), ((2, 0),)*3)

    def test_preserve_support_or_raise(self):
        for pick in ((0, 0), (1, 64), (0, False), (0, 2), (1,), None):
            self.assertRaises(ValueError, guarded, (1, 4), pick)
        for a in range(1, 64):
            for b in range(1, 64):
                for out in guarded((a, b), (a, 0)):
                    self.assertIn(out, ((a, b), (a, 0)))
