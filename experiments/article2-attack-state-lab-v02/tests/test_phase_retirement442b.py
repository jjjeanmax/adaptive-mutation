import unittest

from phase_retirement442b import compatible, ConsistentRetirement
from phase_short_memory424 import ShortMemory


class PreviousRegistrationTest(unittest.TestCase):
    def test_strict_and_missing(self):
        for elapsed in (None, 1000, 1001):
            self.assertFalse(compatible('a', 2, 'a', 1, elapsed))
        for elapsed in (0, 999):
            self.assertTrue(compatible('a', 2, 'a', 1, elapsed))
        self.assertFalse(compatible('b', 2, 'a', 1, 0))
        self.assertFalse(compatible('b', 2, None, None, 0))

    def test_overlap(self):
        self.assertFalse(compatible('a', 1.000286, 'a', 1, 4.288))

    def test_bad_duration(self):
        for duration in (-1, float('nan'), float('inf'), True):
            with self.assertRaises(ValueError):
                compatible('a', 2, 'a', 1, duration)

    def test_visible_completion_veto_and_single_use(self):
        m = ConsistentRetirement(ShortMemory(3, {}), [[('H', 200, 4)]*3])
        for status in (200, 401, 409, None):
            c = m.cursor()
            for i in range(3):
                self.assertEqual(c.issue(i, 'H'), 63)
                c.finish(i, status, i == 2)
            self.assertEqual(c.issue(3, 'C'), 2 if status in (None, 409) else 63)
            c.finish(3, None)
            self.assertEqual(c.issue(4, 'C'), 63)
