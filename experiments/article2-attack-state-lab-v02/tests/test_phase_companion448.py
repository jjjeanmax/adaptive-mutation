import unittest

from phase_companion448 import Companion, plausible


class CausalTest(unittest.TestCase):
    def test_expiry(self):
        r = Companion()
        v = r.issue([1, 2], [1, 6], [1, 14])
        self.assertEqual(v[1], (1, 2))
        w = r.issue((1, 8), (1, 24), (1, 56))
        self.assertEqual(w, ((1,8), (1,10), (1,56), (1,24), (1,26), (1,30)))
        self.assertEqual(v[1], (1, 2))
        with self.assertRaises(ValueError):
            r.issue((1, 2), (1, 6), (1, 14))
        r.returned()
        self.assertEqual(r.issue((1, 8), (1, 24), (1, 56))[1], (1, 8))

    def test_unavailable(self):
        r = Companion()
        for v in [(0, 0), (1, 64), (1, -1), (True, 1), (2,)]:
            with self.assertRaises(ValueError):
                r.issue(v, v, v)
        with self.assertRaises(ValueError):
            r.issue((1,2), (1,4), (1,2))
        self.assertEqual(r.issue((1, 0), (1, 0), (1, 0))[4], (1,0))
        with self.assertRaises(ValueError):
            r.issue((1, 2), (1, 2), (1, 2))

    def test_margin(self):
        self.assertEqual(plausible([.5,.25,.24,.01,0,0]), 3)
        self.assertEqual(plausible([1/6]*6), 63)
        for v in [[0]*6, [1]*6, [-1,2,0,0,0,0], [1]]:
            with self.assertRaises(ValueError):
                plausible(v)
