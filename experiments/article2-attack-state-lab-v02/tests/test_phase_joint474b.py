import unittest

from phase_joint474b import UNKNOWN, decide, probes


class JointTest(unittest.TestCase):
    def test_crossed(self):
        for i in range(2):
            for j in range(2):
                rows = probes(lambda s: s[i], lambda s, x: 7+s[j]*x, (9, 9))
                self.assertEqual(decide(rows, 'cause'), (1 << i, 1 << i))
                self.assertEqual(decide(rows, 'direct'), (1 << j, 1 << j))
                self.assertEqual(decide(rows), (1 << j, 1 << j if i == j else 63))
                self.assertEqual(rows[0], (True, (7, 16, 25)))

    def test_missing(self):
        self.assertEqual(decide(None), UNKNOWN)
        rows = probes(lambda s: s[0], lambda s, x: s[0]*x, (5, 5))
        for i in range(4):
            changed = list(rows)
            changed[i] = (rows[i][0], None)
            self.assertEqual(decide(changed), UNKNOWN)
            self.assertEqual(decide(changed, 'cause'), (1, 1))

    def test_mixed_and_nonlinear(self):
        for fun in (lambda s, x: x*x*s[0], lambda s, x: x*sum(s),
                    lambda s, x: 2*x, lambda s, x: 6):
            self.assertEqual(decide(probes(lambda s: s[0], fun, (2, 2))), UNKNOWN)
        rows = probes(any, lambda s, x: x*s[1], (3, 3))
        self.assertEqual(decide(rows), (2, 63))
        with self.assertRaises(ValueError):
            decide(rows, 'unseen')
