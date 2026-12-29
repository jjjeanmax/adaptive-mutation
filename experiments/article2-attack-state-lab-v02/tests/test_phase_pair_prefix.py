import unittest

from phase_pair_prefix import PairPrefix, Prefix


def before(other=42, own=42, method=0, status=200, missing=False):
    p = PairPrefix()
    p.enter(1, 0, 0, own)
    p.enter(2, 1, method, other)
    p.returned(3, 0, 0, 1, 200)
    if not missing:
        p.returned(4, 1, method, 2, status)
    return p


class TestPairPrefix(unittest.TestCase):
    def test_equal_both_directions(self):
        p = before()
        for i in [1, 0]:
            f = p.enter(5, i, 0, 7)
            self.assertEqual(f, (True, True, True))
            self.assertEqual([f.mask(q) for q in range(7)], [1, 3, 4, 8, 16, 32, 63])

    def test_mismatch_and_absence(self):
        for other, own in [(11, 42), (None, None), (None, 42)]:
            p = before(other, own)
            f = p.enter(5, 0, 0, 42)
            self.assertEqual(f, (True, True, False))
            self.assertEqual(f.mask(1), 2)

    def test_return_must_precede(self):
        for p in (before(), before(missing=True)):
            self.assertEqual(p.enter(4, 0, 0, 4), (True, False, False))

    def test_control_responses(self):
        for p in (before(method=1), before(status=403), before(status=0)):
            self.assertEqual(p.enter(6, 0, 0, 42), (True, False, False))
            self.assertEqual(p.enter(6, 1, 0, 42), (False, False, False))

    def test_one_opening_only(self):
        p = before()
        self.assertFalse(p.enter(5, 0, 1, 7).own)
        p.returned(6, 0, 1, 5, 200)
        self.assertFalse(p.enter(7, 0, 0, 7).own)

    def test_lost_opening(self):
        p = PairPrefix()
        p.enter(0, 0, 0, 42, recorded=False)
        self.assertFalse(p.enter(5, 0, 0, 42).own)
        self.assertFalse(p.enter(8, 0, 0, 42).own)

    def test_wrong_order_invalidates_pair(self):
        p = before()
        with self.assertRaises(ValueError):
            p.enter(1, 0, 0, 22)
        with self.assertRaises(ValueError):
            p.enter(6, 1, 0, 22)

    def test_duplicate_and_invalid(self):
        for args in [(5, 1, 0, 2, 200), (5, 0, 1, 1, 404), (5, 0, 0, -1, 0)]:
            with self.assertRaises(ValueError):
                before().returned(*args)
        with self.assertRaises(ValueError):
            Prefix(True, True, True).mask(True)
        with self.assertRaises(ValueError):
            before().enter(6, 0, 0, True)
