import unittest
from types import SimpleNamespace
from phase_suffix474c import Suffix


def machine():
    return SimpleNamespace(all=frozenset(range(4)), rows=[
        {'G': (1, {200: s, None: 0}), 'R': (2 << (s % 2), {200: s // 2})}
        for s in range(4)])


class TestSuffix(unittest.TestCase):
    def setUp(self):
        self.book = Suffix(machine(), (('G', 200),) * 3)

    def test_exact_and_ambiguous(self):
        b = self.book
        self.assertEqual((b.width, b.next_width), (2, 1))
        self.assertEqual(b.union('R'), 6)
        for i in range(4):
            self.assertEqual(b.restore(b.encode(i)), i)
            m = b.answer(b.encode(i, once=True), 'R')
            self.assertEqual(m, 2 << (i % 2))
            self.assertEqual(b.union('R', b.encode(i, once=True) % 2, once=True), m)
            self.assertEqual(b.union('G', b.encode(i) % 2), 1)

    def test_one_step_is_not_a_state(self):
        b = self.book
        self.assertEqual(b.encode(0, once=True), b.encode(2, once=True))
        self.assertNotEqual(b.encode(0), b.encode(2))
        later = Suffix(machine(), (('G', 200),) * 2 + (('R', 200),))
        self.assertEqual(later.states, (0, 1))
        self.assertNotEqual(later.answer(0, 'R'), later.answer(1, 'R'))

    def test_short_prefix_and_reset(self):
        for h in [(), (('G', 200),) * 2, (('G', None),) * 3, (('G', 404),) * 3]:
            b = Suffix(machine(), h)
            self.assertEqual((b.states, b.width, b.next_width), ((0,), 0, 0))
            with self.assertRaises(ValueError):
                b.encode(1)
            with self.assertRaises(ValueError):
                b.union('G', 1)

    def test_invalid(self):
        for h in [(('G', 200),) * 4, (('?', 200),), (('G', True),), ('R',)]:
            with self.assertRaises(ValueError):
                Suffix(machine(), h)
        for i in [True, -1, 4, 1.0]:
            with self.assertRaises(ValueError):
                self.book.restore(i)
        with self.assertRaises(ValueError):
            self.book.answer(2, 'R')
        with self.assertRaises(ValueError):
            self.book.union('R', 2)
